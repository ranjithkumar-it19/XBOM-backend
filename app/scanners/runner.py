import asyncio
from datetime import datetime, date
from typing import Dict, Any, Optional
from sqlalchemy.orm import Session
from app.models.entities import (
    ScanJob, SoftwareComponent, CryptoAsset, Certificate,
    CryptoAlgorithmReference, Asset, Project
)
from app.scanners.native_package_scanner import NativePackageScanner
from app.scanners.tls_endpoint_scanner import TLSEndpointScanner
from app.scanners.crypto_source_scanner import CryptoSourceScanner
from app.scanners.repository_source import prepare_repository_target
from app.modules.scoring.cbom_scoring import calculate_cbom_priority, calculate_hndl_exposure
from app.modules.correlation.engine import CorrelationEngine


TLS_TARGET_TYPES = {"TLS Endpoint", "Web Server", "API Service"}
SOURCE_TARGET_TYPES = {
    "Directory", "Repository", "Archive", "Container", "Filesystem",
    "Source-code repository", "Source Repository",
}


def is_tls_target(target_type: str, locator: str) -> bool:
    if target_type in TLS_TARGET_TYPES:
        return True
    if target_type in SOURCE_TARGET_TYPES:
        return False

    return (
        locator.startswith(("http://", "https://"))
        or (
            ":" in locator
            and "/" not in locator
            and "\\" not in locator
        )
    )


async def execute_scan_job(scan_id: str, db: Session):
    job = db.query(ScanJob).filter(ScanJob.id == scan_id).first()
    if not job:
        return

    job.status = "running"
    job.started_at = datetime.utcnow()
    db.commit()

    pkg_scanner = NativePackageScanner()
    tls_scanner = TLSEndpointScanner()
    crypto_scanner = CryptoSourceScanner()

    log_lines = [f"Starting scan job {scan_id} in mode: {job.scan_mode} for {job.target_locator}"]

    components_found = []
    crypto_found = []

    try:
        # Determine scan execution based on target_type and scan_mode
        is_tls = is_tls_target(job.target_type, job.target_locator)

        with prepare_repository_target(job.target_type, job.target_locator) as scan_locator:
            if scan_locator != job.target_locator:
                log_lines.append("Fetched public GitHub repository source for analysis.")

            # 1. Run SBOM Discovery
            if job.scan_mode in ["sbom", "xbom"] and not is_tls:
                sbom_res = await pkg_scanner.scan(job.target_type, str(scan_locator), job.scan_config or {})
                log_lines.append(sbom_res.log)
                if not sbom_res.success:
                    log_lines.extend(sbom_res.errors)
                components_found = sbom_res.components

            # 2. Run CBOM Discovery
            if job.scan_mode in ["cbom", "xbom"]:
                if is_tls:
                    tls_res = await tls_scanner.scan(job.target_type, job.target_locator, job.scan_config or {})
                    log_lines.append(tls_res.log)
                    if not tls_res.success:
                        log_lines.extend(tls_res.errors)
                    crypto_found.extend(tls_res.crypto_assets)
                else:
                    src_crypto_res = await crypto_scanner.scan(job.target_type, str(scan_locator), job.scan_config or {})
                    log_lines.append(src_crypto_res.log)
                    if not src_crypto_res.success:
                        log_lines.extend(src_crypto_res.errors)
                    crypto_found.extend(src_crypto_res.crypto_assets)

        # 3. Persist Software Components
        asset = db.query(Asset).filter(Asset.id == job.asset_id).first() if job.asset_id else None
        app_name = asset.name if asset else "Application"

        comp_idx = 1
        for comp in components_found:
            sbom_id = f"SW-{job.id[-3:]}-{comp_idx:03d}"
            sc = SoftwareComponent(
                sbom_id=sbom_id,
                project_id=job.project_id,
                application=app_name,
                release="1.0",
                environment="Production",
                target_type=job.target_type,
                target_locator=job.target_locator,
                name=comp.name,
                version=comp.version,
                component_type=comp.component_type,
                ecosystem=comp.ecosystem,
                purl=comp.purl,
                declared_license=comp.license or "MIT",
                concluded_license=comp.license or "MIT",
                dependency_scope=comp.dependency_scope,
                directness=comp.directness,
                install_path=comp.install_path,
                criticality="Medium",
                exposure="Public",
                scan_id=job.id,
                discovery_tool="Native Scanner",
                evidence_location=comp.evidence,
                confidence="High",
                last_verified=datetime.utcnow(),
                bom_ref=f"bom-ref-{comp.name}-{comp.version}",
                cbom_link_status="Candidate",
                remediation_status="Open",
                open_findings=0,
                max_open_risk=0.0
            )
            db.add(sc)
            comp_idx += 1

        # 4. Persist Cryptographic Assets with PQC evaluation
        crypto_idx = 1
        for ca in crypto_found:
            cbom_id = f"CBOM-{job.id[-3:]}-{crypto_idx:03d}"
            
            # Lookup algorithm reference
            algo_ref = db.query(CryptoAlgorithmReference).filter(
                CryptoAlgorithmReference.algorithm == ca.algorithm
            ).first()

            qv = algo_ref.quantum_vulnerable if algo_ref else ("Yes" if any(k in ca.algorithm for k in ["RSA", "ECDSA", "ECDH"]) else "No")
            transition = algo_ref.transition_status if algo_ref else "Standard"
            replacement = algo_ref.recommended_replacement if algo_ref else "ML-KEM / ML-DSA"

            hndl = calculate_hndl_exposure(qv, ca.use_case, 7.0, 5.0)
            p_sens, p_life, p_expo, p_crit, p_upg, p_score, sugg_prio = calculate_cbom_priority(
                quantum_vulnerable=qv,
                sensitivity="High",
                lifetime_years=7.0,
                exposure="Public Internet",
                criticality="High",
                upgrade_path="Software upgrade"
            )

            crypto_obj = CryptoAsset(
                cbom_id=cbom_id,
                project_id=job.project_id,
                asset_name=app_name,
                asset_category="Application" if not is_tls else "TLS endpoint",
                environment="Production",
                hosting_location="On-premises",
                crypto_asset_type=ca.crypto_asset_type,
                algorithm=ca.algorithm,
                key_length=ca.key_length or "2048 bits",
                use_case=ca.use_case,
                protocol_version=ca.protocol_version or "TLS 1.3",
                cipher_suite=ca.cipher_suite,
                library_version=ca.library_version or "OpenSSL 3.0",
                implementation_type="Protocol-negotiated" if is_tls else "Library call",
                location_evidence=ca.evidence,
                cert_subject_key_id=ca.cert_subject,
                trust_anchor=ca.trust_anchor,
                cert_expiration=datetime.strptime(ca.cert_expiration, "%Y-%m-%d %H:%M:%S") if ca.cert_expiration else None,
                key_storage_type="HSM" if is_tls else "Software keystore",
                key_state="active",
                data_sensitivity="High",
                data_protection_lifetime=7.0,
                exposure="Public Internet",
                system_remaining_life=8.0,
                criticality="High",
                vendor_dependency="OpenSSL",
                vendor_pqc_readiness="Under evaluation",
                upgrade_path="Software upgrade",
                quantum_vulnerable=qv,
                transition_status=transition,
                recommended_replacement=replacement,
                hndl_exposure=hndl,
                sensitivity_points=p_sens,
                lifetime_points=p_life,
                exposure_points=p_expo,
                criticality_points=p_crit,
                upgrade_points=p_upg,
                priority_score=p_score,
                suggested_priority=sugg_prio,
                migration_priority=sugg_prio,
                target_algorithm=replacement,
                migration_status="Planned",
                target_date=date(2028, 6, 30),
                discovery_source="Live TLS scan" if is_tls else "Source code analysis",
                confidence="High",
                last_verified=datetime.utcnow(),
                scan_id=job.id
            )
            db.add(crypto_obj)
            crypto_idx += 1

        db.commit()

        # 5. Run Correlation Engine
        corr_engine = CorrelationEngine(db)
        corr_links = corr_engine.correlate_project(job.project_id, job.id)
        log_lines.append(f"Correlation engine established {len(corr_links)} verified/candidate software-to-crypto relationships.")

        job.status = "completed"
        job.completed_at = datetime.utcnow()
        job.total_components = len(components_found)
        job.total_crypto = len(crypto_found)
        job.log_output = "\n".join(log_lines)
        db.commit()

    except Exception as e:
        job.status = "failed"
        job.completed_at = datetime.utcnow()
        job.error_message = str(e)
        job.log_output = "\n".join(log_lines + [f"Fatal scan error: {str(e)}"])
        db.commit()
