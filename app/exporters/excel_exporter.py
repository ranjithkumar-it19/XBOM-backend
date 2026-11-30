import io
import openpyxl
from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
from sqlalchemy.orm import Session
from app.models.entities import SoftwareComponent, CryptoAsset, SoftwareVulnerability, AssetRelationship, Certificate

def generate_enterprise_excel_bom(project_id: str, db: Session) -> io.BytesIO:
    wb = openpyxl.Workbook()
    # remove default sheet
    wb.remove(wb.active)

    header_font = Font(name="Calibri", size=11, bold=True, color="FFFFFF")
    header_fill_blue = PatternFill(start_color="1F4E79", end_color="1F4E79", fill_type="solid")
    header_fill_green = PatternFill(start_color="2E75B6", end_color="2E75B6", fill_type="solid")

    # 1. SBOM Inventory Sheet (41 columns)
    ws_sbom = wb.create_sheet(title="SBOM inventory")
    sbom_headers = [
        "SBOM ID", "Project ID", "Application", "Release", "Business owner",
        "Technical owner", "Environment", "Target type", "Target locator", "Artifact digest",
        "Component name", "Version", "Component type", "Ecosystem", "PURL",
        "CPE", "Supplier", "Declared license", "Concluded license", "License review",
        "Dependency scope", "Directness", "Install path", "Component hash", "Lifecycle",
        "Support end", "Criticality", "Exposure", "Scan ID", "Discovery tool",
        "Evidence location", "Confidence", "Last verified", "BOM reference", "CBOM link status",
        "Remediation owner", "Remediation status", "Target date", "Open findings", "Max open risk", "Notes"
    ]
    ws_sbom.append(sbom_headers)
    for col_idx in range(1, len(sbom_headers) + 1):
        cell = ws_sbom.cell(row=1, column=col_idx)
        cell.font = header_font
        cell.fill = header_fill_blue

    components = db.query(SoftwareComponent).filter(SoftwareComponent.project_id == project_id).all()
    for sc in components:
        ws_sbom.append([
            sc.sbom_id, sc.project_id, sc.application, sc.release, sc.business_owner,
            sc.technical_owner, sc.environment, sc.target_type, sc.target_locator, sc.artifact_digest,
            sc.name, sc.version, sc.component_type, sc.ecosystem, sc.purl,
            sc.cpe, sc.supplier, sc.declared_license, sc.concluded_license, sc.license_review,
            sc.dependency_scope, sc.directness, sc.install_path, sc.component_hash, sc.lifecycle,
            str(sc.support_end) if sc.support_end else "", sc.criticality, sc.exposure, sc.scan_id, sc.discovery_tool,
            sc.evidence_location, sc.confidence, sc.last_verified.strftime("%Y-%m-%d") if sc.last_verified else "",
            sc.bom_ref, sc.cbom_link_status, sc.remediation_owner, sc.remediation_status,
            str(sc.target_date) if sc.target_date else "", sc.open_findings, sc.max_open_risk, sc.notes
        ])

    # 2. CBOM Inventory Sheet (50 columns)
    ws_cbom = wb.create_sheet(title="CBOM inventory")
    cbom_headers = [
        "CBOM ID", "Asset name", "Asset category", "Business owner", "Technical owner",
        "Environment", "Hosting or location", "Crypto asset type", "Algorithm", "Key length or parameter set",
        "Use case", "Protocol and version", "Cipher suite, mode or padding", "Library or module and version", "Implementation type",
        "Location or evidence", "Certificate subject or key ID", "Trust anchor or issuing CA", "Certificate expiration", "Days to expiry",
        "Key storage type", "Key state", "FIPS 140 validation", "Data sensitivity", "Data protection lifetime (years)",
        "Exposure", "System remaining life (years)", "Criticality", "Vendor dependency", "Vendor PQC readiness",
        "Upgrade path", "Quantum vulnerable?", "Transition status", "Recommended replacement", "HNDL exposure",
        "Sensitivity points", "Lifetime points", "Exposure points", "Criticality points", "Upgrade points",
        "Priority score (0-100)", "Suggested priority", "Migration priority (final)", "Target algorithm or approach", "Migration status",
        "Target date", "Discovery source", "Confidence", "Last verified", "Notes"
    ]
    ws_cbom.append(cbom_headers)
    for col_idx in range(1, len(cbom_headers) + 1):
        cell = ws_cbom.cell(row=1, column=col_idx)
        cell.font = header_font
        cell.fill = header_fill_green

    crypto_assets = db.query(CryptoAsset).filter(CryptoAsset.project_id == project_id).all()
    for ca in crypto_assets:
        ws_cbom.append([
            ca.cbom_id, ca.asset_name, ca.asset_category, ca.business_owner, ca.technical_owner,
            ca.environment, ca.hosting_location, ca.crypto_asset_type, ca.algorithm, ca.key_length,
            ca.use_case, ca.protocol_version, ca.cipher_suite, ca.library_version, ca.implementation_type,
            ca.location_evidence, ca.cert_subject_key_id, ca.trust_anchor,
            ca.cert_expiration.strftime("%Y-%m-%d") if ca.cert_expiration else "", ca.days_to_expiry,
            ca.key_storage_type, ca.key_state, ca.fips_140_validation, ca.data_sensitivity, ca.data_protection_lifetime,
            ca.exposure, ca.system_remaining_life, ca.criticality, ca.vendor_dependency, ca.vendor_pqc_readiness,
            ca.upgrade_path, ca.quantum_vulnerable, ca.transition_status, ca.recommended_replacement, ca.hndl_exposure,
            ca.sensitivity_points, ca.lifetime_points, ca.exposure_points, ca.criticality_points, ca.upgrade_points,
            ca.priority_score, ca.suggested_priority, ca.migration_priority, ca.target_algorithm, ca.migration_status,
            str(ca.target_date) if ca.target_date else "", ca.discovery_source, ca.confidence,
            ca.last_verified.strftime("%Y-%m-%d") if ca.last_verified else "", ca.notes
        ])

    # 3. SBOM CBOM Mapping (Relationships)
    ws_map = wb.create_sheet(title="SBOM CBOM mapping")
    map_headers = ["Mapping ID", "Project ID", "Source (SBOM/Component)", "Target (CBOM/Crypto)", "Relationship", "Status", "Confidence", "Evidence", "Discovered"]
    ws_map.append(map_headers)
    for col_idx in range(1, len(map_headers) + 1):
        cell = ws_map.cell(row=1, column=col_idx)
        cell.font = header_font
        cell.fill = header_fill_blue

    rels = db.query(AssetRelationship).filter(AssetRelationship.project_id == project_id).all()
    for r in rels:
        ws_map.append([
            r.relationship_id, r.project_id, r.source_id, r.target_id, r.relationship_type,
            r.status, r.confidence, r.evidence, r.discovery_source
        ])

    stream = io.BytesIO()
    wb.save(stream)
    stream.seek(0)
    return stream
