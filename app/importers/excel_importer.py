import openpyxl
from datetime import datetime, date
from typing import Dict, Any, List, Tuple
from sqlalchemy.orm import Session
from app.models.entities import SoftwareComponent, CryptoAsset, SoftwareVulnerability

def preview_excel_import(file_path: str) -> Dict[str, Any]:
    wb = openpyxl.load_workbook(file_path, data_only=True)
    sheets = wb.sheetnames
    
    detected_type = "Unknown"
    if "CBOM inventory" in sheets:
        detected_type = "CBOM"
    elif "SBOM inventory" in sheets:
        detected_type = "SBOM"

    summary = {
        "detected_type": detected_type,
        "sheets": sheets,
        "valid_rows": 0,
        "invalid_rows": 0,
        "warnings": [],
        "sample_records": []
    }

    if detected_type == "CBOM":
        sheet = wb["CBOM inventory"]
        # Header is at row 2
        for r in range(3, min(sheet.max_row + 1, 503)):
            cbom_id = sheet.cell(r, 1).value
            asset_name = sheet.cell(r, 2).value
            algo = sheet.cell(r, 9).value
            if not cbom_id and not asset_name:
                continue
            if cbom_id and algo:
                summary["valid_rows"] += 1
                if len(summary["sample_records"]) < 5:
                    summary["sample_records"].append({
                        "cbom_id": str(cbom_id),
                        "asset_name": str(asset_name),
                        "algorithm": str(algo),
                        "use_case": str(sheet.cell(r, 11).value or "")
                    })
            else:
                summary["invalid_rows"] += 1
                summary["warnings"].append(f"Row {r}: Missing CBOM ID or Algorithm.")

    elif detected_type == "SBOM":
        sheet = wb["SBOM inventory"]
        # Header is at row 1
        for r in range(2, min(sheet.max_row + 1, 502)):
            sbom_id = sheet.cell(r, 1).value
            name = sheet.cell(r, 11).value
            ver = sheet.cell(r, 12).value
            if not sbom_id and not name:
                continue
            if sbom_id and name and ver:
                summary["valid_rows"] += 1
                if len(summary["sample_records"]) < 5:
                    summary["sample_records"].append({
                        "sbom_id": str(sbom_id),
                        "name": str(name),
                        "version": str(ver),
                        "ecosystem": str(sheet.cell(r, 14).value or "")
                    })
            else:
                summary["invalid_rows"] += 1
                summary["warnings"].append(f"Row {r}: Missing SBOM ID, Component Name, or Version.")

    return summary

def commit_excel_import(file_path: str, project_id: str, db: Session) -> Dict[str, Any]:
    wb = openpyxl.load_workbook(file_path, data_only=True)
    sheets = wb.sheetnames
    
    imported_count = 0
    if "SBOM inventory" in sheets:
        sheet = wb["SBOM inventory"]
        for r in range(2, sheet.max_row + 1):
            sbom_id = sheet.cell(r, 1).value
            name = sheet.cell(r, 11).value
            ver = sheet.cell(r, 12).value
            if not sbom_id or not name or not ver:
                continue
            
            existing = db.query(SoftwareComponent).filter(
                SoftwareComponent.project_id == project_id,
                SoftwareComponent.sbom_id == str(sbom_id)
            ).first()

            if not existing:
                sc = SoftwareComponent(
                    sbom_id=str(sbom_id),
                    project_id=project_id,
                    application=str(sheet.cell(r, 3).value or "Payment Gateway"),
                    release=str(sheet.cell(r, 4).value or "1.0"),
                    business_owner=str(sheet.cell(r, 5).value or ""),
                    technical_owner=str(sheet.cell(r, 6).value or ""),
                    environment=str(sheet.cell(r, 7).value or "Production"),
                    target_type=str(sheet.cell(r, 8).value or "Container"),
                    target_locator=str(sheet.cell(r, 9).value or ""),
                    artifact_digest=str(sheet.cell(r, 10).value or ""),
                    name=str(name),
                    version=str(ver),
                    component_type=str(sheet.cell(r, 13).value or "Library"),
                    ecosystem=str(sheet.cell(r, 14).value or "generic"),
                    purl=str(sheet.cell(r, 15).value or f"pkg:generic/{name}@{ver}"),
                    cpe=str(sheet.cell(r, 16).value or ""),
                    supplier=str(sheet.cell(r, 17).value or ""),
                    declared_license=str(sheet.cell(r, 18).value or "MIT"),
                    concluded_license=str(sheet.cell(r, 19).value or "MIT"),
                    license_review=str(sheet.cell(r, 20).value or "Pending"),
                    dependency_scope=str(sheet.cell(r, 21).value or "Runtime"),
                    directness=str(sheet.cell(r, 22).value or "Direct"),
                    install_path=str(sheet.cell(r, 23).value or ""),
                    component_hash=str(sheet.cell(r, 24).value or ""),
                    lifecycle=str(sheet.cell(r, 25).value or "Active"),
                    criticality=str(sheet.cell(r, 27).value or "Medium"),
                    exposure=str(sheet.cell(r, 28).value or "Public"),
                    scan_id="EXCEL-IMPORT",
                    discovery_tool=str(sheet.cell(r, 30).value or "Excel Importer"),
                    evidence_location=str(sheet.cell(r, 31).value or ""),
                    confidence=str(sheet.cell(r, 32).value or "High"),
                    last_verified=datetime.utcnow(),
                    bom_ref=str(sheet.cell(r, 34).value or f"bom-ref-{name}-{ver}"),
                    cbom_link_status=str(sheet.cell(r, 35).value or "Candidate"),
                    remediation_owner=str(sheet.cell(r, 36).value or ""),
                    remediation_status=str(sheet.cell(r, 37).value or "Open"),
                    notes=str(sheet.cell(r, 41).value or "")
                )
                db.add(sc)
                imported_count += 1

    if "CBOM inventory" in sheets:
        sheet = wb["CBOM inventory"]
        for r in range(3, sheet.max_row + 1):
            cbom_id = sheet.cell(r, 1).value
            asset_name = sheet.cell(r, 2).value
            algo = sheet.cell(r, 9).value
            if not cbom_id or not algo:
                continue

            existing = db.query(CryptoAsset).filter(
                CryptoAsset.project_id == project_id,
                CryptoAsset.cbom_id == str(cbom_id)
            ).first()

            if not existing:
                ca = CryptoAsset(
                    cbom_id=str(cbom_id),
                    project_id=project_id,
                    asset_name=str(asset_name or "Payment Gateway"),
                    asset_category=str(sheet.cell(r, 3).value or "Application"),
                    business_owner=str(sheet.cell(r, 4).value or ""),
                    technical_owner=str(sheet.cell(r, 5).value or ""),
                    environment=str(sheet.cell(r, 6).value or "Production"),
                    hosting_location=str(sheet.cell(r, 7).value or "On-premises"),
                    crypto_asset_type=str(sheet.cell(r, 8).value or "algorithm"),
                    algorithm=str(algo),
                    key_length=str(sheet.cell(r, 10).value or "2048 bits"),
                    use_case=str(sheet.cell(r, 11).value or "Authentication"),
                    protocol_version=str(sheet.cell(r, 12).value or "TLS 1.2"),
                    cipher_suite=str(sheet.cell(r, 13).value or ""),
                    library_version=str(sheet.cell(r, 14).value or ""),
                    implementation_type=str(sheet.cell(r, 15).value or "Configuration-driven"),
                    location_evidence=str(sheet.cell(r, 16).value or ""),
                    cert_subject_key_id=str(sheet.cell(r, 17).value or ""),
                    trust_anchor=str(sheet.cell(r, 18).value or ""),
                    days_to_expiry=int(sheet.cell(r, 20).value) if isinstance(sheet.cell(r, 20).value, (int, float)) else 90,
                    key_storage_type=str(sheet.cell(r, 21).value or "Software keystore"),
                    key_state=str(sheet.cell(r, 22).value or "active"),
                    fips_140_validation=str(sheet.cell(r, 23).value or "None"),
                    data_sensitivity=str(sheet.cell(r, 24).value or "High"),
                    data_protection_lifetime=float(sheet.cell(r, 25).value or 7.0),
                    exposure=str(sheet.cell(r, 26).value or "Public Internet"),
                    system_remaining_life=float(sheet.cell(r, 27).value or 8.0),
                    criticality=str(sheet.cell(r, 28).value or "High"),
                    vendor_dependency=str(sheet.cell(r, 29).value or ""),
                    vendor_pqc_readiness=str(sheet.cell(r, 30).value or "Not yet asked"),
                    upgrade_path=str(sheet.cell(r, 31).value or "Software upgrade"),
                    quantum_vulnerable=str(sheet.cell(r, 32).value or "Yes"),
                    transition_status=str(sheet.cell(r, 33).value or "Standard"),
                    recommended_replacement=str(sheet.cell(r, 34).value or "ML-KEM"),
                    hndl_exposure=str(sheet.cell(r, 35).value or "No"),
                    priority_score=int(sheet.cell(r, 41).value or 70) if isinstance(sheet.cell(r, 41).value, (int, float)) else 70,
                    suggested_priority=str(sheet.cell(r, 42).value or "High"),
                    migration_priority=str(sheet.cell(r, 43).value or "High"),
                    target_algorithm=str(sheet.cell(r, 44).value or "ML-KEM"),
                    migration_status=str(sheet.cell(r, 45).value or "Planned"),
                    discovery_source=str(sheet.cell(r, 47).value or "Excel Import"),
                    confidence=str(sheet.cell(r, 48).value or "High"),
                    last_verified=datetime.utcnow(),
                    notes=str(sheet.cell(r, 50).value or "")
                )
                db.add(ca)
                imported_count += 1

    db.commit()
    return {"status": "success", "imported_count": imported_count}
