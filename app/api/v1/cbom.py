from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session
from typing import List, Dict, Any, Optional
from app.database.session import get_db
from app.models.entities import CryptoAsset, Certificate, CryptoKeyMetadata, CryptoAlgorithmReference, MigrationPlan

router = APIRouter(prefix="/cbom", tags=["CBOM Module"])

@router.get("/assets", response_model=Dict[str, Any])
def list_crypto_assets(
    project_id: Optional[str] = Query("PRJ-001"),
    crypto_type: Optional[str] = Query(None),
    quantum_vulnerable: Optional[str] = Query(None),
    priority: Optional[str] = Query(None),
    search: Optional[str] = Query(None),
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=100),
    db: Session = Depends(get_db)
):
    query = db.query(CryptoAsset).filter(CryptoAsset.project_id == project_id)

    if crypto_type and crypto_type != "All":
        query = query.filter(CryptoAsset.crypto_asset_type == crypto_type)
    if quantum_vulnerable and quantum_vulnerable != "All":
        query = query.filter(CryptoAsset.quantum_vulnerable == quantum_vulnerable)
    if priority and priority != "All":
        query = query.filter(CryptoAsset.migration_priority == priority)
    if search:
        s = f"%{search}%"
        query = query.filter(
            (CryptoAsset.algorithm.ilike(s)) | (CryptoAsset.cbom_id.ilike(s)) | (CryptoAsset.asset_name.ilike(s))
        )

    total = query.count()
    items = query.offset((page - 1) * page_size).limit(page_size).all()

    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "items": [
            {
                "id": ca.id,
                "cbom_id": ca.cbom_id,
                "asset_name": ca.asset_name,
                "asset_category": ca.asset_category,
                "business_owner": ca.business_owner,
                "technical_owner": ca.technical_owner,
                "environment": ca.environment,
                "hosting_location": ca.hosting_location,
                "crypto_asset_type": ca.crypto_asset_type,
                "algorithm": ca.algorithm,
                "key_length": ca.key_length,
                "use_case": ca.use_case,
                "protocol_version": ca.protocol_version,
                "cipher_suite": ca.cipher_suite,
                "library_version": ca.library_version,
                "implementation_type": ca.implementation_type,
                "location_evidence": ca.location_evidence,
                "cert_subject_key_id": ca.cert_subject_key_id,
                "trust_anchor": ca.trust_anchor,
                "cert_expiration": ca.cert_expiration.isoformat() if ca.cert_expiration else None,
                "days_to_expiry": ca.days_to_expiry,
                "key_storage_type": ca.key_storage_type,
                "key_state": ca.key_state,
                "fips_140_validation": ca.fips_140_validation,
                "data_sensitivity": ca.data_sensitivity,
                "data_protection_lifetime": ca.data_protection_lifetime,
                "exposure": ca.exposure,
                "system_remaining_life": ca.system_remaining_life,
                "criticality": ca.criticality,
                "vendor_dependency": ca.vendor_dependency,
                "vendor_pqc_readiness": ca.vendor_pqc_readiness,
                "upgrade_path": ca.upgrade_path,
                "quantum_vulnerable": ca.quantum_vulnerable,
                "transition_status": ca.transition_status,
                "recommended_replacement": ca.recommended_replacement,
                "hndl_exposure": ca.hndl_exposure,
                "priority_score": ca.priority_score,
                "suggested_priority": ca.suggested_priority,
                "migration_priority": ca.migration_priority,
                "target_algorithm": ca.target_algorithm,
                "migration_status": ca.migration_status,
                "discovery_source": ca.discovery_source,
                "confidence": ca.confidence,
                "notes": ca.notes
            }
            for ca in items
        ]
    }

@router.get("/certificates", response_model=List[Dict[str, Any]])
def list_certificates(project_id: Optional[str] = Query("PRJ-001"), db: Session = Depends(get_db)):
    certs = db.query(Certificate).filter(Certificate.project_id == project_id).all()
    return [
        {
            "id": c.id,
            "subject": c.subject,
            "issuer": c.issuer,
            "serial_number": c.serial_number,
            "fingerprint_sha256": c.fingerprint_sha256,
            "validity_start": c.validity_start.isoformat() if c.validity_start else None,
            "validity_end": c.validity_end.isoformat() if c.validity_end else None,
            "days_remaining": c.days_remaining,
            "signature_algorithm": c.signature_algorithm,
            "public_key_algorithm": c.public_key_algorithm,
            "public_key_size": c.public_key_size,
            "san_list": c.san_list,
            "associated_endpoint": c.associated_endpoint,
            "owner": c.owner,
            "renewal_status": c.renewal_status
            ,"cbom_id": c.cbom_id
            ,"asset_id": c.asset_id
            ,"certificate_type": c.certificate_type
            ,"common_name": c.common_name
            ,"chain_validation_status": c.chain_validation_status
            ,"revocation_status": c.revocation_status
            ,"hostname_validation_status": c.hostname_validation_status
            ,"trust_status": c.trust_status
            ,"renewal_owner": c.renewal_owner
            ,"last_verified": c.last_verified.isoformat() if c.last_verified else None
            ,"evidence_id": c.evidence_id
            ,"quantum_vulnerable": c.quantum_vulnerable
        }
        for c in certs
    ]

class CryptoAssetUpdate(BaseModel):
    migration_status: Optional[str] = None
    migration_priority: Optional[str] = None

@router.patch("/assets/{cbom_id}", response_model=Dict[str, Any])
def update_crypto_asset(cbom_id: str, data: CryptoAssetUpdate, db: Session = Depends(get_db)):
    ca = db.query(CryptoAsset).filter(CryptoAsset.cbom_id == cbom_id).first()
    if not ca:
        raise HTTPException(status_code=404, detail="Cryptographic asset not found.")
    if data.migration_status is not None:
        ca.migration_status = data.migration_status
    if data.migration_priority is not None:
        ca.migration_priority = data.migration_priority
    db.commit()
    return {"cbom_id": ca.cbom_id, "migration_status": ca.migration_status, "migration_priority": ca.migration_priority}

class CertUpdate(BaseModel):
    renewal_status: str

@router.patch("/certificates/{cert_id}", response_model=Dict[str, Any])
def update_certificate(cert_id: int, data: CertUpdate, db: Session = Depends(get_db)):
    c = db.query(Certificate).filter(Certificate.id == cert_id).first()
    if not c:
        raise HTTPException(status_code=404, detail="Certificate not found.")
    c.renewal_status = data.renewal_status
    db.commit()
    return {"id": c.id, "renewal_status": c.renewal_status}

@router.get("/keys", response_model=List[Dict[str, Any]])
def list_keys(project_id: Optional[str] = Query("PRJ-001"), db: Session = Depends(get_db)):
    keys = db.query(CryptoKeyMetadata).filter(CryptoKeyMetadata.project_id == project_id).all()
    return [
        {
            "id": k.id,
            "key_identifier": k.key_identifier,
            "algorithm": k.algorithm,
            "key_size": k.key_size,
            "purpose": k.purpose,
            "key_state": k.key_state,
            "storage_type": k.storage_type,
            "kms_reference": k.kms_reference,
            "rotation_status": k.rotation_status,
            "owner": k.owner
            ,"key_id": k.key_id
            ,"cbom_id": k.cbom_id
            ,"asset_id": k.asset_id
            ,"external_kms_hsm_id": k.external_kms_hsm_id
            ,"key_length_or_parameters": k.key_length_or_parameters
            ,"key_origin": k.key_origin
            ,"cloud_provider": k.cloud_provider
            ,"key_version": k.key_version
            ,"last_rotation_date": k.last_rotation_date.isoformat() if k.last_rotation_date else None
            ,"next_rotation_date": k.next_rotation_date.isoformat() if k.next_rotation_date else None
            ,"rotation_policy": k.rotation_policy
            ,"exportability_status": k.exportability_status
            ,"quantum_vulnerable_status": k.quantum_vulnerable_status
            ,"evidence_id": k.evidence_id
        }
        for k in keys
    ]

@router.get("/algorithms", response_model=List[Dict[str, Any]])
def list_algorithms(db: Session = Depends(get_db)):
    algos = db.query(CryptoAlgorithmReference).all()
    return [
        {
            "id": a.id,
            "algorithm": a.algorithm,
            "algorithm_type": a.algorithm_type,
            "primitive": a.primitive,
            "quantum_vulnerable": a.quantum_vulnerable,
            "main_threat": a.main_threat,
            "transition_status": a.transition_status,
            "recommended_replacement": a.recommended_replacement,
            "standard": a.standard
        }
        for a in algos
    ]

@router.get("/pqc", response_model=Dict[str, Any])
def get_pqc_readiness(project_id: Optional[str] = Query("PRJ-001"), db: Session = Depends(get_db)):
    assets = db.query(CryptoAsset).filter(CryptoAsset.project_id == project_id).all()
    
    total = len(assets)
    qv_count = sum(1 for a in assets if a.quantum_vulnerable == "Yes")
    qr_count = sum(1 for a in assets if a.quantum_vulnerable == "No")
    hndl_count = sum(1 for a in assets if a.hndl_exposure == "Yes")
    high_priority = sum(1 for a in assets if a.migration_priority == "High")

    return {
        "total_cryptographic_assets": total,
        "quantum_vulnerable_count": qv_count,
        "quantum_resistant_count": qr_count,
        "hndl_exposure_count": hndl_count,
        "high_priority_migrations": high_priority,
        "pqc_score": int(((qr_count) / max(total, 1)) * 100) if total else 0,
        "assets": [
            {
                "cbom_id": a.cbom_id,
                "algorithm": a.algorithm,
                "quantum_vulnerable": a.quantum_vulnerable,
                "hndl_exposure": a.hndl_exposure,
                "priority_score": a.priority_score,
                "suggested_priority": a.suggested_priority,
                "recommended_replacement": a.recommended_replacement,
                "target_algorithm": a.target_algorithm,
                "migration_status": a.migration_status
            }
            for a in assets
        ]
    }
