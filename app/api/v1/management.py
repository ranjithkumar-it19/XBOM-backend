from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session
from typing import Optional
from datetime import datetime
import ipaddress
import uuid

from app.database.session import get_db
from app.models.entities import (
    AssetRelease,
    Deployment,
    ScanTarget,
    CryptoProtocolObservation,
    CryptoAgilityAssessment,
    CryptoDataFlow,
    PqcMigrationValidation,
    CryptoPolicy,
    CryptoPolicyAssessment,
    NotificationPreference,
    NotificationDelivery,
    ComplianceAssessment,
)
from app.modules.integrations.registry import IntegrationRegistry
from app.modules.integrations.scheduler import queue_deduplicated_notifications
from app.modules.integrations.attestation import verify_artifact_digest, cosign_verify
from app.modules.integrations.cloud_metadata import aws_kms_status, azure_key_vault_status, gcp_kms_status

router = APIRouter(prefix="/management", tags=["X-BOM Management"])

@router.get("/integration-capabilities")
def integration_capabilities():
    return IntegrationRegistry().status()


class ReleaseCreate(BaseModel):
    asset_id: str
    release_version: str
    build_id: Optional[str] = None
    commit_hash: Optional[str] = None
    artifact_digest: Optional[str] = None


class TargetCreate(BaseModel):
    project_id: str
    asset_id: Optional[str] = None
    target_type: str
    target_locator: str
    branch_or_tag: Optional[str] = None
    artifact_digest: Optional[str] = None
    connection_id: Optional[str] = None
    scan_scope: Optional[str] = None
    authorization_status: str = "Unverified"


class ProtocolCreate(BaseModel):
    project_id: str
    asset_id: Optional[str] = None
    endpoint: Optional[str] = None
    port: Optional[int] = None
    protocol_name: str
    protocol_version: Optional[str] = None
    observation_type: str = "Unknown"
    cipher_suite: Optional[str] = None
    key_establishment_algorithm: Optional[str] = None
    signature_algorithm: Optional[str] = None
    encryption_algorithm: Optional[str] = None
    hash_algorithm: Optional[str] = None
    evidence_id: Optional[str] = None


class PolicyCreate(BaseModel):
    project_id: Optional[str] = None
    policy_name: str
    policy_version: str = "1"
    standard_reference: Optional[str] = None
    algorithm: Optional[str] = None
    permitted_parameters: Optional[list] = None
    permitted_usage: Optional[list] = None
    usage_restrictions: Optional[str] = None
    exception_eligible: bool = False

class AgilityCreate(BaseModel):
    project_id: str
    cbom_id: Optional[str] = None
    configurable: str = "Unknown"
    hardcoded_algorithms: Optional[list] = None
    library_replacement: str = "Unknown"
    protocol_upgrade: str = "Unknown"
    key_rotation: str = "Unknown"
    vendor_dependencies: Optional[list] = None
    pqc_library_availability: str = "Unknown"
    source_availability: str = "Unknown"
    migration_complexity: str = "Unknown"
    estimated_effort: Optional[str] = None
    testing_readiness: str = "Unknown"
    interoperability_requirements: Optional[list] = None
    operational_constraints: Optional[list] = None
    migration_blockers: Optional[list] = None
    evidence_ids: Optional[list] = None
    recommended_improvements: Optional[list] = None
    assessment_owner: Optional[str] = None

class DataFlowCreate(BaseModel):
    project_id: str
    source_asset_id: Optional[str] = None
    destination_asset_id: Optional[str] = None
    data_classification: Optional[str] = None
    data_state: str
    protection_purpose: Optional[str] = None
    cryptographic_asset_id: Optional[str] = None
    protocol_id: Optional[str] = None
    protection_lifetime: Optional[float] = None
    exposure: Optional[str] = None
    hndl_applicable: str = "Unknown"
    evidence_id: Optional[str] = None

class MigrationValidationCreate(BaseModel):
    project_id: str
    migration_task_id: Optional[str] = None
    previous_algorithm: Optional[str] = None
    target_algorithm: Optional[str] = None
    observed_algorithm: Optional[str] = None
    pqc_parameter_set: Optional[str] = None
    hybrid_or_standalone: str = "Unknown"
    compatibility_test: str = "Unknown"
    performance_test: str = "Unknown"
    security_test: str = "Unknown"
    fallback_assessment: str = "Unknown"
    rescan_id: Optional[str] = None
    evidence_id: Optional[str] = None

class NotificationCreate(BaseModel):
    project_id: str
    event_type: str
    threshold: Optional[dict] = None
    enabled: bool = True


@router.post("/releases", status_code=201)
def create_release(data: ReleaseCreate, db: Session = Depends(get_db)):
    item = AssetRelease(
        release_id=f"REL-{uuid.uuid4().hex[:10].upper()}",
        asset_id=data.asset_id,
        release_version=data.release_version,
        build_id=data.build_id,
        commit_hash=data.commit_hash,
        artifact_digest=data.artifact_digest,
        creation_timestamp=datetime.utcnow(),
    )
    db.add(item)
    db.commit()
    db.refresh(item)
    return {"release_id": item.release_id, "asset_id": item.asset_id, "release_version": item.release_version}


@router.get("/releases")
def list_releases(asset_id: Optional[str] = Query(None), db: Session = Depends(get_db)):
    query = db.query(AssetRelease)
    if asset_id:
        query = query.filter(AssetRelease.asset_id == asset_id)
    return [
        {
            "release_id": item.release_id,
            "asset_id": item.asset_id,
            "release_version": item.release_version,
            "build_id": item.build_id,
            "commit_hash": item.commit_hash,
            "artifact_digest": item.artifact_digest,
        }
        for item in query.all()
    ]


@router.post("/scan-targets", status_code=201)
def create_scan_target(data: TargetCreate, db: Session = Depends(get_db)):
    if data.authorization_status != "Authorized":
        raise HTTPException(status_code=422, detail="Scan target must be explicitly authorized.")
    item = ScanTarget(
        target_id=f"TGT-{uuid.uuid4().hex[:10].upper()}",
        project_id=data.project_id,
        asset_id=data.asset_id,
        target_type=data.target_type,
        target_locator=data.target_locator,
        branch_or_tag=data.branch_or_tag,
        artifact_digest=data.artifact_digest,
        connection_id=data.connection_id,
        scan_scope=data.scan_scope,
        authorization_status=data.authorization_status,
        enabled_status=True,
    )
    db.add(item)
    db.commit()
    db.refresh(item)
    return {"target_id": item.target_id, "authorization_status": item.authorization_status}


@router.get("/scan-targets")
def list_scan_targets(project_id: Optional[str] = Query(None), db: Session = Depends(get_db)):
    query = db.query(ScanTarget)
    if project_id:
        query = query.filter(ScanTarget.project_id == project_id)
    return [
        {
            "target_id": item.target_id,
            "project_id": item.project_id,
            "asset_id": item.asset_id,
            "target_type": item.target_type,
            "target_locator": item.target_locator,
            "authorization_status": item.authorization_status,
            "enabled_status": item.enabled_status,
        }
        for item in query.all()
    ]


@router.post("/protocol-observations", status_code=201)
def create_protocol(data: ProtocolCreate, db: Session = Depends(get_db)):
    item = CryptoProtocolObservation(
        observation_id=f"PROT-{uuid.uuid4().hex[:10].upper()}",
        project_id=data.project_id,
        asset_id=data.asset_id,
        endpoint=data.endpoint,
        port=data.port,
        protocol_name=data.protocol_name,
        protocol_version=data.protocol_version,
        observation_type=data.observation_type,
        cipher_suite=data.cipher_suite,
        key_establishment_algorithm=data.key_establishment_algorithm,
        signature_algorithm=data.signature_algorithm,
        encryption_algorithm=data.encryption_algorithm,
        hash_algorithm=data.hash_algorithm,
        evidence_id=data.evidence_id,
        last_scanned=datetime.utcnow(),
    )
    db.add(item)
    db.commit()
    db.refresh(item)
    return {"observation_id": item.observation_id, "protocol_name": item.protocol_name}


@router.get("/protocol-observations")
def list_protocols(project_id: Optional[str] = Query(None), db: Session = Depends(get_db)):
    query = db.query(CryptoProtocolObservation)
    if project_id:
        query = query.filter(CryptoProtocolObservation.project_id == project_id)
    return [
        {
            "observation_id": item.observation_id,
            "asset_id": item.asset_id,
            "endpoint": item.endpoint,
            "port": item.port,
            "protocol_name": item.protocol_name,
            "protocol_version": item.protocol_version,
            "observation_type": item.observation_type,
            "key_establishment_algorithm": item.key_establishment_algorithm,
            "evidence_id": item.evidence_id,
        }
        for item in query.all()
    ]


@router.post("/crypto-policies", status_code=201)
def create_crypto_policy(data: PolicyCreate, db: Session = Depends(get_db)):
    item = CryptoPolicy(
        policy_id=f"CPOL-{uuid.uuid4().hex[:10].upper()}",
        project_id=data.project_id,
        policy_name=data.policy_name,
        policy_version=data.policy_version,
        standard_reference=data.standard_reference,
        algorithm=data.algorithm,
        permitted_parameters=data.permitted_parameters,
        permitted_usage=data.permitted_usage,
        usage_restrictions=data.usage_restrictions,
        exception_eligible=data.exception_eligible,
    )
    db.add(item)
    db.commit()
    db.refresh(item)
    return {"policy_id": item.policy_id, "policy_name": item.policy_name}


@router.get("/crypto-policies")
def list_crypto_policies(
    project_id: Optional[str] = Query(None),
    db: Session = Depends(get_db),
):
    query = db.query(CryptoPolicy)
    if project_id:
        query = query.filter(CryptoPolicy.project_id == project_id)
    return [
        {
            "policy_id": item.policy_id,
            "project_id": item.project_id,
            "policy_name": item.policy_name,
            "policy_version": item.policy_version,
            "standard_reference": item.standard_reference,
            "algorithm": item.algorithm,
            "permitted_parameters": item.permitted_parameters,
            "permitted_usage": item.permitted_usage,
            "exception_eligible": item.exception_eligible,
            "is_active": item.is_active,
        }
        for item in query.all()
    ]

@router.post("/crypto-agility", status_code=201)
def create_crypto_agility(data: AgilityCreate, db: Session = Depends(get_db)):
    item = CryptoAgilityAssessment(
        assessment_id=f"AG-{uuid.uuid4().hex[:10].upper()}",
        project_id=data.project_id,
        cbom_id=data.cbom_id,
        configurable=data.configurable,
        hardcoded_algorithms=data.hardcoded_algorithms,
        library_replacement=data.library_replacement,
        protocol_upgrade=data.protocol_upgrade,
        key_rotation=data.key_rotation,
        vendor_dependencies=data.vendor_dependencies,
        pqc_library_availability=data.pqc_library_availability,
        source_availability=data.source_availability,
        migration_complexity=data.migration_complexity,
        estimated_effort=data.estimated_effort,
        testing_readiness=data.testing_readiness,
        interoperability_requirements=data.interoperability_requirements,
        operational_constraints=data.operational_constraints,
        migration_blockers=data.migration_blockers,
        evidence_ids=data.evidence_ids,
        recommended_improvements=data.recommended_improvements,
        assessment_owner=data.assessment_owner,
    )
    db.add(item)
    db.commit()
    db.refresh(item)
    return {"assessment_id": item.assessment_id, "migration_complexity": item.migration_complexity}

@router.get("/crypto-agility")
def list_crypto_agility(project_id: Optional[str] = Query(None), db: Session = Depends(get_db)):
    query = db.query(CryptoAgilityAssessment)
    if project_id:
        query = query.filter(CryptoAgilityAssessment.project_id == project_id)
    return [
        {
            "assessment_id": item.assessment_id,
            "project_id": item.project_id,
            "cbom_id": item.cbom_id,
            "configurable": item.configurable,
            "migration_complexity": item.migration_complexity,
            "migration_blockers": item.migration_blockers,
            "recommended_improvements": item.recommended_improvements,
            "assessment_owner": item.assessment_owner,
        }
        for item in query.all()
    ]

@router.post("/data-flows", status_code=201)
def create_data_flow(data: DataFlowCreate, db: Session = Depends(get_db)):
    item = CryptoDataFlow(
        data_flow_id=f"FLOW-{uuid.uuid4().hex[:10].upper()}",
        project_id=data.project_id,
        source_asset_id=data.source_asset_id,
        destination_asset_id=data.destination_asset_id,
        data_classification=data.data_classification,
        data_state=data.data_state,
        protection_purpose=data.protection_purpose,
        cryptographic_asset_id=data.cryptographic_asset_id,
        protocol_id=data.protocol_id,
        protection_lifetime=data.protection_lifetime,
        exposure=data.exposure,
        hndl_applicable=data.hndl_applicable,
        evidence_id=data.evidence_id,
    )
    db.add(item)
    db.commit()
    db.refresh(item)
    return {"data_flow_id": item.data_flow_id, "hndl_applicable": item.hndl_applicable}

@router.get("/data-flows")
def list_data_flows(project_id: Optional[str] = Query(None), db: Session = Depends(get_db)):
    query = db.query(CryptoDataFlow)
    if project_id:
        query = query.filter(CryptoDataFlow.project_id == project_id)
    return [
        {
            "data_flow_id": item.data_flow_id,
            "source_asset_id": item.source_asset_id,
            "destination_asset_id": item.destination_asset_id,
            "data_state": item.data_state,
            "cryptographic_asset_id": item.cryptographic_asset_id,
            "hndl_applicable": item.hndl_applicable,
            "evidence_id": item.evidence_id,
        }
        for item in query.all()
    ]

@router.post("/migration-validations", status_code=201)
def create_migration_validation(data: MigrationValidationCreate, db: Session = Depends(get_db)):
    item = PqcMigrationValidation(
        validation_id=f"VAL-{uuid.uuid4().hex[:10].upper()}",
        project_id=data.project_id,
        migration_task_id=data.migration_task_id,
        previous_algorithm=data.previous_algorithm,
        target_algorithm=data.target_algorithm,
        observed_algorithm=data.observed_algorithm,
        pqc_parameter_set=data.pqc_parameter_set,
        hybrid_or_standalone=data.hybrid_or_standalone,
        compatibility_test=data.compatibility_test,
        performance_test=data.performance_test,
        security_test=data.security_test,
        fallback_assessment=data.fallback_assessment,
        rescan_id=data.rescan_id,
        evidence_id=data.evidence_id,
        validation_status="Pending",
    )
    db.add(item)
    db.commit()
    db.refresh(item)
    return {"validation_id": item.validation_id, "validation_status": item.validation_status}

@router.post("/notification-preferences", status_code=201)
def create_notification_preference(data: NotificationCreate, db: Session = Depends(get_db)):
    item = NotificationPreference(
        preference_id=f"NP-{uuid.uuid4().hex[:10].upper()}",
        project_id=data.project_id,
        event_type=data.event_type,
        threshold=data.threshold,
        enabled=data.enabled,
    )
    db.add(item)
    db.commit()
    db.refresh(item)
    return {"preference_id": item.preference_id, "event_type": item.event_type, "enabled": item.enabled}

@router.get("/notification-preferences")
def list_notification_preferences(project_id: Optional[str] = Query(None), db: Session = Depends(get_db)):
    query = db.query(NotificationPreference)
    if project_id:
        query = query.filter(NotificationPreference.project_id == project_id)
    return [
        {
            "preference_id": item.preference_id,
            "project_id": item.project_id,
            "event_type": item.event_type,
            "threshold": item.threshold,
            "enabled": item.enabled,
            "deduplication_window_minutes": item.deduplication_window_minutes,
        }
        for item in query.all()
    ]

@router.get("/notification-deliveries")
def list_notification_deliveries(project_id: Optional[str] = Query(None), db: Session = Depends(get_db)):
    query = db.query(NotificationDelivery)
    if project_id:
        query = query.filter(NotificationDelivery.project_id == project_id)
    return [
        {
            "delivery_id": item.delivery_id,
            "preference_id": item.preference_id,
            "project_id": item.project_id,
            "event_type": item.event_type,
            "message": item.message,
            "delivery_status": item.delivery_status,
            "delivery_timestamp": item.delivery_timestamp.isoformat() if item.delivery_timestamp else None,
            "correlation_id": item.correlation_id,
        }
        for item in query.order_by(NotificationDelivery.delivery_timestamp.desc()).all()
    ]

class ReassessmentRequest(BaseModel):
    project_id: str
    event_type: str = "scheduled_reassessment"
    message: str = "Scheduled reassessment queued for real inventory and advisory refresh."

@router.post("/reassessment", status_code=202)
def queue_reassessment(data: ReassessmentRequest, db: Session = Depends(get_db)):
    queue_deduplicated_notifications(
        db,
        data.event_type,
        data.project_id,
        data.message,
    )
    return {
        "status": "Queued",
        "project_id": data.project_id,
        "event_type": data.event_type,
    }

class DigestVerificationRequest(BaseModel):
    observed_hash: str
    expected_hash: str
    algorithm: str = "sha256"

@router.post("/integrity/digest")
def verify_digest(data: DigestVerificationRequest):
    return verify_artifact_digest(data.observed_hash, data.expected_hash, data.algorithm)

@router.get("/cloud-kms/status")
def cloud_kms_status():
    return {
        "AWS": aws_kms_status(),
        "Azure": azure_key_vault_status(),
        "GCP": gcp_kms_status(),
    }

class DeploymentCreate(BaseModel):
    release_id: str
    asset_id: str
    environment: str
    location: Optional[str] = None
    deployment_timestamp: Optional[datetime] = None
    status: str = "Unknown"

@router.post("/deployments", status_code=201)
def create_deployment(data: DeploymentCreate, db: Session = Depends(get_db)):
    item = Deployment(
        deployment_id=f"DEP-{uuid.uuid4().hex[:10].upper()}",
        release_id=data.release_id,
        asset_id=data.asset_id,
        environment=data.environment,
        location=data.location,
        deployment_timestamp=data.deployment_timestamp,
        status=data.status,
    )
    db.add(item)
    db.commit()
    db.refresh(item)
    return {"deployment_id": item.deployment_id, "status": item.status}

@router.get("/deployments")
def list_deployments(asset_id: Optional[str] = Query(None), db: Session = Depends(get_db)):
    query = db.query(Deployment)
    if asset_id:
        query = query.filter(Deployment.asset_id == asset_id)
    return [
        {
            "deployment_id": item.deployment_id,
            "release_id": item.release_id,
            "asset_id": item.asset_id,
            "environment": item.environment,
            "location": item.location,
            "deployment_timestamp": item.deployment_timestamp.isoformat() if item.deployment_timestamp else None,
            "status": item.status,
        }
        for item in query.all()
    ]

class ComplianceCreate(BaseModel):
    project_id: str
    policy_reference: str
    compliance_result: str = "Unknown"
    exception_reason: Optional[str] = None
    evidence_id: Optional[str] = None
    assessed_by: Optional[str] = None

@router.post("/compliance-assessments", status_code=201)
def create_compliance_assessment(data: ComplianceCreate, db: Session = Depends(get_db)):
    item = ComplianceAssessment(
        assessment_id=f"COMP-{uuid.uuid4().hex[:10].upper()}",
        project_id=data.project_id,
        policy_reference=data.policy_reference,
        compliance_result=data.compliance_result,
        exception_reason=data.exception_reason,
        evidence_id=data.evidence_id,
        assessed_by=data.assessed_by,
    )
    db.add(item)
    db.commit()
    db.refresh(item)
    return {"assessment_id": item.assessment_id, "compliance_result": item.compliance_result}

@router.get("/compliance-assessments")
def list_compliance_assessments(project_id: Optional[str] = Query(None), db: Session = Depends(get_db)):
    query = db.query(ComplianceAssessment)
    if project_id:
        query = query.filter(ComplianceAssessment.project_id == project_id)
    return [
        {
            "assessment_id": item.assessment_id,
            "project_id": item.project_id,
            "policy_reference": item.policy_reference,
            "compliance_result": item.compliance_result,
            "exception_reason": item.exception_reason,
            "evidence_id": item.evidence_id,
            "assessment_timestamp": item.assessment_timestamp.isoformat() if item.assessment_timestamp else None,
            "assessed_by": item.assessed_by,
        }
        for item in query.all()
    ]
