from sqlalchemy import Column, Integer, String, Float, Boolean, DateTime, Date, Text, JSON, ForeignKey, func
from sqlalchemy.orm import relationship
from app.database.session import Base
from datetime import datetime

class Project(Base):
    __tablename__ = "projects"
    
    id = Column(String(64), primary_key=True, index=True) # e.g. "PRJ-001"
    name = Column(String(255), nullable=False)
    description = Column(Text, nullable=True)
    business_owner = Column(String(255), nullable=True)
    technical_owner = Column(String(255), nullable=True)
    organization = Column(String(255), default="Enterprise")
    business_unit = Column(String(255), nullable=True)
    criticality = Column(String(32), default="Medium")
    status = Column(String(32), default="Active")
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

class Asset(Base):
    __tablename__ = "assets"
    
    id = Column(String(64), primary_key=True, index=True) # e.g. "ASSET-001"
    project_id = Column(String(64), ForeignKey("projects.id"), nullable=False, index=True)
    name = Column(String(255), nullable=False)
    category = Column(String(64), nullable=False) # One of 17 asset categories
    business_owner = Column(String(255), nullable=True)
    technical_owner = Column(String(255), nullable=True)
    organization = Column(String(255), default="Enterprise")
    environment = Column(String(64), default="Production")
    hosting_location = Column(String(128), default="On-premises")
    source_repository = Column(String(512), nullable=True)
    deployment_info = Column(String(512), nullable=True)
    business_criticality = Column(String(32), default="High")
    exposure = Column(String(32), default="Public")
    lifecycle_status = Column(String(32), default="Active")
    scan_authorization = Column(Boolean, default=True)
    last_discovered_date = Column(DateTime, nullable=True)
    last_verified_date = Column(DateTime, nullable=True)
    external_cmdb_ref = Column(String(128), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

class ScanConnection(Base):
    __tablename__ = "scan_connections"
    
    id = Column(String(64), primary_key=True, index=True)
    name = Column(String(255), nullable=False)
    connection_type = Column(String(64), nullable=False) # GitHub, GitLab, Container Registry, SSH, AWS, etc.
    auth_method = Column(String(64), nullable=False) # Token, SSH Key, IAM, Basic
    authorized_scope = Column(String(255), nullable=True)
    vault_reference = Column(String(255), nullable=True)
    secret_manager_ref = Column(String(255), nullable=True)
    owner = Column(String(255), nullable=True)
    expiration = Column(DateTime, nullable=True)
    status = Column(String(32), default="Active") # Active, Disabled, Expired, Revoked
    last_tested = Column(DateTime, nullable=True)
    last_used = Column(DateTime, nullable=True)
    notes = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

class ScanJob(Base):
    __tablename__ = "scan_jobs"
    
    id = Column(String(64), primary_key=True, index=True) # e.g. "SCAN-001"
    project_id = Column(String(64), ForeignKey("projects.id"), nullable=False, index=True)
    asset_id = Column(String(64), ForeignKey("assets.id"), nullable=True, index=True)
    target_type = Column(String(64), nullable=False) # Repository, Container, Directory, TLS Endpoint, Archive
    target_locator = Column(String(512), nullable=False)
    scan_mode = Column(String(32), default="xbom") # sbom, cbom, xbom
    tool = Column(String(64), default="X-BOM Multi-Engine")
    status = Column(String(32), default="queued") # queued, running, completed, partial, failed, cancelled, timed_out
    started_at = Column(DateTime, default=datetime.utcnow)
    completed_at = Column(DateTime, nullable=True)
    total_components = Column(Integer, default=0)
    total_crypto = Column(Integer, default=0)
    total_vulns = Column(Integer, default=0)
    error_message = Column(Text, nullable=True)
    log_output = Column(Text, nullable=True)
    scan_config = Column(JSON, nullable=True)

class SoftwareComponent(Base):
    __tablename__ = "software_components"
    
    # 41 SBOM fields preserved exactly
    id = Column(Integer, primary_key=True, autoincrement=True)
    sbom_id = Column(String(64), index=True) # e.g. SW-001
    project_id = Column(String(64), ForeignKey("projects.id"), index=True)
    application = Column(String(255), nullable=True)
    release = Column(String(64), nullable=True)
    business_owner = Column(String(255), nullable=True)
    technical_owner = Column(String(255), nullable=True)
    environment = Column(String(64), default="Production")
    target_type = Column(String(64), default="Repository")
    target_locator = Column(String(512), nullable=True)
    artifact_digest = Column(String(128), nullable=True)
    name = Column(String(255), nullable=False, index=True)
    version = Column(String(128), nullable=False)
    component_type = Column(String(64), default="Library")
    ecosystem = Column(String(64), default="pypi")
    purl = Column(String(512), nullable=True, index=True)
    cpe = Column(String(255), nullable=True)
    supplier = Column(String(255), nullable=True)
    declared_license = Column(String(255), nullable=True)
    concluded_license = Column(String(255), nullable=True)
    license_review = Column(String(64), default="Pending")
    dependency_scope = Column(String(64), default="Runtime")
    directness = Column(String(64), default="Direct")
    install_path = Column(String(512), nullable=True)
    component_hash = Column(String(128), nullable=True)
    lifecycle = Column(String(64), default="Active")
    support_end = Column(Date, nullable=True)
    criticality = Column(String(32), default="Medium")
    exposure = Column(String(32), default="Public")
    scan_id = Column(String(64), ForeignKey("scan_jobs.id"), index=True)
    discovery_tool = Column(String(64), default="Syft")
    evidence_location = Column(String(512), nullable=True)
    confidence = Column(String(32), default="High")
    last_verified = Column(DateTime, nullable=True)
    bom_ref = Column(String(255), nullable=True, index=True)
    cbom_link_status = Column(String(64), default="Candidate")
    remediation_owner = Column(String(255), nullable=True)
    remediation_status = Column(String(64), default="Open")
    target_date = Column(Date, nullable=True)
    open_findings = Column(Integer, default=0)
    max_open_risk = Column(Float, default=0.0)
    notes = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

class SoftwareDependency(Base):
    __tablename__ = "software_dependencies"
    
    id = Column(Integer, primary_key=True, autoincrement=True)
    relationship_id = Column(String(64), index=True) # e.g. REL-001
    project_id = Column(String(64), ForeignKey("projects.id"), index=True)
    scan_id = Column(String(64), nullable=True)
    source_component_id = Column(String(64), index=True) # parent component/application bom_ref or sbom_id
    target_component_id = Column(String(64), index=True) # child component bom_ref or sbom_id
    type = Column(String(64), default="depends_on")
    scope = Column(String(64), default="Runtime")
    evidence = Column(String(512), nullable=True)
    confidence = Column(String(32), default="High")
    depth = Column(Integer, default=1)

class SoftwareVulnerability(Base):
    __tablename__ = "software_vulnerabilities"
    
    id = Column(Integer, primary_key=True, autoincrement=True)
    finding_id = Column(String(64), unique=True, index=True) # e.g. F-001
    sbom_id = Column(String(64), index=True) # Linked to component sbom_id (e.g. SW-001)
    project_id = Column(String(64), ForeignKey("projects.id"), nullable=True)
    component_name = Column(String(255), nullable=True)
    component_version = Column(String(128), nullable=True)
    advisory_id = Column(String(128), index=True) # e.g. CVE-2023-0286 or GHSA-...
    source = Column(String(64), default="OSV")
    cvss_base = Column(Float, default=0.0)
    cvss_version = Column(String(16), default="3.1")
    known_exploited = Column(String(16), default="No") # Yes, No, Unknown
    reachability = Column(String(16), default="Unknown") # Yes, No, Unknown
    epss_score = Column(Float, nullable=True)
    criticality = Column(String(32), default="High") # High, Medium, Low
    exposure = Column(String(32), default="Public") # Public, Internal, Isolated
    fixed_version = Column(String(128), nullable=True)
    evidence = Column(Text, nullable=True)
    owner = Column(String(255), nullable=True)
    status = Column(String(32), default="Open") # Open, In progress, Closed, Not affected
    target_date = Column(Date, nullable=True)
    vex_justification = Column(String(255), nullable=True)
    risk_score = Column(Float, default=0.0) # Calculated 0-100
    priority = Column(String(16), default="Medium") # High, Medium, Low
    notes = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    cve_ids = Column(JSON, nullable=True)
    ghsa_ids = Column(JSON, nullable=True)
    osv_ids = Column(JSON, nullable=True)
    cwe_ids = Column(JSON, nullable=True)
    cvss_vector = Column(String(512), nullable=True)
    epss_percentile = Column(Float, nullable=True)
    epss_assessment_date = Column(DateTime, nullable=True)
    kev_added_date = Column(Date, nullable=True)
    affected_version_ranges = Column(JSON, nullable=True)
    fixed_versions = Column(JSON, nullable=True)
    advisory_publication_date = Column(DateTime, nullable=True)
    advisory_modification_date = Column(DateTime, nullable=True)
    exploitation_evidence = Column(Text, nullable=True)
    patch_available = Column(String(16), default="Unknown")
    first_detected = Column(DateTime, nullable=True)
    last_detected = Column(DateTime, nullable=True)
    advisory_reference_url = Column(String(512), nullable=True)
    applicability = Column(String(32), default="Unknown")
    remediation_priority = Column(String(16), nullable=True)
    data_freshness_timestamp = Column(DateTime, nullable=True)

class LicenseReview(Base):
    __tablename__ = "license_reviews"
    
    id = Column(Integer, primary_key=True, autoincrement=True)
    review_id = Column(String(64), index=True)
    sbom_id = Column(String(64), index=True)
    declared_license = Column(String(255), nullable=True)
    concluded_license = Column(String(255), nullable=True)
    evidence = Column(Text, nullable=True)
    obligations = Column(Text, nullable=True)
    policy_decision = Column(String(64), default="Pending") # Approved, Restricted, Prohibited, Pending
    owner = Column(String(255), nullable=True)
    status = Column(String(32), default="Open")
    notes = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

class CryptoAsset(Base):
    __tablename__ = "crypto_assets"
    
    # 50 CBOM fields preserved exactly
    id = Column(Integer, primary_key=True, autoincrement=True)
    cbom_id = Column(String(64), unique=True, index=True) # e.g. CBOM-0001
    project_id = Column(String(64), ForeignKey("projects.id"), index=True)
    asset_name = Column(String(255), nullable=False)
    asset_category = Column(String(64), default="Application")
    business_owner = Column(String(255), nullable=True)
    technical_owner = Column(String(255), nullable=True)
    environment = Column(String(64), default="Production")
    hosting_location = Column(String(128), default="On-premises")
    crypto_asset_type = Column(String(64), default="algorithm") # certificate, algorithm, protocol, key
    algorithm = Column(String(128), nullable=False, index=True) # e.g. RSA, ECDSA, AES-256-GCM
    key_length = Column(String(64), nullable=True) # 2048 bits, 256 bits, P-256
    use_case = Column(String(128), default="Authentication")
    protocol_version = Column(String(64), nullable=True) # TLS 1.3, TLS 1.2
    cipher_suite = Column(String(255), nullable=True)
    library_version = Column(String(255), nullable=True)
    implementation_type = Column(String(64), default="Library call")
    location_evidence = Column(String(512), nullable=True)
    cert_subject_key_id = Column(String(512), nullable=True)
    trust_anchor = Column(String(255), nullable=True)
    cert_expiration = Column(DateTime, nullable=True)
    days_to_expiry = Column(Integer, nullable=True)
    key_storage_type = Column(String(64), default="Software keystore")
    key_state = Column(String(32), default="active")
    fips_140_validation = Column(String(64), default="None")
    data_sensitivity = Column(String(32), default="High")
    data_protection_lifetime = Column(Float, default=7.0) # In years
    exposure = Column(String(32), default="Public Internet")
    system_remaining_life = Column(Float, default=8.0)
    criticality = Column(String(32), default="High")
    vendor_dependency = Column(String(255), nullable=True)
    vendor_pqc_readiness = Column(String(64), default="Not yet asked")
    upgrade_path = Column(String(64), default="Software upgrade")
    quantum_vulnerable = Column(String(32), default="Yes") # Yes, Classically weak, No, Unknown
    transition_status = Column(String(255), nullable=True)
    recommended_replacement = Column(String(255), nullable=True)
    hndl_exposure = Column(String(16), default="No") # Yes, No
    sensitivity_points = Column(Integer, default=2)
    lifetime_points = Column(Integer, default=2)
    exposure_points = Column(Integer, default=3)
    criticality_points = Column(Integer, default=3)
    upgrade_points = Column(Integer, default=1)
    priority_score = Column(Integer, default=70) # 0-100
    suggested_priority = Column(String(16), default="High")
    migration_priority = Column(String(16), default="High")
    target_algorithm = Column(String(255), nullable=True)
    migration_status = Column(String(32), default="Planned")
    target_date = Column(Date, nullable=True)
    discovery_source = Column(String(64), default="Static analysis")
    confidence = Column(String(32), default="High")
    last_verified = Column(DateTime, nullable=True)
    notes = Column(Text, nullable=True)
    scan_id = Column(String(64), ForeignKey("scan_jobs.id"), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

class Certificate(Base):
    __tablename__ = "certificates"
    
    id = Column(Integer, primary_key=True, autoincrement=True)
    project_id = Column(String(64), ForeignKey("projects.id"), index=True)
    subject = Column(String(512), nullable=False)
    issuer = Column(String(512), nullable=False)
    serial_number = Column(String(128), nullable=True)
    fingerprint_sha256 = Column(String(128), unique=True, index=True)
    validity_start = Column(DateTime, nullable=True)
    validity_end = Column(DateTime, nullable=False, index=True)
    days_remaining = Column(Integer, nullable=True)
    signature_algorithm = Column(String(128), nullable=True)
    public_key_algorithm = Column(String(128), nullable=True)
    public_key_size = Column(Integer, nullable=True)
    san_list = Column(JSON, nullable=True) # List of Subject Alternative Names
    associated_endpoint = Column(String(512), nullable=True)
    associated_application = Column(String(255), nullable=True)
    owner = Column(String(255), nullable=True)
    renewal_status = Column(String(64), default="Monitoring")
    created_at = Column(DateTime, default=datetime.utcnow)
    cbom_id = Column(String(64), nullable=True, index=True)
    asset_id = Column(String(64), nullable=True, index=True)
    certificate_type = Column(String(64), nullable=True)
    common_name = Column(String(255), nullable=True)
    public_key_parameters = Column(JSON, nullable=True)
    key_usage = Column(JSON, nullable=True)
    extended_key_usage = Column(JSON, nullable=True)
    parent_certificate_references = Column(JSON, nullable=True)
    chain_validation_status = Column(String(32), default="Unknown")
    revocation_status = Column(String(32), default="Unknown")
    hostname_validation_status = Column(String(32), default="Unknown")
    trust_status = Column(String(32), default="Unknown")
    renewal_owner = Column(String(255), nullable=True)
    last_verified = Column(DateTime, nullable=True)
    evidence_id = Column(String(64), nullable=True)
    quantum_vulnerable = Column(String(32), default="Unknown")

class CryptoKeyMetadata(Base):
    __tablename__ = "crypto_key_metadata"
    
    id = Column(Integer, primary_key=True, autoincrement=True)
    project_id = Column(String(64), ForeignKey("projects.id"), index=True)
    key_identifier = Column(String(255), nullable=False, index=True)
    algorithm = Column(String(128), nullable=False)
    key_size = Column(Integer, nullable=True)
    purpose = Column(String(128), default="Encryption")
    key_state = Column(String(32), default="Active")
    storage_type = Column(String(64), default="KMS")
    kms_reference = Column(String(255), nullable=True)
    rotation_status = Column(String(64), default="Current")
    created_date = Column(DateTime, nullable=True)
    expiry_date = Column(DateTime, nullable=True)
    owner = Column(String(255), nullable=True)
    associated_application = Column(String(255), nullable=True)
    evidence = Column(Text, nullable=True)
    key_id = Column(String(64), nullable=True, index=True)
    cbom_id = Column(String(64), nullable=True, index=True)
    asset_id = Column(String(64), nullable=True, index=True)
    external_kms_hsm_id = Column(String(255), nullable=True)
    key_length_or_parameters = Column(String(128), nullable=True)
    key_origin = Column(String(64), nullable=True)
    cloud_provider = Column(String(64), nullable=True)
    key_version = Column(String(64), nullable=True)
    last_rotation_date = Column(DateTime, nullable=True)
    next_rotation_date = Column(DateTime, nullable=True)
    rotation_policy = Column(JSON, nullable=True)
    exportability_status = Column(String(32), default="Unknown")
    quantum_vulnerable_status = Column(String(32), default="Unknown")
    evidence_id = Column(String(64), nullable=True)

class CryptoAlgorithmReference(Base):
    __tablename__ = "crypto_algorithm_reference"
    
    id = Column(Integer, primary_key=True, autoincrement=True)
    algorithm = Column(String(128), unique=True, index=True)
    algorithm_type = Column(String(64), nullable=True) # Asymmetric, Symmetric, Hash, Post-quantum
    primitive = Column(String(128), nullable=True) # Signature, Key agreement, Encryption
    quantum_vulnerable = Column(String(32), default="Yes") # Yes, No, Classically weak
    main_threat = Column(String(128), nullable=True) # Shor, Grover, None
    transition_status = Column(Text, nullable=True)
    recommended_replacement = Column(Text, nullable=True)
    standard = Column(String(255), nullable=True)

class AssetRelationship(Base):
    __tablename__ = "asset_relationships"
    
    id = Column(Integer, primary_key=True, autoincrement=True)
    relationship_id = Column(String(64), unique=True, index=True) # e.g. REL-001 or MAP-001
    project_id = Column(String(64), ForeignKey("projects.id"), index=True)
    scan_id = Column(String(64), nullable=True)
    source_id = Column(String(128), index=True) # e.g. "openssl" or "SW-001"
    source_type = Column(String(64), default="software_component")
    target_id = Column(String(128), index=True) # e.g. "RSA" or "CBOM-0001"
    target_type = Column(String(64), default="crypto_asset")
    relationship_type = Column(String(64), default="implements") # depends_on, contains, implements, provides, uses, configured_with, etc.
    status = Column(String(32), default="Verified") # Candidate, Verified, Rejected, Stale
    confidence = Column(String(32), default="High")
    evidence = Column(Text, nullable=True)
    discovery_source = Column(String(64), default="Correlation Engine")
    first_observed = Column(DateTime, default=datetime.utcnow)
    last_observed = Column(DateTime, default=datetime.utcnow)
    verified_by = Column(String(255), nullable=True)
    verification_notes = Column(Text, nullable=True)

class VendorReadiness(Base):
    __tablename__ = "vendor_readiness"
    
    id = Column(Integer, primary_key=True, autoincrement=True)
    vendor = Column(String(255), nullable=False, index=True)
    product = Column(String(255), nullable=False)
    version = Column(String(128), nullable=True)
    dependency_type = Column(String(32), default="Software") # Software, Cryptography, Both
    support_status = Column(String(64), default="Supported")
    support_end = Column(Date, nullable=True)
    sbom_available = Column(String(32), default="Yes")
    vex_available = Column(String(32), default="Yes")
    cbom_available = Column(String(32), default="No")
    pqc_roadmap_status = Column(String(64), default="Under evaluation")
    committed_pqc_date = Column(Date, nullable=True)
    pqc_clause = Column(String(32), default="No")
    contact_reference = Column(String(255), nullable=True)
    last_contacted = Column(Date, nullable=True)
    notes = Column(Text, nullable=True)

class DiscoveryCoverage(Base):
    __tablename__ = "discovery_coverage"
    
    id = Column(Integer, primary_key=True, autoincrement=True)
    target_id = Column(String(64), index=True)
    project_id = Column(String(64), ForeignKey("projects.id"), index=True)
    domain = Column(String(32), default="both") # sbom, cbom, both
    target_type = Column(String(64), nullable=False)
    locator = Column(String(512), nullable=False)
    tool = Column(String(64), default="Syft / OpenSSL")
    scope = Column(String(255), nullable=True)
    scan_status = Column(String(32), default="Covered") # Planned, In progress, Covered, Gap
    last_scan = Column(DateTime, nullable=True)
    coverage_gaps = Column(Text, nullable=True)
    credential_ref = Column(String(255), nullable=True)
    evidence = Column(Text, nullable=True)
    owner = Column(String(255), nullable=True)

class RemediationTask(Base):
    __tablename__ = "remediation_tasks"
    
    id = Column(Integer, primary_key=True, autoincrement=True)
    task_id = Column(String(64), unique=True, index=True)
    project_id = Column(String(64), ForeignKey("projects.id"), index=True)
    title = Column(String(255), nullable=False)
    finding_type = Column(String(64), default="vulnerability") # vulnerability, crypto_migration, certificate, license
    finding_ref_id = Column(String(64), nullable=True)
    priority = Column(String(16), default="High")
    status = Column(String(32), default="Open") # Open, In progress, Resolved, Risk accepted
    assignee = Column(String(255), nullable=True)
    due_date = Column(Date, nullable=True)
    resolution_notes = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

class MigrationPlan(Base):
    __tablename__ = "migration_plans"
    
    id = Column(Integer, primary_key=True, autoincrement=True)
    plan_id = Column(String(64), unique=True, index=True)
    project_id = Column(String(64), ForeignKey("projects.id"), index=True)
    cbom_id = Column(String(64), nullable=True)
    algorithm = Column(String(128), nullable=False)
    target_algorithm = Column(String(128), nullable=False) # e.g. ML-KEM-768 or ML-DSA
    phase = Column(String(64), default="Assessment") # Assessment, Pilot, Migration, Decommission
    priority = Column(String(16), default="High")
    status = Column(String(32), default="Planned")
    target_date = Column(Date, nullable=True)
    owner = Column(String(255), nullable=True)
    notes = Column(Text, nullable=True)

class RiskPolicy(Base):
    __tablename__ = "risk_policies"
    
    id = Column(Integer, primary_key=True, autoincrement=True)
    policy_type = Column(String(32), default="sbom_risk") # sbom_risk, cbom_priority
    name = Column(String(128), nullable=False)
    is_active = Column(Boolean, default=True)
    version = Column(String(32), default="1.0")
    weights = Column(JSON, nullable=False)
    thresholds = Column(JSON, nullable=False)
    description = Column(Text, nullable=True)

class AuditLog(Base):
    __tablename__ = "audit_logs"
    
    id = Column(Integer, primary_key=True, autoincrement=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    user_email = Column(String(255), default="admin@xbom.enterprise")
    action = Column(String(128), nullable=False)
    resource_type = Column(String(64), nullable=False)
    resource_id = Column(String(128), nullable=True)
    details = Column(JSON, nullable=True)
    ip_address = Column(String(64), default="127.0.0.1")

class User(Base):
    __tablename__ = "users"
    
    id = Column(Integer, primary_key=True, autoincrement=True)
    email = Column(String(255), unique=True, index=True, nullable=False)
    hashed_password = Column(String(255), nullable=False)
    full_name = Column(String(255), nullable=False)
    role = Column(String(64), default="admin") # admin, secops, developer, auditor
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=datetime.utcnow)

class AssetEvidence(Base):
    __tablename__ = "asset_evidence"

    id = Column(Integer, primary_key=True, autoincrement=True)
    evidence_id = Column(String(64), unique=True, index=True)
    project_id = Column(String(64), ForeignKey("projects.id"), index=True)
    scan_id = Column(String(64), nullable=True)
    asset_id = Column(String(64), nullable=True)
    evidence_type = Column(String(64), nullable=False)
    evidence_source = Column(String(128), nullable=False)
    source_location = Column(String(512), nullable=True)
    line_number = Column(Integer, nullable=True)
    artifact_hash = Column(String(128), nullable=True)
    secure_evidence_reference = Column(String(512), nullable=True)
    observation_type = Column(String(64), nullable=False)
    confidence = Column(String(32), default="Unknown")
    collection_timestamp = Column(DateTime, default=datetime.utcnow)
    verification_status = Column(String(32), default="Unverified")
    retention_policy = Column(String(128), nullable=True)

class VexAssessment(Base):
    __tablename__ = "vex_assessments"

    id = Column(Integer, primary_key=True, autoincrement=True)
    vex_id = Column(String(64), unique=True, index=True)
    bom_id = Column(String(64), nullable=False)
    component_id = Column(String(64), nullable=False)
    vulnerability_id = Column(String(128), nullable=False)
    vex_status = Column(String(32), nullable=False)
    justification = Column(String(255), nullable=True)
    impact_statement = Column(Text, nullable=True)
    action_statement = Column(Text, nullable=True)
    evidence_id = Column(String(64), nullable=True)
    assessment_owner = Column(String(255), nullable=True)
    assessment_timestamp = Column(DateTime, default=datetime.utcnow)
    approval_status = Column(String(32), default="Draft")
    reviewer = Column(String(255), nullable=True)
    issuer = Column(String(255), nullable=True)
    document_version = Column(String(32), default="1")
    revision_history = Column(JSON, nullable=True)

class BuildProvenance(Base):
    __tablename__ = "build_provenance"

    id = Column(Integer, primary_key=True, autoincrement=True)
    provenance_id = Column(String(64), unique=True, index=True)
    bom_id = Column(String(64), nullable=False)
    project_id = Column(String(64), ForeignKey("projects.id"), index=True)
    repository_url = Column(String(512), nullable=True)
    commit_hash = Column(String(128), nullable=True)
    branch_or_tag = Column(String(128), nullable=True)
    build_id = Column(String(128), nullable=True)
    build_system = Column(String(128), nullable=True)
    builder_identity = Column(String(255), nullable=True)
    build_timestamp = Column(DateTime, nullable=True)
    artifact_digest = Column(String(128), nullable=True)
    attestation_type = Column(String(64), nullable=True)
    attestation_reference = Column(String(512), nullable=True)
    signature_reference = Column(String(512), nullable=True)
    verification_status = Column(String(32), default="Unverified")
    verification_timestamp = Column(DateTime, nullable=True)
    trusted_signer_identity = Column(String(255), nullable=True)
    verification_evidence_id = Column(String(64), nullable=True)

class RuntimeObservation(Base):
    __tablename__ = "runtime_observations"

    id = Column(Integer, primary_key=True, autoincrement=True)
    observation_id = Column(String(64), unique=True, index=True)
    project_id = Column(String(64), ForeignKey("projects.id"), index=True)
    component_id = Column(String(64), index=True)
    asset_id = Column(String(64), nullable=True)
    deployment_id = Column(String(64), nullable=True)
    host_id = Column(String(64), nullable=True)
    container_id = Column(String(64), nullable=True)
    process_id = Column(String(128), nullable=True)
    executable_path = Column(String(512), nullable=True)
    loaded_library = Column(String(512), nullable=True)
    observation_status = Column(String(32), default="Unknown")
    observation_period = Column(String(255), nullable=True)
    discovery_method = Column(String(64), nullable=True)
    first_observed = Column(DateTime, nullable=True)
    last_observed = Column(DateTime, nullable=True)
    evidence_id = Column(String(64), nullable=True)

class IntegrityVerification(Base):
    __tablename__ = "integrity_verifications"

    id = Column(Integer, primary_key=True, autoincrement=True)
    verification_id = Column(String(64), unique=True, index=True)
    project_id = Column(String(64), ForeignKey("projects.id"), index=True)
    component_id = Column(String(64), index=True)
    artifact_id = Column(String(64), nullable=True)
    hash_algorithm = Column(String(16), nullable=True)
    expected_hash = Column(String(128), nullable=True)
    observed_hash = Column(String(128), nullable=True)
    hash_verification_result = Column(String(32), default="Unknown")
    signature_type = Column(String(64), nullable=True)
    signer_identity = Column(String(255), nullable=True)
    signature_verification_result = Column(String(32), default="Unverified")
    trust_source = Column(String(255), nullable=True)
    verification_timestamp = Column(DateTime, nullable=True)
    evidence_id = Column(String(64), nullable=True)

class BomQualityAssessment(Base):
    __tablename__ = "bom_quality_assessments"

    id = Column(Integer, primary_key=True, autoincrement=True)
    assessment_id = Column(String(64), unique=True, index=True)
    project_id = Column(String(64), ForeignKey("projects.id"), index=True)
    bom_id = Column(String(64), nullable=False)
    scope_status = Column(String(32), default="Not assessed")
    required_field_coverage = Column(JSON, nullable=True)
    missing_field_details = Column(JSON, nullable=True)
    unresolved_components = Column(Integer, default=0)
    unsupported_targets = Column(JSON, nullable=True)
    known_unknowns = Column(JSON, nullable=True)
    scanner_limitations = Column(JSON, nullable=True)
    schema_validation_status = Column(String(32), default="Not assessed")
    recommendations = Column(JSON, nullable=True)
    assessment_timestamp = Column(DateTime, default=datetime.utcnow)

class SupplyChainAssessment(Base):
    __tablename__ = "supply_chain_assessments"

    id = Column(Integer, primary_key=True, autoincrement=True)
    assessment_id = Column(String(64), unique=True, index=True)
    project_id = Column(String(64), ForeignKey("projects.id"), index=True)
    component_id = Column(String(64), nullable=False)
    package_registry = Column(String(255), nullable=True)
    supplier = Column(String(255), nullable=True)
    maintainer_reference = Column(String(255), nullable=True)
    source_repository = Column(String(512), nullable=True)
    repository_maintenance_status = Column(String(64), nullable=True)
    security_policy_available = Column(String(16), default="Unknown")
    maintenance_activity = Column(String(64), nullable=True)
    package_signature_status = Column(String(32), default="Unknown")
    provenance_availability = Column(String(32), default="Unknown")
    supplier_risk = Column(String(32), default="Unknown")
    supporting_evidence_id = Column(String(64), nullable=True)
    last_assessment_date = Column(DateTime, default=datetime.utcnow)

class AssetRelease(Base):
    __tablename__ = "asset_releases"

    id = Column(Integer, primary_key=True, autoincrement=True)
    release_id = Column(String(64), unique=True, index=True)
    asset_id = Column(String(64), ForeignKey("assets.id"), index=True)
    release_version = Column(String(128), nullable=False)
    build_id = Column(String(128), nullable=True)
    commit_hash = Column(String(128), nullable=True)
    artifact_digest = Column(String(128), nullable=True)
    creation_timestamp = Column(DateTime, default=datetime.utcnow)

class Deployment(Base):
    __tablename__ = "deployments"

    id = Column(Integer, primary_key=True, autoincrement=True)
    deployment_id = Column(String(64), unique=True, index=True)
    release_id = Column(String(64), ForeignKey("asset_releases.release_id"), index=True)
    asset_id = Column(String(64), ForeignKey("assets.id"), index=True)
    environment = Column(String(64), nullable=False)
    location = Column(String(255), nullable=True)
    deployment_timestamp = Column(DateTime, nullable=True)
    status = Column(String(32), default="Unknown")

class ScanTarget(Base):
    __tablename__ = "scan_targets"

    id = Column(Integer, primary_key=True, autoincrement=True)
    target_id = Column(String(64), unique=True, index=True)
    project_id = Column(String(64), ForeignKey("projects.id"), index=True)
    asset_id = Column(String(64), nullable=True)
    target_type = Column(String(64), nullable=False)
    target_locator = Column(String(512), nullable=False)
    branch_or_tag = Column(String(128), nullable=True)
    artifact_digest = Column(String(128), nullable=True)
    connection_id = Column(String(64), nullable=True)
    scan_scope = Column(Text, nullable=True)
    authorization_status = Column(String(32), default="Unverified")
    enabled_status = Column(Boolean, default=True)
    scan_schedule = Column(String(128), nullable=True)
    last_scanned = Column(DateTime, nullable=True)

class CryptoProtocolObservation(Base):
    __tablename__ = "crypto_protocol_observations"

    id = Column(Integer, primary_key=True, autoincrement=True)
    observation_id = Column(String(64), unique=True, index=True)
    project_id = Column(String(64), ForeignKey("projects.id"), index=True)
    asset_id = Column(String(64), nullable=True)
    endpoint = Column(String(512), nullable=True)
    port = Column(Integer, nullable=True)
    protocol_name = Column(String(64), nullable=False)
    protocol_version = Column(String(64), nullable=True)
    observation_type = Column(String(32), default="Unknown")
    cipher_suite = Column(String(255), nullable=True)
    key_establishment_algorithm = Column(String(128), nullable=True)
    signature_algorithm = Column(String(128), nullable=True)
    encryption_algorithm = Column(String(128), nullable=True)
    hash_algorithm = Column(String(128), nullable=True)
    certificate_id = Column(String(64), nullable=True)
    supported_pqc_algorithms = Column(JSON, nullable=True)
    negotiated_pqc_algorithms = Column(JSON, nullable=True)
    hybrid_status = Column(String(32), default="Unknown")
    policy_compliance = Column(String(32), default="Unknown")
    last_scanned = Column(DateTime, nullable=True)
    evidence_id = Column(String(64), nullable=True)

class CryptoAgilityAssessment(Base):
    __tablename__ = "crypto_agility_assessments"

    id = Column(Integer, primary_key=True, autoincrement=True)
    assessment_id = Column(String(64), unique=True, index=True)
    project_id = Column(String(64), ForeignKey("projects.id"), index=True)
    cbom_id = Column(String(64), nullable=True)
    configurable = Column(String(32), default="Unknown")
    hardcoded_algorithms = Column(JSON, nullable=True)
    library_replacement = Column(String(32), default="Unknown")
    protocol_upgrade = Column(String(32), default="Unknown")
    key_rotation = Column(String(32), default="Unknown")
    vendor_dependencies = Column(JSON, nullable=True)
    pqc_library_availability = Column(String(32), default="Unknown")
    source_availability = Column(String(32), default="Unknown")
    migration_complexity = Column(String(32), default="Unknown")
    estimated_effort = Column(String(128), nullable=True)
    testing_readiness = Column(String(32), default="Unknown")
    interoperability_requirements = Column(JSON, nullable=True)
    operational_constraints = Column(JSON, nullable=True)
    migration_blockers = Column(JSON, nullable=True)
    evidence_ids = Column(JSON, nullable=True)
    recommended_improvements = Column(JSON, nullable=True)
    assessment_owner = Column(String(255), nullable=True)

class CryptoDataFlow(Base):
    __tablename__ = "crypto_data_flows"

    id = Column(Integer, primary_key=True, autoincrement=True)
    data_flow_id = Column(String(64), unique=True, index=True)
    project_id = Column(String(64), ForeignKey("projects.id"), index=True)
    source_asset_id = Column(String(64), nullable=True)
    destination_asset_id = Column(String(64), nullable=True)
    data_classification = Column(String(64), nullable=True)
    data_state = Column(String(32), nullable=False)
    protection_purpose = Column(String(128), nullable=True)
    cryptographic_asset_id = Column(String(64), nullable=True)
    protocol_id = Column(String(64), nullable=True)
    protection_lifetime = Column(Float, nullable=True)
    exposure = Column(String(64), nullable=True)
    hndl_applicable = Column(String(32), default="Unknown")
    evidence_id = Column(String(64), nullable=True)

class PqcMigrationValidation(Base):
    __tablename__ = "pqc_migration_validations"

    id = Column(Integer, primary_key=True, autoincrement=True)
    validation_id = Column(String(64), unique=True, index=True)
    project_id = Column(String(64), ForeignKey("projects.id"), index=True)
    migration_task_id = Column(String(64), nullable=True)
    previous_algorithm = Column(String(128), nullable=True)
    target_algorithm = Column(String(128), nullable=True)
    observed_algorithm = Column(String(128), nullable=True)
    pqc_parameter_set = Column(String(128), nullable=True)
    hybrid_or_standalone = Column(String(32), default="Unknown")
    compatibility_test = Column(String(32), default="Unknown")
    performance_test = Column(String(32), default="Unknown")
    security_test = Column(String(32), default="Unknown")
    fallback_assessment = Column(String(32), default="Unknown")
    rescan_id = Column(String(64), nullable=True)
    validation_status = Column(String(32), default="Pending")
    verified_by = Column(String(255), nullable=True)
    verification_timestamp = Column(DateTime, nullable=True)
    evidence_id = Column(String(64), nullable=True)

class CryptoPolicy(Base):
    __tablename__ = "crypto_policies"

    id = Column(Integer, primary_key=True, autoincrement=True)
    policy_id = Column(String(64), unique=True, index=True)
    project_id = Column(String(64), ForeignKey("projects.id"), nullable=True, index=True)
    policy_name = Column(String(255), nullable=False)
    policy_version = Column(String(32), default="1")
    standard_reference = Column(String(255), nullable=True)
    algorithm = Column(String(128), nullable=True)
    permitted_parameters = Column(JSON, nullable=True)
    permitted_usage = Column(JSON, nullable=True)
    usage_restrictions = Column(Text, nullable=True)
    transition_deadline = Column(Date, nullable=True)
    exception_eligible = Column(Boolean, default=False)
    is_active = Column(Boolean, default=True)

class CryptoPolicyAssessment(Base):
    __tablename__ = "crypto_policy_assessments"

    id = Column(Integer, primary_key=True, autoincrement=True)
    assessment_id = Column(String(64), unique=True, index=True)
    policy_id = Column(String(64), ForeignKey("crypto_policies.policy_id"), index=True)
    project_id = Column(String(64), ForeignKey("projects.id"), index=True)
    cbom_id = Column(String(64), nullable=True)
    compliance_result = Column(String(32), default="Unknown")
    exception_reason = Column(Text, nullable=True)
    exception_expiry = Column(Date, nullable=True)
    evidence_id = Column(String(64), nullable=True)
    assessment_timestamp = Column(DateTime, default=datetime.utcnow)

class BomDocument(Base):
    __tablename__ = "bom_documents"

    id = Column(Integer, primary_key=True, autoincrement=True)
    bom_id = Column(String(64), unique=True, index=True)
    previous_bom_id = Column(String(64), nullable=True)
    project_id = Column(String(64), ForeignKey("projects.id"), index=True)
    asset_id = Column(String(64), nullable=True)
    release_id = Column(String(64), nullable=True)
    scan_id = Column(String(64), nullable=True)
    bom_type = Column(String(32), nullable=False)
    document_version = Column(String(32), nullable=False)
    bom_format = Column(String(32), nullable=False)
    schema_version = Column(String(32), nullable=True)
    document_hash = Column(String(128), nullable=False)
    storage_reference = Column(String(512), nullable=False)
    generation_timestamp = Column(DateTime, default=datetime.utcnow)
    validation_status = Column(String(32), default="Not validated")
    snapshot_status = Column(String(32), default="Current")

class BomComparison(Base):
    __tablename__ = "bom_comparisons"

    id = Column(Integer, primary_key=True, autoincrement=True)
    comparison_id = Column(String(64), unique=True, index=True)
    project_id = Column(String(64), ForeignKey("projects.id"), index=True)
    before_bom_id = Column(String(64), nullable=False)
    after_bom_id = Column(String(64), nullable=False)
    change_summary = Column(JSON, nullable=True)
    risk_impact = Column(Text, nullable=True)
    comparison_timestamp = Column(DateTime, default=datetime.utcnow)
    evidence_id = Column(String(64), nullable=True)

class BomChange(Base):
    __tablename__ = "bom_changes"

    id = Column(Integer, primary_key=True, autoincrement=True)
    comparison_id = Column(String(64), ForeignKey("bom_comparisons.comparison_id"), index=True)
    change_type = Column(String(64), nullable=False)
    entity_type = Column(String(64), nullable=False)
    entity_id = Column(String(128), nullable=False)
    field_name = Column(String(128), nullable=True)
    before_value = Column(JSON, nullable=True)
    after_value = Column(JSON, nullable=True)
    change_evidence = Column(Text, nullable=True)

class NotificationPreference(Base):
    __tablename__ = "notification_preferences"

    id = Column(Integer, primary_key=True, autoincrement=True)
    preference_id = Column(String(64), unique=True, index=True)
    project_id = Column(String(64), ForeignKey("projects.id"), index=True)
    user_id = Column(Integer, nullable=True)
    event_type = Column(String(64), nullable=False)
    threshold = Column(JSON, nullable=True)
    enabled = Column(Boolean, default=True)
    deduplication_window_minutes = Column(Integer, default=1440)

class NotificationDelivery(Base):
    __tablename__ = "notification_deliveries"

    id = Column(Integer, primary_key=True, autoincrement=True)
    delivery_id = Column(String(64), unique=True, index=True)
    preference_id = Column(String(64), nullable=True)
    project_id = Column(String(64), ForeignKey("projects.id"), index=True)
    event_type = Column(String(64), nullable=False)
    message = Column(Text, nullable=False)
    delivery_status = Column(String(32), default="Queued")
    delivery_timestamp = Column(DateTime, default=datetime.utcnow)
    correlation_id = Column(String(64), nullable=True)

class ComplianceAssessment(Base):
    __tablename__ = "compliance_assessments"

    id = Column(Integer, primary_key=True, autoincrement=True)
    assessment_id = Column(String(64), unique=True, index=True)
    project_id = Column(String(64), ForeignKey("projects.id"), index=True)
    policy_reference = Column(String(255), nullable=False)
    compliance_result = Column(String(32), default="Unknown")
    exception_reason = Column(Text, nullable=True)
    evidence_id = Column(String(64), nullable=True)
    assessment_timestamp = Column(DateTime, default=datetime.utcnow)
    assessed_by = Column(String(255), nullable=True)
