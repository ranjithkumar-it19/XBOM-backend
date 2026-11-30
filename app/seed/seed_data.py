from datetime import datetime, date, timedelta
from app.database.session import SessionLocal, Base, engine
from app.models.entities import (
    Project, Asset, ScanConnection, ScanJob, SoftwareComponent,
    SoftwareDependency, SoftwareVulnerability, LicenseReview,
    CryptoAsset, Certificate, CryptoKeyMetadata, CryptoAlgorithmReference,
    AssetRelationship, VendorReadiness, DiscoveryCoverage, RemediationTask,
    MigrationPlan, RiskPolicy, AuditLog, User
)

def init_db(force_reseed: bool = False):
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()

    if not force_reseed and db.query(Project).filter(Project.id == "PRJ-001").first():
        print("Database already seeded.")
        db.close()
        return

    if force_reseed:
        for model in [
            AuditLog, RemediationTask, MigrationPlan, LicenseReview,
            SoftwareVulnerability, SoftwareDependency, AssetRelationship,
            Certificate, CryptoKeyMetadata, CryptoAsset, SoftwareComponent,
            ScanJob, ScanConnection, Asset, VendorReadiness,
            CryptoAlgorithmReference, Project
        ]:
            db.query(model).delete()
        db.commit()

    print("Seeding X-BOM Enterprise Cybersecurity Platform database...")

    # 1. Projects
    prj1 = Project(
        id="PRJ-001",
        name="Payment Gateway",
        description="Core PCI-DSS compliant credit card authorization and payment routing application.",
        business_owner="eBanking Operations",
        technical_owner="Web Platform Engineering",
        organization="Global Payments Inc."
    )
    prj2 = Project(
        id="PRJ-002",
        name="Cloud Native Microservices",
        description="Kubernetes based customer identity and transaction management mesh.",
        business_owner="Digital Banking",
        technical_owner="DevSecOps Platform",
        organization="Global Payments Inc."
    )
    prj3 = Project(
        id="PRJ-003",
        name="Open Banking Partner API",
        description="PSD2 / FAPI 2.0 compliant external partner gateway with mTLS and OAuth2.",
        business_owner="Partner Ecosystem",
        technical_owner="API Security Engineering",
        organization="Global Payments Inc."
    )
    prj4 = Project(
        id="PRJ-004",
        name="Enterprise Healthcare Portal",
        description="HIPAA-compliant patient EHR portal, FHIR R4 API, and encrypted telehealth gateway.",
        business_owner="Digital Health Division",
        technical_owner="Clinical Platform Engineering",
        organization="Global Payments Inc."
    )
    prj5 = Project(
        id="PRJ-005",
        name="Zero-Trust Corporate VPN & IAM",
        description="WireGuard/IPsec remote access fabric, hardware FIDO2 SSO, and privileged access vault.",
        business_owner="Enterprise IT Security",
        technical_owner="Zero-Trust Infrastructure",
        organization="Global Payments Inc."
    )
    prj6 = Project(
        id="PRJ-006",
        name="AI Fraud Detection Pipeline",
        description="Real-time ML transaction scoring cluster, Kafka event mesh, and encrypted feature store.",
        business_owner="Risk & Fraud Operations",
        technical_owner="ML Platform Engineering",
        organization="Global Payments Inc."
    )
    db.add_all([prj1, prj2, prj3, prj4, prj5, prj6])

    # 2. Assets
    assets = [
        Asset(id="ASSET-001", project_id="PRJ-001", name="Payment API Service", category="API service", business_owner="eBanking", technical_owner="Core Dev", environment="Production", hosting_location="AWS us-east-1", exposure="Public", business_criticality="High"),
        Asset(id="ASSET-002", project_id="PRJ-001", name="payment-gateway-repo", category="Source-code repository", business_owner="eBanking", technical_owner="DevOps", environment="Production", hosting_location="GitHub Enterprise", exposure="Internal", business_criticality="High"),
        Asset(id="ASSET-003", project_id="PRJ-001", name="api.paymentgateway.com:443", category="TLS endpoint", business_owner="eBanking", technical_owner="SecOps", environment="Production", hosting_location="Cloudflare / AWS", exposure="Public Internet", business_criticality="High"),
        Asset(id="ASSET-004", project_id="PRJ-001", name="payment-db-cluster", category="Database", business_owner="Data Gov", technical_owner="DBA Team", environment="Production", hosting_location="AWS Aurora PostgreSQL", exposure="Isolated", business_criticality="Critical"),
        Asset(id="ASSET-005", project_id="PRJ-001", name="payment-auth-container", category="Container image", business_owner="eBanking", technical_owner="Platform", environment="Production", hosting_location="AWS ECR", exposure="Public", business_criticality="High"),
        Asset(id="ASSET-006", project_id="PRJ-002", name="identity-mesh-gateway", category="Web server", business_owner="Digital Banking", technical_owner="SRE Team", environment="Production", hosting_location="AWS EKS us-west-2", exposure="Public Internet", business_criticality="Critical"),
        Asset(id="ASSET-007", project_id="PRJ-002", name="auth-token-signer", category="API service", business_owner="Digital Banking", technical_owner="IAM Engineering", environment="Production", hosting_location="AWS EKS us-west-2", exposure="Internal", business_criticality="High"),
        Asset(id="ASSET-008", project_id="PRJ-002", name="mesh.identity.internal:8443", category="TLS endpoint", business_owner="Digital Banking", technical_owner="Network Sec", environment="Staging", hosting_location="Istio Ingress", exposure="Internal", business_criticality="Medium"),
        Asset(id="ASSET-009", project_id="PRJ-003", name="openbanking-fapi-gateway", category="API service", business_owner="Partner Ecosystem", technical_owner="API Sec", environment="Production", hosting_location="AWS eu-central-1", exposure="Public Internet", business_criticality="Critical"),
        Asset(id="ASSET-010", project_id="PRJ-003", name="fapi.openbanking.eu:443", category="TLS endpoint", business_owner="Partner Ecosystem", technical_owner="Network Sec", environment="Production", hosting_location="AWS ALB + WAF", exposure="Public Internet", business_criticality="Critical"),
        Asset(id="ASSET-011", project_id="PRJ-004", name="fhir-ehr-api-service", category="API service", business_owner="Digital Health", technical_owner="Clinical Platform", environment="Production", hosting_location="Azure East US 2", exposure="Public Internet", business_criticality="Critical"),
        Asset(id="ASSET-012", project_id="PRJ-004", name="portal.healthcare.org:443", category="TLS endpoint", business_owner="Digital Health", technical_owner="SecOps", environment="Production", hosting_location="Azure Front Door", exposure="Public Internet", business_criticality="Critical"),
        Asset(id="ASSET-013", project_id="PRJ-004", name="ehr-phi-vault-db", category="Database", business_owner="Clinical Compliance", technical_owner="DBA Team", environment="Production", hosting_location="Azure PostgreSQL Flexible", exposure="Isolated", business_criticality="Critical"),
        Asset(id="ASSET-014", project_id="PRJ-005", name="ztna-wireguard-concentrator", category="Network appliance", business_owner="Enterprise IT", technical_owner="NetSec Team", environment="Production", hosting_location="Equinix DC1 / AWS", exposure="Public Internet", business_criticality="Critical"),
        Asset(id="ASSET-015", project_id="PRJ-005", name="sso.corp-iam.internal:443", category="TLS endpoint", business_owner="Enterprise IT", technical_owner="IAM Engineering", environment="Production", hosting_location="AWS us-east-1", exposure="Public Internet", business_criticality="High"),
        Asset(id="ASSET-016", project_id="PRJ-005", name="hashicorp-vault-cluster", category="Secrets manager", business_owner="Enterprise IT", technical_owner="Platform Sec", environment="Production", hosting_location="On-premises HSM Cluster", exposure="Internal", business_criticality="Critical"),
        Asset(id="ASSET-017", project_id="PRJ-006", name="fraud-inference-engine", category="Container image", business_owner="Risk & Fraud", technical_owner="ML Platform", environment="Production", hosting_location="GCP us-central1 GKE", exposure="Internal", business_criticality="Critical"),
        Asset(id="ASSET-018", project_id="PRJ-006", name="kafka-tx-event-bus", category="Message broker", business_owner="Risk & Fraud", technical_owner="Streaming Ops", environment="Production", hosting_location="GCP Confluent Cloud", exposure="Internal", business_criticality="High"),
        Asset(id="ASSET-019", project_id="PRJ-006", name="ml-model-registry.internal:443", category="TLS endpoint", business_owner="Risk & Fraud", technical_owner="MLOps", environment="Production", hosting_location="GCP Internal LB", exposure="Internal", business_criticality="High"),
    ]
    db.add_all(assets)

    # 3. Algorithm Reference Table
    algos = [
        CryptoAlgorithmReference(algorithm="RSA", algorithm_type="Asymmetric", primitive="Signature, key transport", quantum_vulnerable="Yes", main_threat="Shor", transition_status="Deprecated after 2030, disallowed after 2035 under NIST IR 8547", recommended_replacement="ML-KEM for key establishment; ML-DSA or SLH-DSA for signatures", standard="FIPS 186-5, SP 800-56B"),
        CryptoAlgorithmReference(algorithm="ECDSA", algorithm_type="Asymmetric", primitive="Signature", quantum_vulnerable="Yes", main_threat="Shor", transition_status="Deprecated after 2030, disallowed after 2035 under NIST IR 8547", recommended_replacement="ML-DSA or SLH-DSA", standard="FIPS 186-5"),
        CryptoAlgorithmReference(algorithm="EdDSA (Ed25519, Ed448)", algorithm_type="Asymmetric", primitive="Signature", quantum_vulnerable="Yes", main_threat="Shor", transition_status="Deprecated after 2030, disallowed after 2035 under NIST IR 8547", recommended_replacement="ML-DSA or SLH-DSA", standard="FIPS 186-5"),
        CryptoAlgorithmReference(algorithm="ECDH / ECDHE", algorithm_type="Asymmetric", primitive="Key agreement", quantum_vulnerable="Yes", main_threat="Shor", transition_status="Deprecated after 2030, disallowed after 2035 under NIST IR 8547", recommended_replacement="ML-KEM, or a hybrid of ECDH with ML-KEM during transition", standard="SP 800-56A"),
        CryptoAlgorithmReference(algorithm="3DES", algorithm_type="Symmetric", primitive="Legacy block cipher", quantum_vulnerable="Yes", main_threat="Sweet32 / Insufficient key length", transition_status="Disallowed under NIST SP 800-131A", recommended_replacement="AES-256-GCM", standard="NIST SP 800-131A"),
        CryptoAlgorithmReference(algorithm="AES", algorithm_type="Symmetric", primitive="Encryption", quantum_vulnerable="No", main_threat="Grover (mitigated by 256-bit keys)", transition_status="Standard for symmetric encryption", recommended_replacement="AES-256 for full post-quantum margin", standard="FIPS 197"),
        CryptoAlgorithmReference(algorithm="AES-256-GCM", algorithm_type="Symmetric", primitive="Authenticated Encryption", quantum_vulnerable="No", main_threat="Grover (negligible against 256-bit)", transition_status="NIST Recommended", recommended_replacement="Already quantum-resistant", standard="FIPS 197, SP 800-38D"),
        CryptoAlgorithmReference(algorithm="ChaCha20-Poly1305", algorithm_type="Symmetric", primitive="AEAD Stream Cipher", quantum_vulnerable="No", main_threat="Grover (256-bit key)", transition_status="Approved", recommended_replacement="Already quantum-resistant", standard="RFC 8439"),
        CryptoAlgorithmReference(algorithm="ML-KEM (FIPS 203)", algorithm_type="Post-quantum", primitive="Key encapsulation", quantum_vulnerable="No", main_threat="None known", transition_status="NIST PQC standard", recommended_replacement="Already quantum-resistant", standard="FIPS 203"),
        CryptoAlgorithmReference(algorithm="ML-DSA (FIPS 204)", algorithm_type="Post-quantum", primitive="Digital signature", quantum_vulnerable="No", main_threat="None known", transition_status="NIST PQC standard", recommended_replacement="Already quantum-resistant", standard="FIPS 204"),
        CryptoAlgorithmReference(algorithm="SLH-DSA (FIPS 205)", algorithm_type="Post-quantum", primitive="Stateless hash-based signature", quantum_vulnerable="No", main_threat="None known", transition_status="NIST PQC standard", recommended_replacement="Already quantum-resistant", standard="FIPS 205"),
        CryptoAlgorithmReference(algorithm="SHA-256", algorithm_type="Hash", primitive="Cryptographic Hash", quantum_vulnerable="No", main_threat="Collision resistance unaffected by Shor", transition_status="Approved", recommended_replacement="SHA-256 / SHA-384 / SHA-512", standard="FIPS 180-4"),
    ]
    db.add_all(algos)

    # 4. Scan Connections
    conns = [
        ScanConnection(id="CON-001", name="GitHub Enterprise Org", connection_type="GitHub Repository", auth_method="Token", authorized_scope="global-payments/*", vault_reference="vault://secrets/github/ro-token", status="Active", owner="Platform Sec"),
        ScanConnection(id="CON-002", name="AWS Production ECR", connection_type="Container Registry", auth_method="IAM Role", authorized_scope="arn:aws:iam::123456789012:role/XBomScanner", vault_reference="vault://aws/ecr/scanner", status="Active", owner="DevSecOps"),
        ScanConnection(id="CON-003", name="Production TLS Edge Scanner", connection_type="TLS Network Scanner", auth_method="Public Network Probe", authorized_scope="*.paymentgateway.com", status="Active", owner="Network Security"),
        ScanConnection(id="CON-004", name="Azure Healthcare ACR", connection_type="Container Registry", auth_method="Managed Identity", authorized_scope="healthcareacr.azurecr.io/*", status="Active", owner="Clinical Platform"),
        ScanConnection(id="CON-005", name="GCP Artifact Registry ML", connection_type="Container Registry", auth_method="Service Account", authorized_scope="us-central1-docker.pkg.dev/fraud-ml/*", status="Active", owner="MLOps"),
    ]
    db.add_all(conns)

    # 5. Scan Jobs
    sj1 = ScanJob(
        id="SCAN-001", project_id="PRJ-001", asset_id="ASSET-001",
        target_type="Repository", target_locator="github.com/globalpayments/payment-service",
        scan_mode="xbom", tool="X-BOM Orchestrator (Syft + TLS Prober)", status="completed",
        started_at=datetime.utcnow() - timedelta(days=2), completed_at=datetime.utcnow() - timedelta(days=2, hours=-1),
        total_components=11, total_crypto=7, total_vulns=7,
        log_output="Scan completed successfully. Discovered 11 software components and 7 crypto assets."
    )
    sj2 = ScanJob(
        id="SCAN-002", project_id="PRJ-002", asset_id="ASSET-006",
        target_type="Container", target_locator="123456789012.dkr.ecr.us-west-2.amazonaws.com/identity-mesh:2.4",
        scan_mode="xbom", tool="X-BOM Orchestrator (Syft + Crypto AST)", status="completed",
        started_at=datetime.utcnow() - timedelta(days=1), completed_at=datetime.utcnow() - timedelta(days=1, hours=-1),
        total_components=5, total_crypto=3, total_vulns=3,
        log_output="Scan completed successfully. Discovered 5 software components and 3 crypto assets."
    )
    sj3 = ScanJob(
        id="SCAN-003", project_id="PRJ-003", asset_id="ASSET-009",
        target_type="Repository", target_locator="github.com/globalpayments/openbanking-fapi-gateway",
        scan_mode="xbom", tool="X-BOM Orchestrator (Syft + TLS Prober)", status="completed",
        started_at=datetime.utcnow() - timedelta(hours=18), completed_at=datetime.utcnow() - timedelta(hours=17),
        total_components=5, total_crypto=4, total_vulns=4,
        log_output="Scan completed successfully. Discovered 5 Java/Spring components and 4 FAPI crypto assets."
    )
    sj4 = ScanJob(
        id="SCAN-004", project_id="PRJ-004", asset_id="ASSET-011",
        target_type="Container", target_locator="healthcareacr.azurecr.io/fhir-ehr-portal:4.2.0",
        scan_mode="xbom", tool="X-BOM Orchestrator (Trivy + Crypto AST)", status="completed",
        started_at=datetime.utcnow() - timedelta(hours=12), completed_at=datetime.utcnow() - timedelta(hours=11),
        total_components=7, total_crypto=5, total_vulns=5,
        log_output="Scan completed successfully. Discovered 7 healthcare portal components and 5 PHI crypto assets."
    )
    sj5 = ScanJob(
        id="SCAN-005", project_id="PRJ-005", asset_id="ASSET-014",
        target_type="Repository", target_locator="github.com/globalpayments/ztna-wireguard-iam",
        scan_mode="xbom", tool="X-BOM Orchestrator (Syft + Crypto AST)", status="completed",
        started_at=datetime.utcnow() - timedelta(hours=8), completed_at=datetime.utcnow() - timedelta(hours=7),
        total_components=7, total_crypto=5, total_vulns=5,
        log_output="Scan completed successfully. Discovered 7 ZTNA/IAM components and 5 crypto assets."
    )
    sj6 = ScanJob(
        id="SCAN-006", project_id="PRJ-006", asset_id="ASSET-017",
        target_type="Container", target_locator="us-central1-docker.pkg.dev/fraud-ml/inference-engine:3.1",
        scan_mode="xbom", tool="X-BOM Orchestrator (Syft + ML-BOM)", status="completed",
        started_at=datetime.utcnow() - timedelta(hours=4), completed_at=datetime.utcnow() - timedelta(hours=3),
        total_components=7, total_crypto=5, total_vulns=5,
        log_output="Scan completed successfully. Discovered 7 ML/Streaming components and 5 crypto assets."
    )
    db.add_all([sj1, sj2, sj3, sj4, sj5, sj6])

    # 6. Software Components (11 in PRJ-001, 5 in PRJ-002)
    components = [
        SoftwareComponent(
            sbom_id="SW-001", project_id="PRJ-001", application="Payment Gateway", release="3.0.18",
            name="openssl", version="3.0.18", component_type="Library", ecosystem="deb",
            purl="pkg:github/openssl/openssl@3.0.18", declared_license="Apache-2.0", concluded_license="Apache-2.0",
            dependency_scope="Runtime", directness="Direct", install_path="/usr/lib/x86_64-linux-gnu/libssl.so.3",
            criticality="High", exposure="Public", scan_id="SCAN-001", discovery_tool="Syft",
            bom_ref="pkg:github/openssl/openssl@3.0.18", cbom_link_status="Verified",
            remediation_owner="Platform Engineering", remediation_status="Open",
            open_findings=2, max_open_risk=86.0, lifecycle="Supported"
        ),
        SoftwareComponent(
            sbom_id="SW-002", project_id="PRJ-001", application="Payment Gateway", release="1.0",
            name="fastapi", version="0.110.0", component_type="Framework", ecosystem="pypi",
            purl="pkg:pypi/fastapi@0.110.0", declared_license="MIT", concluded_license="MIT",
            dependency_scope="Runtime", directness="Direct", install_path="backend/requirements.txt",
            criticality="High", exposure="Public", scan_id="SCAN-001", discovery_tool="Native Scanner",
            bom_ref="pkg:pypi/fastapi@0.110.0", cbom_link_status="Verified",
            remediation_owner="API Team", remediation_status="Open",
            open_findings=1, max_open_risk=62.0, lifecycle="Supported"
        ),
        SoftwareComponent(
            sbom_id="SW-003", project_id="PRJ-001", application="Payment Gateway", release="1.0",
            name="pydantic", version="2.7.1", component_type="Library", ecosystem="pypi",
            purl="pkg:pypi/pydantic@2.7.1", declared_license="MIT", concluded_license="MIT",
            dependency_scope="Runtime", directness="Direct", install_path="backend/requirements.txt",
            criticality="Medium", exposure="Public", scan_id="SCAN-001", discovery_tool="Native Scanner",
            bom_ref="pkg:pypi/pydantic@2.7.1", cbom_link_status="Candidate",
            remediation_owner="API Team", remediation_status="Open",
            open_findings=1, max_open_risk=35.0, lifecycle="Supported"
        ),
        SoftwareComponent(
            sbom_id="SW-004", project_id="PRJ-001", application="Payment Gateway", release="1.0",
            name="uvicorn", version="0.27.1", component_type="Application", ecosystem="pypi",
            purl="pkg:pypi/uvicorn@0.27.1", declared_license="BSD-3-Clause", concluded_license="BSD-3-Clause",
            dependency_scope="Runtime", directness="Direct", install_path="backend/requirements.txt",
            criticality="High", exposure="Public", scan_id="SCAN-001", discovery_tool="Native Scanner",
            bom_ref="pkg:pypi/uvicorn@0.27.1", cbom_link_status="Candidate",
            remediation_owner="DevOps", remediation_status="Open",
            open_findings=0, max_open_risk=12.0, lifecycle="Supported"
        ),
        SoftwareComponent(
            sbom_id="SW-005", project_id="PRJ-001", application="Payment Gateway", release="3.12",
            name="python", version="3.12.2", component_type="Runtime", ecosystem="generic",
            purl="pkg:generic/python@3.12.2", declared_license="PSF-2.0", concluded_license="PSF-2.0",
            dependency_scope="Runtime", directness="Direct", install_path="/usr/bin/python3",
            criticality="Critical", exposure="Public", scan_id="SCAN-001", discovery_tool="Syft",
            bom_ref="pkg:generic/python@3.12.2", cbom_link_status="Verified",
            remediation_owner="Core Infrastructure", remediation_status="Open",
            open_findings=1, max_open_risk=55.0, lifecycle="EOL in 2027"
        ),
        SoftwareComponent(
            sbom_id="SW-006", project_id="PRJ-001", application="Payment Gateway", release="1.0",
            name="cryptography", version="42.0.5", component_type="Library", ecosystem="pypi",
            purl="pkg:pypi/cryptography@42.0.5", declared_license="Apache-2.0", concluded_license="Apache-2.0",
            dependency_scope="Runtime", directness="Direct", install_path="backend/requirements.txt",
            criticality="Critical", exposure="Public", scan_id="SCAN-001", discovery_tool="Native Scanner",
            bom_ref="pkg:pypi/cryptography@42.0.5", cbom_link_status="Verified",
            remediation_owner="Security Team", remediation_status="Open",
            open_findings=1, max_open_risk=74.0, lifecycle="Supported"
        ),
        SoftwareComponent(
            sbom_id="SW-007", project_id="PRJ-001", application="Payment Gateway", release="1.0",
            name="sqlalchemy", version="2.0.29", component_type="Framework", ecosystem="pypi",
            purl="pkg:pypi/sqlalchemy@2.0.29", declared_license="MIT", concluded_license="MIT",
            dependency_scope="Runtime", directness="Direct", install_path="backend/requirements.txt",
            criticality="High", exposure="Internal", scan_id="SCAN-001", discovery_tool="Native Scanner",
            bom_ref="pkg:pypi/sqlalchemy@2.0.29", cbom_link_status="None",
            remediation_owner="Core Dev", remediation_status="Open",
            open_findings=0, max_open_risk=18.0, lifecycle="Supported"
        ),
        SoftwareComponent(
            sbom_id="SW-008", project_id="PRJ-001", application="Payment Gateway", release="1.25.4",
            name="nginx", version="1.25.4", component_type="Application", ecosystem="deb",
            purl="pkg:deb/debian/nginx@1.25.4", declared_license="BSD-2-Clause", concluded_license="BSD-2-Clause",
            dependency_scope="Runtime", directness="Direct", install_path="/usr/sbin/nginx",
            criticality="High", exposure="Public", scan_id="SCAN-001", discovery_tool="Trivy",
            bom_ref="pkg:deb/debian/nginx@1.25.4", cbom_link_status="Verified",
            remediation_owner="Network Ops", remediation_status="Open",
            open_findings=1, max_open_risk=68.0, lifecycle="Supported"
        ),
        SoftwareComponent(
            sbom_id="SW-009", project_id="PRJ-001", application="Payment Gateway", release="1.0",
            name="boto3", version="1.34.80", component_type="Module", ecosystem="pypi",
            purl="pkg:pypi/boto3@1.34.80", declared_license="Apache-2.0", concluded_license="Apache-2.0",
            dependency_scope="Runtime", directness="Direct", install_path="backend/requirements.txt",
            criticality="High", exposure="Internal", scan_id="SCAN-001", discovery_tool="Native Scanner",
            bom_ref="pkg:pypi/boto3@1.34.80", cbom_link_status="Verified",
            remediation_owner="Cloud Platform", remediation_status="Open",
            open_findings=0, max_open_risk=15.0, lifecycle="Supported"
        ),
        SoftwareComponent(
            sbom_id="SW-010", project_id="PRJ-001", application="Payment Gateway", release="1.0",
            name="pyjwt", version="2.8.0", component_type="Module", ecosystem="pypi",
            purl="pkg:pypi/pyjwt@2.8.0", declared_license="MIT", concluded_license="MIT",
            dependency_scope="Runtime", directness="Transitive", install_path="backend/requirements.txt",
            criticality="High", exposure="Public", scan_id="SCAN-001", discovery_tool="Native Scanner",
            bom_ref="pkg:pypi/pyjwt@2.8.0", cbom_link_status="Verified",
            remediation_owner="IAM Team", remediation_status="Open",
            open_findings=0, max_open_risk=28.0, lifecycle="Supported"
        ),
        SoftwareComponent(
            sbom_id="SW-011", project_id="PRJ-001", application="Payment Gateway", release="16.2",
            name="postgresql-client", version="16.2", component_type="Application", ecosystem="deb",
            purl="pkg:deb/debian/postgresql-client@16.2", declared_license="PostgreSQL", concluded_license="PostgreSQL",
            dependency_scope="Runtime", directness="Direct", install_path="/usr/bin/psql",
            criticality="Medium", exposure="Internal", scan_id="SCAN-001", discovery_tool="Trivy",
            bom_ref="pkg:deb/debian/postgresql-client@16.2", cbom_link_status="None",
            remediation_owner="DBA Team", remediation_status="Open",
            open_findings=0, max_open_risk=22.0, lifecycle="Supported"
        ),
        # PRJ-002 components
        SoftwareComponent(
            sbom_id="SW-101", project_id="PRJ-002", application="Cloud Native Microservices", release="2.4",
            name="envoy", version="1.29.1", component_type="Application", ecosystem="generic",
            purl="pkg:github/envoyproxy/envoy@1.29.1", declared_license="Apache-2.0", concluded_license="Apache-2.0",
            dependency_scope="Runtime", directness="Direct", install_path="/usr/local/bin/envoy",
            criticality="Critical", exposure="Public", scan_id="SCAN-002", discovery_tool="Syft",
            bom_ref="pkg:github/envoyproxy/envoy@1.29.1", cbom_link_status="Verified",
            remediation_owner="SRE Team", remediation_status="Open",
            open_findings=1, max_open_risk=82.0, lifecycle="Supported"
        ),
        SoftwareComponent(
            sbom_id="SW-102", project_id="PRJ-002", application="Cloud Native Microservices", release="2.4",
            name="jsonwebtoken", version="9.0.2", component_type="Library", ecosystem="npm",
            purl="pkg:npm/jsonwebtoken@9.0.2", declared_license="MIT", concluded_license="MIT",
            dependency_scope="Runtime", directness="Direct", install_path="services/auth/package.json",
            criticality="High", exposure="Public", scan_id="SCAN-002", discovery_tool="Native Scanner",
            bom_ref="pkg:npm/jsonwebtoken@9.0.2", cbom_link_status="Verified",
            remediation_owner="IAM Engineering", remediation_status="Open",
            open_findings=1, max_open_risk=65.0, lifecycle="Supported"
        ),
        SoftwareComponent(
            sbom_id="SW-103", project_id="PRJ-002", application="Cloud Native Microservices", release="2.4",
            name="nodejs", version="20.11.1", component_type="Runtime", ecosystem="generic",
            purl="pkg:generic/nodejs@20.11.1", declared_license="MIT", concluded_license="MIT",
            dependency_scope="Runtime", directness="Direct", install_path="/usr/local/bin/node",
            criticality="High", exposure="Public", scan_id="SCAN-002", discovery_tool="Syft",
            bom_ref="pkg:generic/nodejs@20.11.1", cbom_link_status="Candidate",
            remediation_owner="Platform Team", remediation_status="Open",
            open_findings=1, max_open_risk=58.0, lifecycle="Supported"
        ),
        SoftwareComponent(
            sbom_id="SW-104", project_id="PRJ-002", application="Cloud Native Microservices", release="2.4",
            name="google.golang.org/grpc", version="1.62.1", component_type="Framework", ecosystem="golang",
            purl="pkg:golang/google.golang.org/grpc@1.62.1", declared_license="Apache-2.0", concluded_license="Apache-2.0",
            dependency_scope="Runtime", directness="Direct", install_path="go.mod",
            criticality="High", exposure="Internal", scan_id="SCAN-002", discovery_tool="Native Scanner",
            bom_ref="pkg:golang/google.golang.org/grpc@1.62.1", cbom_link_status="Verified",
            remediation_owner="Mesh Team", remediation_status="Open",
            open_findings=0, max_open_risk=25.0, lifecycle="Supported"
        ),
        SoftwareComponent(
            sbom_id="SW-105", project_id="PRJ-002", application="Cloud Native Microservices", release="2.4",
            name="redis", version="7.2.4", component_type="Application", ecosystem="deb",
            purl="pkg:deb/debian/redis@7.2.4", declared_license="BSD-3-Clause", concluded_license="BSD-3-Clause",
            dependency_scope="Runtime", directness="Direct", install_path="/usr/bin/redis-server",
            criticality="Medium", exposure="Internal", scan_id="SCAN-002", discovery_tool="Trivy",
            bom_ref="pkg:deb/debian/redis@7.2.4", cbom_link_status="None",
            remediation_owner="SRE Team", remediation_status="Open",
            open_findings=0, max_open_risk=20.0, lifecycle="Supported"
        ),
    ]
    db.add_all(components)

    # 7. Vulnerabilities (10 total: 7 PRJ-001, 3 PRJ-002)
    vulns = [
        SoftwareVulnerability(finding_id="F-001", sbom_id="SW-001", component_name="openssl", component_version="3.0.18", advisory_id="CVE-2023-0286", source="NVD / OSV", cvss_base=8.2, cvss_version="3.1", known_exploited="Yes", reachability="Yes", criticality="High", exposure="Public", fixed_version="3.0.19", evidence="X.509 GeneralName type confusion during certificate path validation", owner="SecOps", status="Open", risk_score=86.0, priority="High"),
        SoftwareVulnerability(finding_id="F-002", sbom_id="SW-001", component_name="openssl", component_version="3.0.18", advisory_id="CVE-2023-0464", source="NVD / OSV", cvss_base=7.5, cvss_version="3.1", known_exploited="No", reachability="Yes", criticality="High", exposure="Public", fixed_version="3.0.19", evidence="Policy checking defect with resource exhaustion during cert verification", owner="SecOps", status="Open", risk_score=72.0, priority="High"),
        SoftwareVulnerability(finding_id="F-003", sbom_id="SW-002", component_name="fastapi", component_version="0.110.0", advisory_id="GHSA-q2x7-8rv8-9w3v", source="GitHub Advisory", cvss_base=7.1, cvss_version="3.1", known_exploited="No", reachability="Unknown", criticality="High", exposure="Public", fixed_version="0.111.0", evidence="ReDoS in multipart form data boundary parser", owner="API Team", status="Open", risk_score=62.0, priority="Medium"),
        SoftwareVulnerability(finding_id="F-004", sbom_id="SW-003", component_name="pydantic", component_version="2.7.1", advisory_id="GHSA-875g-76mg-4vxq", source="GitHub Advisory", cvss_base=4.3, cvss_version="3.1", known_exploited="No", reachability="No", criticality="Medium", exposure="Internal", fixed_version="2.7.2", evidence="Resource consumption during deeply nested email parsing", owner="API Team", status="Open", risk_score=35.0, priority="Low"),
        SoftwareVulnerability(finding_id="F-005", sbom_id="SW-005", component_name="python", component_version="3.12.2", advisory_id="CVE-2024-0450", source="NVD", cvss_base=6.5, cvss_version="3.1", known_exploited="No", reachability="Unknown", criticality="High", exposure="Public", fixed_version="3.12.3", evidence="Zip slip vulnerability in zipfile module", owner="Platform", status="Open", risk_score=55.0, priority="Medium"),
        SoftwareVulnerability(finding_id="F-006", sbom_id="SW-006", component_name="cryptography", component_version="42.0.5", advisory_id="CVE-2024-26130", source="OSV / GHSA", cvss_base=7.5, cvss_version="3.1", known_exploited="No", reachability="Yes", criticality="Critical", exposure="Public", fixed_version="42.0.6", evidence="NULL pointer dereference with pkcs12.serialize_key_and_certificates", owner="Security Team", status="In Progress", risk_score=74.0, priority="High"),
        SoftwareVulnerability(finding_id="F-007", sbom_id="SW-008", component_name="nginx", component_version="1.25.4", advisory_id="CVE-2024-32760", source="NVD", cvss_base=7.4, cvss_version="3.1", known_exploited="No", reachability="Yes", criticality="High", exposure="Public", fixed_version="1.26.0", evidence="HTTP/3 QUIC stream memory corruption", owner="Network Ops", status="Open", risk_score=68.0, priority="Medium"),
        SoftwareVulnerability(finding_id="F-008", sbom_id="SW-101", component_name="envoy", component_version="1.29.1", advisory_id="CVE-2024-27919", source="NVD / OSV", cvss_base=8.6, cvss_version="3.1", known_exploited="Yes", reachability="Yes", criticality="Critical", exposure="Public", fixed_version="1.29.3", evidence="HTTP/2 header map memory exhaustion bypass", owner="SRE Team", status="Open", risk_score=82.0, priority="High"),
        SoftwareVulnerability(finding_id="F-009", sbom_id="SW-102", component_name="jsonwebtoken", component_version="9.0.2", advisory_id="GHSA-qwph-4952-7xr6", source="GitHub Advisory", cvss_base=6.8, cvss_version="3.1", known_exploited="No", reachability="Yes", criticality="High", exposure="Public", fixed_version="9.0.3", evidence="Improper signature validation on malformed JWK headers", owner="IAM Engineering", status="Open", risk_score=65.0, priority="Medium"),
        SoftwareVulnerability(finding_id="F-010", sbom_id="SW-103", component_name="nodejs", component_version="20.11.1", advisory_id="CVE-2024-22019", source="NVD", cvss_base=6.4, cvss_version="3.1", known_exploited="No", reachability="Unknown", criticality="High", exposure="Public", fixed_version="20.12.0", evidence="HTTP/1.1 chunked encoding request smuggling", owner="Platform Team", status="Open", risk_score=58.0, priority="Medium"),
    ]
    db.add_all(vulns)

    # 8. License Reviews
    licenses = [
        LicenseReview(review_id="LIC-001", sbom_id="SW-001", declared_license="Apache-2.0", concluded_license="Apache-2.0", policy_decision="Approved", owner="Legal & Compliance", status="Completed", notes="Permissive enterprise-approved license."),
        LicenseReview(review_id="LIC-002", sbom_id="SW-005", declared_license="PSF-2.0", concluded_license="PSF-2.0", policy_decision="Approved", owner="Legal & Compliance", status="Completed", notes="Python runtime standard license."),
        LicenseReview(review_id="LIC-003", sbom_id="SW-008", declared_license="BSD-2-Clause", concluded_license="BSD-2-Clause", policy_decision="Approved", owner="Open Source Review Board", status="Completed", notes="Attribution notice preserved."),
        LicenseReview(review_id="LIC-004", sbom_id="SW-011", declared_license="PostgreSQL", concluded_license="PostgreSQL", policy_decision="Under Review", owner="Open Source Review Board", status="Pending", notes="Verify notice inclusion in container manifest."),
    ]
    db.add_all(licenses)

    # 9. Cryptographic Assets (7 in PRJ-001, 3 in PRJ-002)
    crypto_items = [
        CryptoAsset(
            cbom_id="CBOM-0001", project_id="PRJ-001", asset_name="Payment Gateway", asset_category="Application",
            business_owner="eBanking Team", technical_owner="Web Platform Engineering", environment="Production",
            hosting_location="On-premises", crypto_asset_type="certificate", algorithm="RSA", key_length="2048 bits",
            use_case="Authentication", protocol_version="TLS 1.2", cipher_suite="TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            library_version="OpenSSL 3.0.18", implementation_type="Configuration-driven", location_evidence="api.paymentgateway.com:443",
            cert_subject_key_id="CN=api.paymentgateway.com", trust_anchor="DigiCert Global Root G2",
            cert_expiration=datetime.utcnow() + timedelta(days=22), days_to_expiry=22, key_storage_type="HSM (on-premises)",
            key_state="active", fips_140_validation="FIPS 140-2 Level 3", data_sensitivity="High", data_protection_lifetime=7.0,
            exposure="Public Internet", system_remaining_life=8.0, criticality="High", vendor_dependency="OpenSSL",
            vendor_pqc_readiness="Under evaluation", upgrade_path="Software upgrade", quantum_vulnerable="Yes",
            transition_status="Deprecated after 2030, disallowed after 2035", recommended_replacement="ML-KEM / ML-DSA",
            hndl_exposure="No", sensitivity_points=2, lifetime_points=2, exposure_points=3, criticality_points=3, upgrade_points=1,
            priority_score=78, suggested_priority="High", migration_priority="High", target_algorithm="ML-DSA Certificate",
            migration_status="Planned", target_date=date(2028, 6, 30), discovery_source="Network scan (TLS)", confidence="High",
            last_verified=datetime.utcnow(), notes="Primary customer-facing TLS termination certificate."
        ),
        CryptoAsset(
            cbom_id="CBOM-0002", project_id="PRJ-001", asset_name="Payment Gateway", asset_category="Application",
            business_owner="eBanking Team", technical_owner="Web Platform Engineering", environment="Production",
            hosting_location="On-premises", crypto_asset_type="protocol", algorithm="ECDH / ECDHE", key_length="P-256",
            use_case="Key establishment", protocol_version="TLS 1.2", cipher_suite="TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            library_version="OpenSSL 3.0.18", implementation_type="Protocol-negotiated", location_evidence="api.paymentgateway.com:443",
            data_sensitivity="Critical", data_protection_lifetime=7.0, exposure="Public Internet", system_remaining_life=8.0,
            criticality="High", vendor_dependency="OpenSSL", vendor_pqc_readiness="Under evaluation", upgrade_path="Software upgrade",
            quantum_vulnerable="Yes", transition_status="Deprecated after 2030", recommended_replacement="ML-KEM-768 Hybrid",
            hndl_exposure="Yes", sensitivity_points=3, lifetime_points=2, exposure_points=3, criticality_points=3, upgrade_points=1,
            priority_score=85, suggested_priority="High", migration_priority="High", target_algorithm="X25519 + ML-KEM-768",
            migration_status="Planned", target_date=date(2027, 12, 31), discovery_source="Live TLS handshake", confidence="High",
            last_verified=datetime.utcnow(), notes="CRITICAL: Vulnerable to Harvest Now Decrypt Later."
        ),
        CryptoAsset(
            cbom_id="CBOM-0003", project_id="PRJ-001", asset_name="Payment Gateway", asset_category="Application",
            business_owner="Core Payments", technical_owner="Security Team", environment="Production",
            hosting_location="AWS KMS", crypto_asset_type="key", algorithm="AES-256-GCM", key_length="256 bits",
            use_case="Encryption", protocol_version=None, cipher_suite="AES-256-GCM", library_version="AWS KMS SDK",
            implementation_type="Library call", location_evidence="backend/services/card_encryptor.py:L45",
            cert_subject_key_id="arn:aws:kms:us-east-1:123456789012:key/card-vault-key", trust_anchor=None,
            key_storage_type="KMS", key_state="active", fips_140_validation="FIPS 140-3 Level 3", data_sensitivity="Critical",
            data_protection_lifetime=10.0, exposure="Internal network", system_remaining_life=10.0, criticality="Critical",
            vendor_dependency="AWS", vendor_pqc_readiness="PQC available now", upgrade_path="Configuration change",
            quantum_vulnerable="No", transition_status="NIST Recommended", recommended_replacement="Already quantum-resistant",
            hndl_exposure="No", sensitivity_points=3, lifetime_points=3, exposure_points=1, criticality_points=3, upgrade_points=0,
            priority_score=0, suggested_priority="Low", migration_priority="Low", target_algorithm="AES-256-GCM",
            migration_status="Completed", target_date=date(2030, 1, 1), discovery_source="Static analysis", confidence="High",
            last_verified=datetime.utcnow(), notes="Customer card number vault encryption key."
        ),
        CryptoAsset(
            cbom_id="CBOM-0004", project_id="PRJ-001", asset_name="Payment Gateway", asset_category="TLS endpoint",
            business_owner="Network Ops", technical_owner="SecOps", environment="Production",
            hosting_location="Edge", crypto_asset_type="certificate", algorithm="ECDSA", key_length="P-384",
            use_case="Authentication", protocol_version="TLS 1.3", cipher_suite="TLS_AES_256_GCM_SHA384",
            library_version="Cloudflare TLS", implementation_type="Configuration-driven", location_evidence="cdn.paymentgateway.com:443",
            cert_subject_key_id="CN=cdn.paymentgateway.com", trust_anchor="Let's Encrypt E1",
            cert_expiration=datetime.utcnow() + timedelta(days=15), days_to_expiry=15, key_storage_type="Cloud KMS",
            key_state="active", fips_140_validation="None", data_sensitivity="Moderate", data_protection_lifetime=3.0,
            exposure="Public Internet", system_remaining_life=5.0, criticality="Medium", vendor_dependency="Cloudflare",
            vendor_pqc_readiness="Roadmap committed", upgrade_path="Configuration change", quantum_vulnerable="Yes",
            transition_status="Disallowed after 2035", recommended_replacement="ML-DSA-65", hndl_exposure="No",
            sensitivity_points=1, lifetime_points=1, exposure_points=3, criticality_points=2, upgrade_points=0,
            priority_score=52, suggested_priority="Medium", migration_priority="Medium", target_algorithm="ML-DSA",
            migration_status="Planned", target_date=date(2029, 6, 30), discovery_source="Network scan (TLS)", confidence="High",
            last_verified=datetime.utcnow(), notes="CDN edge certificate."
        ),
        CryptoAsset(
            cbom_id="CBOM-0005", project_id="PRJ-001", asset_name="Payment Gateway", asset_category="Database",
            business_owner="Data Gov", technical_owner="DBA Team", environment="Production",
            hosting_location="AWS Aurora", crypto_asset_type="algorithm", algorithm="SHA-256", key_length="256 bits",
            use_case="Integrity", protocol_version="TLS 1.3", cipher_suite="HMAC-SHA256",
            library_version="cryptography 42.0.5", implementation_type="Library call", location_evidence="backend/services/audit_hasher.py:L19",
            data_sensitivity="High", data_protection_lifetime=7.0, exposure="Internal network", system_remaining_life=10.0,
            criticality="High", vendor_dependency="PyCA", vendor_pqc_readiness="PQC available now", upgrade_path="No change needed",
            quantum_vulnerable="No", transition_status="Approved", recommended_replacement="Already quantum-resistant",
            hndl_exposure="No", sensitivity_points=2, lifetime_points=2, exposure_points=1, criticality_points=2, upgrade_points=0,
            priority_score=0, suggested_priority="Low", migration_priority="Low", target_algorithm="SHA-256",
            migration_status="Completed", target_date=date(2030, 1, 1), discovery_source="Source code analysis", confidence="High",
            last_verified=datetime.utcnow(), notes="Ledger integrity digest."
        ),
        CryptoAsset(
            cbom_id="CBOM-0006", project_id="PRJ-001", asset_name="Legacy Settlement Bridge", asset_category="API service",
            business_owner="eBanking", technical_owner="Settlement Team", environment="Production",
            hosting_location="On-premises", crypto_asset_type="algorithm", algorithm="3DES", key_length="168 bits",
            use_case="Encryption", protocol_version="ISO-8583", cipher_suite="DES-EDE3-CBC",
            library_version="OpenSSL 3.0.18", implementation_type="Legacy adapter", location_evidence="legacy/pin_block.py:L88",
            data_sensitivity="Critical", data_protection_lifetime=10.0, exposure="Internal network", system_remaining_life=4.0,
            criticality="Critical", vendor_dependency="OpenSSL", vendor_pqc_readiness="Deprecated", upgrade_path="Code refactor",
            quantum_vulnerable="Yes", transition_status="Disallowed", recommended_replacement="AES-256-GCM",
            hndl_exposure="Yes", sensitivity_points=3, lifetime_points=3, exposure_points=2, criticality_points=3, upgrade_points=2,
            priority_score=91, suggested_priority="High", migration_priority="High", target_algorithm="AES-256-GCM",
            migration_status="In Progress", target_date=date(2027, 6, 30), discovery_source="Source code analysis", confidence="High",
            last_verified=datetime.utcnow(), notes="Classically weak legacy cipher scheduled for immediate retirement."
        ),
        CryptoAsset(
            cbom_id="CBOM-0007", project_id="PRJ-001", asset_name="Edge Ingress Proxy", asset_category="Web server",
            business_owner="Network Ops", technical_owner="SRE Team", environment="Production",
            hosting_location="AWS us-east-1", crypto_asset_type="protocol", algorithm="ML-KEM-768", key_length="1184 bytes",
            use_case="Key establishment", protocol_version="TLS 1.3", cipher_suite="X25519MLKEM768",
            library_version="nginx 1.25.4 / BoringSSL", implementation_type="Hybrid PQC Pilot", location_evidence="nginx/ssl_hybrid.conf:L12",
            data_sensitivity="High", data_protection_lifetime=7.0, exposure="Public Internet", system_remaining_life=8.0,
            criticality="High", vendor_dependency="Nginx / BoringSSL", vendor_pqc_readiness="PQC available now", upgrade_path="Active pilot",
            quantum_vulnerable="No", transition_status="NIST FIPS 203", recommended_replacement="Already quantum-resistant",
            hndl_exposure="No", sensitivity_points=2, lifetime_points=2, exposure_points=3, criticality_points=3, upgrade_points=0,
            priority_score=0, suggested_priority="Low", migration_priority="Low", target_algorithm="ML-KEM-768",
            migration_status="Completed", target_date=date(2026, 12, 31), discovery_source="Configuration scan", confidence="High",
            last_verified=datetime.utcnow(), notes="Hybrid post-quantum TLS key exchange pilot."
        ),
        # PRJ-002 Crypto Assets
        CryptoAsset(
            cbom_id="CBOM-0101", project_id="PRJ-002", asset_name="identity-mesh-gateway", asset_category="Web server",
            business_owner="Digital Banking", technical_owner="SRE Team", environment="Production",
            hosting_location="AWS EKS", crypto_asset_type="protocol", algorithm="ECDH / ECDHE", key_length="X25519",
            use_case="Key establishment", protocol_version="TLS 1.3", cipher_suite="TLS_AES_256_GCM_SHA384",
            library_version="Envoy 1.29.1", implementation_type="Protocol-negotiated", location_evidence="mesh.identity.internal:8443",
            data_sensitivity="Critical", data_protection_lifetime=8.0, exposure="Public Internet", system_remaining_life=7.0,
            criticality="Critical", vendor_dependency="Envoy / BoringSSL", vendor_pqc_readiness="Roadmap committed", upgrade_path="Sidecar upgrade",
            quantum_vulnerable="Yes", transition_status="Deprecated after 2030", recommended_replacement="X25519 + ML-KEM-768",
            hndl_exposure="Yes", sensitivity_points=3, lifetime_points=3, exposure_points=3, criticality_points=3, upgrade_points=1,
            priority_score=88, suggested_priority="High", migration_priority="High", target_algorithm="ML-KEM-768",
            migration_status="Planned", target_date=date(2028, 3, 31), discovery_source="Service mesh config", confidence="High",
            last_verified=datetime.utcnow(), notes="External identity ingress mTLS/TLS endpoint."
        ),
        CryptoAsset(
            cbom_id="CBOM-0102", project_id="PRJ-002", asset_name="auth-token-signer", asset_category="API service",
            business_owner="Digital Banking", technical_owner="IAM Engineering", environment="Production",
            hosting_location="AWS EKS", crypto_asset_type="key", algorithm="RSA", key_length="2048 bits",
            use_case="Signing", protocol_version="JWT RS256", cipher_suite="RS256",
            library_version="jsonwebtoken 9.0.2", implementation_type="Library call", location_evidence="services/auth/jwt_signer.ts:L34",
            key_storage_type="AWS KMS", key_state="active", data_sensitivity="High", data_protection_lifetime=2.0,
            exposure="Public Internet", system_remaining_life=6.0, criticality="High", vendor_dependency="Auth0 / AWS",
            vendor_pqc_readiness="Under evaluation", upgrade_path="Algorithm rotation", quantum_vulnerable="Yes",
            transition_status="Deprecated after 2030", recommended_replacement="ML-DSA-44", hndl_exposure="No",
            sensitivity_points=2, lifetime_points=1, exposure_points=3, criticality_points=3, upgrade_points=1,
            priority_score=67, suggested_priority="Medium", migration_priority="Medium", target_algorithm="ML-DSA-44",
            migration_status="Planned", target_date=date(2029, 1, 1), discovery_source="Source code analysis", confidence="High",
            last_verified=datetime.utcnow(), notes="OAuth2 / OIDC JWT signing key."
        ),
        CryptoAsset(
            cbom_id="CBOM-0103", project_id="PRJ-002", asset_name="mesh-grpc-channel", asset_category="API service",
            business_owner="Digital Banking", technical_owner="Mesh Team", environment="Production",
            hosting_location="AWS EKS", crypto_asset_type="algorithm", algorithm="ChaCha20-Poly1305", key_length="256 bits",
            use_case="Encryption", protocol_version="TLS 1.3", cipher_suite="TLS_CHACHA20_POLY1305_SHA256",
            library_version="grpc 1.62.1", implementation_type="Protocol-negotiated", location_evidence="grpc_server.go:L102",
            data_sensitivity="High", data_protection_lifetime=5.0, exposure="Internal network", system_remaining_life=8.0,
            criticality="High", vendor_dependency="gRPC", vendor_pqc_readiness="PQC available now", upgrade_path="No change needed",
            quantum_vulnerable="No", transition_status="Approved", recommended_replacement="Already quantum-resistant",
            hndl_exposure="No", sensitivity_points=2, lifetime_points=2, exposure_points=1, criticality_points=2, upgrade_points=0,
            priority_score=0, suggested_priority="Low", migration_priority="Low", target_algorithm="ChaCha20-Poly1305",
            migration_status="Completed", target_date=date(2030, 1, 1), discovery_source="Runtime observation", confidence="High",
            last_verified=datetime.utcnow(), notes="Internal east-west gRPC payload encryption."
        ),
    ]
    db.add_all(crypto_items)

    # 10. Certificates (6 total)
    certs = [
        Certificate(
            project_id="PRJ-001", subject="CN=api.paymentgateway.com", issuer="DigiCert Global Root G2",
            serial_number="04A2B9C81D3E4F56", fingerprint_sha256="7A9F32E14B8C0D92E65431289ABCDEFF0123456789ABCDEF0123456789ABCDEF",
            validity_start=datetime.utcnow() - timedelta(days=340), validity_end=datetime.utcnow() + timedelta(days=22),
            days_remaining=22, signature_algorithm="SHA256withRSA", public_key_algorithm="RSA", public_key_size=2048,
            san_list=["api.paymentgateway.com", "pay.paymentgateway.com"], associated_endpoint="api.paymentgateway.com:443",
            associated_application="Payment Gateway", owner="Web Platform Engineering", renewal_status="Pending"
        ),
        Certificate(
            project_id="PRJ-001", subject="CN=cdn.paymentgateway.com", issuer="Let's Encrypt E1",
            serial_number="08E4F1A23D5C6B79", fingerprint_sha256="123456789ABCDEF0123456789ABCDEF7A9F32E14B8C0D92E65431289ABCDEFF0",
            validity_start=datetime.utcnow() - timedelta(days=75), validity_end=datetime.utcnow() + timedelta(days=15),
            days_remaining=15, signature_algorithm="ECDSAwithSHA384", public_key_algorithm="ECDSA", public_key_size=384,
            san_list=["cdn.paymentgateway.com"], associated_endpoint="cdn.paymentgateway.com:443",
            associated_application="Payment Gateway", owner="Network Ops", renewal_status="Scheduled"
        ),
        Certificate(
            project_id="PRJ-001", subject="CN=settlement.paymentgateway.com", issuer="DigiCert SHA2 Assured ID CA",
            serial_number="09F1C2D3E4A5B6C7", fingerprint_sha256="AA11BB22CC33DD44EE55FF6600112233445566778899AABBCCDDEEFF00112233",
            validity_start=datetime.utcnow() - timedelta(days=295), validity_end=datetime.utcnow() + timedelta(days=70),
            days_remaining=70, signature_algorithm="SHA256withRSA", public_key_algorithm="RSA", public_key_size=4096,
            san_list=["settlement.paymentgateway.com"], associated_endpoint="settlement.paymentgateway.com:443",
            associated_application="Payment Gateway", owner="Settlement Team", renewal_status="Pending"
        ),
        Certificate(
            project_id="PRJ-001", subject="CN=webhook.paymentgateway.com", issuer="Amazon RSA 2048 M02",
            serial_number="0B3C4D5E6F7A8B9C", fingerprint_sha256="BB22CC33DD44EE55FF6600112233445566778899AABBCCDDEEFF001122334455",
            validity_start=datetime.utcnow() - timedelta(days=120), validity_end=datetime.utcnow() + timedelta(days=245),
            days_remaining=245, signature_algorithm="SHA256withRSA", public_key_algorithm="RSA", public_key_size=2048,
            san_list=["webhook.paymentgateway.com"], associated_endpoint="webhook.paymentgateway.com:443",
            associated_application="Payment Gateway", owner="API Team", renewal_status="Renewed"
        ),
        Certificate(
            project_id="PRJ-002", subject="CN=mesh.identity.internal", issuer="Istio Mesh Internal CA",
            serial_number="1122AABBCCDD3344", fingerprint_sha256="CC33DD44EE55FF6600112233445566778899AABBCCDDEEFF0011223344556677",
            validity_start=datetime.utcnow() - timedelta(days=65), validity_end=datetime.utcnow() + timedelta(days=25),
            days_remaining=25, signature_algorithm="ECDSAwithSHA256", public_key_algorithm="ECDSA", public_key_size=256,
            san_list=["mesh.identity.internal", "*.identity.svc.cluster.local"], associated_endpoint="mesh.identity.internal:8443",
            associated_application="Cloud Native Microservices", owner="SRE Team", renewal_status="Scheduled"
        ),
        Certificate(
            project_id="PRJ-002", subject="CN=oidc.identity.globalpayments.com", issuer="GlobalSign Atlas R3",
            serial_number="2233BBCCDDEE4455", fingerprint_sha256="DD44EE55FF6600112233445566778899AABBCCDDEEFF00112233445566778899",
            validity_start=datetime.utcnow() - timedelta(days=180), validity_end=datetime.utcnow() + timedelta(days=185),
            days_remaining=185, signature_algorithm="ECDSAwithSHA384", public_key_algorithm="ECDSA", public_key_size=384,
            san_list=["oidc.identity.globalpayments.com"], associated_endpoint="oidc.identity.globalpayments.com:443",
            associated_application="Cloud Native Microservices", owner="IAM Engineering", renewal_status="Renewed"
        ),
    ]
    db.add_all(certs)

    # 11. Crypto Key Metadata
    keys = [
        CryptoKeyMetadata(project_id="PRJ-001", key_identifier="arn:aws:kms:us-east-1:123456789012:key/card-vault-key", algorithm="AES-256-GCM", key_size=256, purpose="PAN Encryption", key_state="active", storage_type="AWS KMS", kms_reference="card-vault-key", rotation_status="Auto-rotated (90d)", owner="Security Team"),
        CryptoKeyMetadata(project_id="PRJ-001", key_identifier="hsm://prod-hsm-01/slot-3/tls-rsa-2048", algorithm="RSA", key_size=2048, purpose="TLS Key Transport", key_state="active", storage_type="On-Premises HSM", kms_reference="slot-3", rotation_status="Manual (Annual)", owner="Web Platform Engineering"),
        CryptoKeyMetadata(project_id="PRJ-001", key_identifier="hsm://prod-hsm-01/slot-7/settlement-3des", algorithm="3DES", key_size=168, purpose="Legacy PIN Block", key_state="deactivating", storage_type="On-Premises HSM", kms_reference="slot-7", rotation_status="Scheduled Retirement", owner="Settlement Team"),
        CryptoKeyMetadata(project_id="PRJ-002", key_identifier="arn:aws:kms:us-west-2:123456789012:key/oidc-jwt-rs256", algorithm="RSA", key_size=2048, purpose="JWT Signing", key_state="active", storage_type="AWS KMS", kms_reference="oidc-jwt-rs256", rotation_status="Auto-rotated (180d)", owner="IAM Engineering"),
    ]
    db.add_all(keys)

    # 12. Correlated Asset Relationships (SBOM-to-CBOM)
    relationships = [
        AssetRelationship(relationship_id="REL-001", project_id="PRJ-001", scan_id="SCAN-001", source_id="SW-001", source_type="software_component", target_id="CBOM-0001", target_type="crypto_asset", relationship_type="implements", status="Verified", confidence="High", evidence="OpenSSL 3.0.18 provides RSA signature & key transport bound to api.paymentgateway.com", discovery_source="Correlation Engine", verified_by="Lead Cryptographer"),
        AssetRelationship(relationship_id="REL-002", project_id="PRJ-001", scan_id="SCAN-001", source_id="SW-001", source_type="software_component", target_id="CBOM-0002", target_type="crypto_asset", relationship_type="implements", status="Verified", confidence="High", evidence="OpenSSL 3.0.18 negotiates ECDHE key exchange on TLS 1.2 port 443", discovery_source="Correlation Engine", verified_by="Lead Cryptographer"),
        AssetRelationship(relationship_id="REL-003", project_id="PRJ-001", scan_id="SCAN-001", source_id="SW-002", source_type="software_component", target_id="CBOM-0001", target_type="crypto_asset", relationship_type="uses", status="Verified", confidence="High", evidence="FastAPI application terminates TLS at ingress using CN=api.paymentgateway.com", discovery_source="Correlation Engine", verified_by="Lead Cryptographer"),
        AssetRelationship(relationship_id="REL-004", project_id="PRJ-001", scan_id="SCAN-001", source_id="SW-003", source_type="software_component", target_id="CBOM-0003", target_type="crypto_asset", relationship_type="configured_with", status="Candidate", confidence="Medium", evidence="Pydantic models validate card payment schemas prior to KMS AES-256 encryption", discovery_source="Correlation Engine"),
        AssetRelationship(relationship_id="REL-005", project_id="PRJ-001", scan_id="SCAN-001", source_id="SW-006", source_type="software_component", target_id="CBOM-0005", target_type="crypto_asset", relationship_type="implements", status="Verified", confidence="High", evidence="cryptography 42.0.5 computes HMAC-SHA256 digests in audit_hasher.py", discovery_source="Correlation Engine", verified_by="Security Team"),
        AssetRelationship(relationship_id="REL-006", project_id="PRJ-001", scan_id="SCAN-001", source_id="SW-008", source_type="software_component", target_id="CBOM-0007", target_type="crypto_asset", relationship_type="implements", status="Verified", confidence="High", evidence="nginx 1.25.4 enables hybrid X25519MLKEM768 key exchange on edge ingress", discovery_source="Correlation Engine", verified_by="Network Ops"),
        AssetRelationship(relationship_id="REL-007", project_id="PRJ-001", scan_id="SCAN-001", source_id="SW-009", source_type="software_component", target_id="CBOM-0003", target_type="crypto_asset", relationship_type="uses", status="Verified", confidence="High", evidence="boto3 invokes AWS KMS AES-256-GCM envelope encryption", discovery_source="Correlation Engine", verified_by="Cloud Platform"),
        AssetRelationship(relationship_id="REL-008", project_id="PRJ-002", scan_id="SCAN-002", source_id="SW-101", source_type="software_component", target_id="CBOM-0101", target_type="crypto_asset", relationship_type="implements", status="Verified", confidence="High", evidence="Envoy 1.29.1 handles ECDHE X25519 TLS 1.3 ingress connections", discovery_source="Correlation Engine", verified_by="SRE Team"),
        AssetRelationship(relationship_id="REL-009", project_id="PRJ-002", scan_id="SCAN-002", source_id="SW-102", source_type="software_component", target_id="CBOM-0102", target_type="crypto_asset", relationship_type="uses", status="Candidate", confidence="High", evidence="jsonwebtoken 9.0.2 signs OIDC tokens with RSA-2048 RS256", discovery_source="Correlation Engine"),
    ]
    db.add_all(relationships)

    # 13. Vendor Readiness
    vendors = [
        VendorReadiness(vendor="OpenSSL Project", product="OpenSSL", version="3.0.18", dependency_type="Both", support_status="Supported", support_end=date(2026, 9, 7), sbom_available="Yes", vex_available="Yes", cbom_available="Yes", pqc_roadmap_status="In progress (OpenSSL 3.5 ML-KEM/ML-DSA)", committed_pqc_date=date(2025, 10, 1), pqc_clause="Yes", contact_reference="security@openssl.org"),
        VendorReadiness(vendor="FastAPI / Tiangolo", product="fastapi", version="0.110.0", dependency_type="Software", support_status="Supported", sbom_available="Yes", vex_available="No", cbom_available="No", pqc_roadmap_status="Not applicable", contact_reference="github.com/tiangolo/fastapi"),
        VendorReadiness(vendor="Amazon Web Services", product="AWS KMS", version="Current", dependency_type="Cryptography", support_status="Supported", sbom_available="Yes", vex_available="Yes", cbom_available="Yes", pqc_roadmap_status="PQC available now (hybrid ML-KEM)", committed_pqc_date=date(2024, 6, 1), pqc_clause="Yes", contact_reference="aws-security@amazon.com"),
        VendorReadiness(vendor="Cloudflare Inc.", product="Cloudflare Edge TLS", version="2026", dependency_type="Cryptography", support_status="Supported", sbom_available="Yes", vex_available="Yes", cbom_available="Yes", pqc_roadmap_status="PQC available now (X25519+ML-KEM)", committed_pqc_date=date(2024, 9, 1), pqc_clause="Yes", contact_reference="security@cloudflare.com"),
        VendorReadiness(vendor="DigiCert", product="CertCentral PKI", version="Enterprise", dependency_type="Cryptography", support_status="Supported", sbom_available="No", vex_available="No", cbom_available="Yes", pqc_roadmap_status="ML-DSA preview CA available", committed_pqc_date=date(2026, 6, 1), pqc_clause="Under negotiation", contact_reference="pki-support@digicert.com"),
        VendorReadiness(vendor="F5 / NGINX", product="NGINX Plus", version="1.25.4", dependency_type="Both", support_status="Supported", sbom_available="Yes", vex_available="Yes", cbom_available="Partial", pqc_roadmap_status="Supported with BoringSSL / OpenSSL 3.5", committed_pqc_date=date(2026, 3, 1), pqc_clause="Yes", contact_reference="nginx-security@f5.com"),
    ]
    db.add_all(vendors)

    # 14. Remediation Tasks
    tasks = [
        RemediationTask(task_id="REM-001", project_id="PRJ-001", title="Upgrade OpenSSL to 3.0.19 (Fix CVE-2023-0286 & CVE-2023-0464)", finding_type="vulnerability", priority="Critical", status="In progress", assignee="Platform Engineering", due_date=date(2026, 12, 15)),
        RemediationTask(task_id="REM-002", project_id="PRJ-001", title="Renew api.paymentgateway.com TLS Certificate (22d left)", finding_type="certificate", priority="High", status="Open", assignee="Web Platform Engineering", due_date=date(2026, 12, 10)),
        RemediationTask(task_id="REM-003", project_id="PRJ-001", title="Retire Legacy 3DES PIN Block Cipher in Settlement Bridge", finding_type="crypto_migration", priority="Critical", status="In progress", assignee="Settlement Team", due_date=date(2027, 6, 30)),
        RemediationTask(task_id="REM-004", project_id="PRJ-001", title="Enable Hybrid X25519+ML-KEM-768 on Payment API Gateway", finding_type="crypto_migration", priority="High", status="Planned", assignee="Lead Cryptographer", due_date=date(2027, 12, 31)),
        RemediationTask(task_id="REM-005", project_id="PRJ-002", title="Patch Envoy 1.29.1 to 1.29.3 (CVE-2024-27919 KEV)", finding_type="vulnerability", priority="Critical", status="Open", assignee="SRE Team", due_date=date(2026, 12, 5)),
    ]
    db.add_all(tasks)

    # 15. Audit Logs
    logs = [
        AuditLog(timestamp=datetime.utcnow() - timedelta(hours=3), user_email="admin@xbom.enterprise", action="SCAN_LAUNCHED", resource_type="scan_job", resource_id="SCAN-001", ip_address="10.0.4.12"),
        AuditLog(timestamp=datetime.utcnow() - timedelta(hours=2, minutes=45), user_email="admin@xbom.enterprise", action="SCAN_COMPLETED", resource_type="scan_job", resource_id="SCAN-001", ip_address="10.0.4.12"),
        AuditLog(timestamp=datetime.utcnow() - timedelta(hours=2), user_email="admin@xbom.enterprise", action="RELATIONSHIP_VERIFIED", resource_type="asset_relationship", resource_id="REL-001", ip_address="10.0.4.12"),
        AuditLog(timestamp=datetime.utcnow() - timedelta(hours=1), user_email="admin@xbom.enterprise", action="EXPORT_CYCLONEDX", resource_type="project", resource_id="PRJ-001", ip_address="10.0.4.12"),
    ]
    db.add_all(logs)

    # 16. Users
    if not db.query(User).filter(User.email == "admin@xbom.enterprise").first():
        admin_user = User(
            email="admin@xbom.enterprise",
            hashed_password="scrypt:32768:8:1$hashedpassword$example",
            full_name="Enterprise SecOps Admin",
            role="admin"
        )
        db.add(admin_user)

    # 17. Extended Enterprise Dataset (additional components, vulns, crypto, certs, keys, rels, vendors, tasks)
    extra_components = [
        ("SW-012", "PRJ-001", "Payment Gateway", "requests", "2.31.0", "Library", "pypi", "Apache-2.0", "High", "Public", 1, 61.0, "Supported"),
        ("SW-013", "PRJ-001", "Payment Gateway", "urllib3", "2.0.7", "Library", "pypi", "MIT", "High", "Public", 1, 54.0, "Supported"),
        ("SW-014", "PRJ-001", "Payment Gateway", "celery", "5.3.6", "Framework", "pypi", "BSD-3-Clause", "Medium", "Internal", 0, 16.0, "Supported"),
        ("SW-015", "PRJ-001", "Payment Gateway", "starlette", "0.36.3", "Framework", "pypi", "BSD-3-Clause", "High", "Public", 1, 64.0, "Supported"),
        ("SW-016", "PRJ-001", "Payment Gateway", "httpx", "0.27.0", "Module", "pypi", "BSD-3-Clause", "Medium", "Public", 0, 19.0, "Supported"),
        ("SW-017", "PRJ-001", "Payment Gateway", "curl", "8.5.0", "Application", "deb", "MIT", "High", "Public", 1, 71.0, "Supported"),
        ("SW-018", "PRJ-001", "Payment Gateway", "libcrypto3", "3.0.13", "Library", "apk", "Apache-2.0", "Critical", "Public", 1, 79.0, "Supported"),
        ("SW-019", "PRJ-001", "Payment Gateway", "redis-py", "5.0.3", "Module", "pypi", "MIT", "Medium", "Internal", 0, 14.0, "Supported"),
        ("SW-020", "PRJ-001", "Payment Gateway", "pycryptodome", "3.20.0", "Library", "pypi", "BSD-2-Clause", "High", "Public", 0, 29.0, "Supported"),
        ("SW-106", "PRJ-002", "Cloud Native Microservices", "react", "18.2.0", "Framework", "npm", "MIT", "Medium", "Public", 0, 12.0, "Supported"),
        ("SW-107", "PRJ-002", "Cloud Native Microservices", "axios", "1.6.7", "Library", "npm", "MIT", "High", "Public", 1, 63.0, "Supported"),
        ("SW-108", "PRJ-002", "Cloud Native Microservices", "express", "4.18.2", "Framework", "npm", "MIT", "High", "Public", 1, 66.0, "Supported"),
        ("SW-109", "PRJ-002", "Cloud Native Microservices", "rustls", "0.23.4", "Library", "cargo", "Apache-2.0", "High", "Internal", 0, 10.0, "Supported"),
        ("SW-110", "PRJ-002", "Cloud Native Microservices", "go-jose", "3.0.1", "Module", "golang", "Apache-2.0", "High", "Public", 1, 73.0, "Supported"),
        ("SW-201", "PRJ-003", "Open Banking Partner API", "bouncycastle", "1.77", "Library", "maven", "MIT", "Critical", "Public", 1, 84.0, "Supported"),
        ("SW-202", "PRJ-003", "Open Banking Partner API", "spring-boot", "3.2.4", "Framework", "maven", "Apache-2.0", "High", "Public", 1, 69.0, "Supported"),
        ("SW-203", "PRJ-003", "Open Banking Partner API", "openjdk", "21.0.2", "Runtime", "generic", "GPL-2.0-with-classpath-exception", "High", "Public", 1, 56.0, "Supported"),
        ("SW-204", "PRJ-003", "Open Banking Partner API", "keycloak-core", "24.0.1", "Application", "maven", "Apache-2.0", "Critical", "Public", 1, 76.0, "Supported"),
        ("SW-205", "PRJ-003", "Open Banking Partner API", "nimbus-jose-jwt", "9.37.3", "Module", "maven", "Apache-2.0", "High", "Public", 0, 24.0, "Supported"),
        # PRJ-004: Enterprise Healthcare Portal
        ("SW-301", "PRJ-004", "Enterprise Healthcare Portal", "hapi-fhir-base", "7.0.2", "Framework", "maven", "Apache-2.0", "Critical", "Public", 1, 79.0, "Supported"),
        ("SW-302", "PRJ-004", "Enterprise Healthcare Portal", "openssl", "3.0.12", "Library", "deb", "Apache-2.0", "Critical", "Public", 1, 88.0, "Supported"),
        ("SW-303", "PRJ-004", "Enterprise Healthcare Portal", "dotnet-runtime", "8.0.3", "Runtime", "generic", "MIT", "High", "Public", 1, 67.0, "Supported"),
        ("SW-304", "PRJ-004", "Enterprise Healthcare Portal", "azure-keyvault-keys", "4.6.0", "Module", "nuget", "MIT", "High", "Internal", 0, 14.0, "Supported"),
        ("SW-305", "PRJ-004", "Enterprise Healthcare Portal", "webrtc-native", "122.0.1", "Library", "generic", "BSD-3-Clause", "High", "Public", 1, 74.0, "Supported"),
        ("SW-306", "PRJ-004", "Enterprise Healthcare Portal", "npgsql", "8.0.2", "Library", "nuget", "PostgreSQL", "Medium", "Internal", 0, 18.0, "Supported"),
        ("SW-307", "PRJ-004", "Enterprise Healthcare Portal", "haproxy", "2.9.6", "Application", "deb", "GPL-2.0", "High", "Public", 1, 65.0, "Supported"),
        # PRJ-005: Zero-Trust Corporate VPN & IAM
        ("SW-401", "PRJ-005", "Zero-Trust Corporate VPN & IAM", "wireguard-go", "0.0.20230223", "Application", "golang", "MIT", "Critical", "Public", 0, 22.0, "Supported"),
        ("SW-402", "PRJ-005", "Zero-Trust Corporate VPN & IAM", "strongswan", "5.9.13", "Application", "deb", "GPL-2.0", "High", "Public", 1, 75.0, "Supported"),
        ("SW-403", "PRJ-005", "Zero-Trust Corporate VPN & IAM", "hashicorp-vault", "1.15.6", "Application", "golang", "BSL-1.1", "Critical", "Internal", 1, 81.0, "Supported"),
        ("SW-404", "PRJ-005", "Zero-Trust Corporate VPN & IAM", "go-webauthn", "0.10.2", "Library", "golang", "BSD-3-Clause", "High", "Public", 0, 19.0, "Supported"),
        ("SW-405", "PRJ-005", "Zero-Trust Corporate VPN & IAM", "liboqs", "0.10.0", "Library", "generic", "MIT", "High", "Internal", 0, 11.0, "Supported"),
        ("SW-406", "PRJ-005", "Zero-Trust Corporate VPN & IAM", "coredns", "1.11.1", "Application", "golang", "Apache-2.0", "Medium", "Internal", 1, 52.0, "Supported"),
        ("SW-407", "PRJ-005", "Zero-Trust Corporate VPN & IAM", "openssh", "9.6p1", "Application", "deb", "BSD-2-Clause", "High", "Public", 1, 77.0, "Supported"),
        # PRJ-006: AI Fraud Detection Pipeline
        ("SW-501", "PRJ-006", "AI Fraud Detection Pipeline", "torch", "2.2.1", "Framework", "pypi", "BSD-3-Clause", "Critical", "Internal", 1, 83.0, "Supported"),
        ("SW-502", "PRJ-006", "AI Fraud Detection Pipeline", "onnxruntime", "1.17.1", "Runtime", "pypi", "MIT", "High", "Internal", 1, 62.0, "Supported"),
        ("SW-503", "PRJ-006", "AI Fraud Detection Pipeline", "kafka-clients", "3.7.0", "Library", "maven", "Apache-2.0", "High", "Internal", 1, 68.0, "Supported"),
        ("SW-504", "PRJ-006", "AI Fraud Detection Pipeline", "triton-inference-server", "24.02", "Application", "generic", "BSD-3-Clause", "Critical", "Internal", 1, 72.0, "Supported"),
        ("SW-505", "PRJ-006", "AI Fraud Detection Pipeline", "cryptography", "42.0.5", "Library", "pypi", "Apache-2.0", "High", "Internal", 0, 26.0, "Supported"),
        ("SW-506", "PRJ-006", "AI Fraud Detection Pipeline", "ray", "2.9.3", "Framework", "pypi", "Apache-2.0", "Critical", "Internal", 1, 87.0, "Supported"),
        ("SW-507", "PRJ-006", "AI Fraud Detection Pipeline", "scikit-learn", "1.4.1", "Library", "pypi", "BSD-3-Clause", "Medium", "Internal", 0, 15.0, "Supported"),
    ]
    scan_map = {
        "PRJ-001": "SCAN-001", "PRJ-002": "SCAN-002", "PRJ-003": "SCAN-003",
        "PRJ-004": "SCAN-004", "PRJ-005": "SCAN-005", "PRJ-006": "SCAN-006",
    }
    verified_crypto_libs = {
        "bouncycastle", "rustls", "pycryptodome", "go-jose", "libcrypto3", "nimbus-jose-jwt",
        "openssl", "azure-keyvault-keys", "webrtc-native", "wireguard-go", "strongswan",
        "hashicorp-vault", "go-webauthn", "liboqs", "openssh", "cryptography", "kafka-clients"
    }
    for sid, pid, app, name, ver, ctype, eco, lic, crit, exp, findings, risk, life in extra_components:
        db.add(SoftwareComponent(
            sbom_id=sid, project_id=pid, application=app, release=ver,
            name=name, version=ver, component_type=ctype, ecosystem=eco,
            purl=f"pkg:{eco}/{name}@{ver}", declared_license=lic, concluded_license=lic,
            dependency_scope="Runtime", directness="Direct", install_path="manifest/lockfile",
            criticality=crit, exposure=exp, scan_id=scan_map.get(pid, "SCAN-001"),
            discovery_tool="Syft / Native", bom_ref=f"pkg:{eco}/{name}@{ver}",
            cbom_link_status="Verified" if name in verified_crypto_libs else "None",
            remediation_owner="Platform SecOps", remediation_status="Open",
            open_findings=findings, max_open_risk=risk, lifecycle=life
        ))

    extra_vulns = [
        ("F-011", "SW-012", "requests", "2.31.0", "CVE-2024-35195", "OSV", 5.6, "No", "Yes", "High", "Public", "2.32.0", "Session verify=False persistence across redirects", 61.0, "Medium"),
        ("F-012", "SW-013", "urllib3", "2.0.7", "CVE-2024-37891", "GHSA", 4.4, "No", "Yes", "High", "Public", "2.2.2", "Proxy-Authorization header not stripped on cross-origin redirect", 54.0, "Medium"),
        ("F-013", "SW-015", "starlette", "0.36.3", "CVE-2024-47874", "GHSA", 7.5, "No", "Yes", "High", "Public", "0.40.0", "Multipart form DoS via excessive part buffering", 64.0, "Medium"),
        ("F-014", "SW-017", "curl", "8.5.0", "CVE-2024-2398", "NVD", 8.6, "No", "Yes", "High", "Public", "8.7.1", "HTTP/2 push headers memory leak", 71.0, "High"),
        ("F-015", "SW-018", "libcrypto3", "3.0.13", "CVE-2024-2511", "NVD", 7.5, "Yes", "Yes", "Critical", "Public", "3.0.14", "Unbounded memory growth in TLSv1.3 session cache", 79.0, "High"),
        ("F-016", "SW-107", "axios", "1.6.7", "CVE-2024-39338", "OSV", 7.5, "No", "Yes", "High", "Public", "1.7.4", "SSRF via unexpected protocol-relative URLs", 63.0, "Medium"),
        ("F-017", "SW-108", "express", "4.18.2", "CVE-2024-29041", "GHSA", 6.1, "No", "Yes", "High", "Public", "4.19.2", "Open redirect via malformed location header", 66.0, "Medium"),
        ("F-018", "SW-110", "go-jose", "3.0.1", "CVE-2024-28180", "OSV", 7.5, "No", "Yes", "High", "Public", "4.0.1", "JWE decompression bomb denial of service", 73.0, "High"),
        ("F-019", "SW-201", "bouncycastle", "1.77", "CVE-2024-29857", "NVD", 7.5, "Yes", "Yes", "Critical", "Public", "1.78", "EC point validation CPU exhaustion in F2m curves", 84.0, "High"),
        ("F-020", "SW-202", "spring-boot", "3.2.4", "CVE-2024-22262", "NVD", 8.1, "No", "Yes", "High", "Public", "3.2.5", "UriComponentsBuilder open redirect / SSRF", 69.0, "Medium"),
        ("F-021", "SW-203", "openjdk", "21.0.2", "CVE-2024-21094", "NVD", 5.3, "No", "Unknown", "High", "Public", "21.0.3", "HotSpot C2 compiler optimization correctness flaw", 56.0, "Medium"),
        ("F-022", "SW-204", "keycloak-core", "24.0.1", "CVE-2024-3656", "GHSA", 7.8, "No", "Yes", "Critical", "Public", "24.0.4", "Fine-grained admin permission escalation", 76.0, "High"),
        # PRJ-004 Vulnerabilities
        ("F-023", "SW-301", "hapi-fhir-base", "7.0.2", "CVE-2024-28114", "GHSA", 8.2, "No", "Yes", "Critical", "Public", "7.0.4", "Improper FHIR bundle authorization check exposing PHI", 79.0, "High"),
        ("F-024", "SW-302", "openssl", "3.0.12", "CVE-2024-0727", "NVD / OSV", 8.8, "Yes", "Yes", "Critical", "Public", "3.0.13", "PKCS12 decoding NULL pointer dereference DoS", 88.0, "High"),
        ("F-025", "SW-303", "dotnet-runtime", "8.0.3", "CVE-2024-30105", "NVD", 7.5, "No", "Yes", "High", "Public", "8.0.6", "System.Formats.Asn1 denial of service during cert parsing", 67.0, "Medium"),
        ("F-026", "SW-305", "webrtc-native", "122.0.1", "CVE-2024-3159", "NVD", 8.1, "Yes", "Yes", "High", "Public", "123.0.0", "Out-of-bounds read in DTLS-SRTP media frame handler", 74.0, "High"),
        ("F-027", "SW-307", "haproxy", "2.9.6", "CVE-2024-27908", "NVD", 6.5, "No", "Yes", "High", "Public", "2.9.7", "HTTP/2 trailer parsing memory exhaustion", 65.0, "Medium"),
        # PRJ-005 Vulnerabilities
        ("F-028", "SW-402", "strongswan", "5.9.13", "CVE-2023-41913", "NVD", 7.5, "No", "Yes", "High", "Public", "5.9.14", "IKEv2 EAP-TLS certificate validation bypass edge case", 75.0, "High"),
        ("F-029", "SW-403", "hashicorp-vault", "1.15.6", "CVE-2024-2048", "GHSA", 8.0, "No", "Yes", "Critical", "Internal", "1.16.1", "PKI secrets engine CRL cache race condition", 81.0, "High"),
        ("F-030", "SW-406", "coredns", "1.11.1", "CVE-2024-24786", "OSV", 5.9, "No", "Unknown", "Medium", "Internal", "1.11.3", "DNS-over-TLS forwarding loop under malformed query", 52.0, "Medium"),
        ("F-031", "SW-407", "openssh", "9.6p1", "CVE-2024-6387", "NVD / OSV", 8.1, "Yes", "Yes", "Critical", "Public", "9.8p1", "regreSSHion signal handler race condition in sshd", 77.0, "High"),
        # PRJ-006 Vulnerabilities
        ("F-032", "SW-501", "torch", "2.2.1", "CVE-2024-31580", "NVD / OSV", 8.8, "Yes", "Yes", "Critical", "Internal", "2.2.2", "Heap buffer overflow in PyTorch model deserialization", 83.0, "High"),
        ("F-033", "SW-502", "onnxruntime", "1.17.1", "CVE-2024-27318", "GHSA", 6.5, "No", "Yes", "High", "Internal", "1.17.3", "Directory traversal in external tensor data loader", 62.0, "Medium"),
        ("F-034", "SW-503", "kafka-clients", "3.7.0", "CVE-2024-27309", "NVD", 7.4, "No", "Yes", "High", "Internal", "3.7.1", "SASL SCRAM authentication downgrade risk on reconnect", 68.0, "Medium"),
        ("F-035", "SW-504", "triton-inference-server", "24.02", "CVE-2024-0087", "NVD", 7.8, "No", "Yes", "Critical", "Internal", "24.04", "Shared memory IPC privilege escalation in inference backend", 72.0, "High"),
        ("F-036", "SW-506", "ray", "2.9.3", "CVE-2023-48022", "NVD / CISA KEV", 9.8, "Yes", "Yes", "Critical", "Internal", "2.10.0", "ShadowRay unauthenticated remote job submission RCE", 87.0, "High"),
    ]
    for fid, sid, cname, cver, adv, src, cvss, kev, reach, crit, exp, fix, evid, risk, prio in extra_vulns:
        db.add(SoftwareVulnerability(
            finding_id=fid, sbom_id=sid, component_name=cname, component_version=cver,
            advisory_id=adv, source=src, cvss_base=cvss, cvss_version="3.1",
            known_exploited=kev, reachability=reach, criticality=crit, exposure=exp,
            fixed_version=fix, evidence=evid, owner="SecOps", status="Open",
            risk_score=risk, priority=prio
        ))

    extra_crypto = [
        ("CBOM-0008", "PRJ-001", "Webhook Dispatcher", "API service", "algorithm", "SHA-1", "160 bits", "Integrity", "HTTPS", "HMAC-SHA1", "Legacy webhook signer", "Yes", "Yes", 89, "High", "In Progress", "SHA-256"),
        ("CBOM-0009", "PRJ-001", "Card Vault Backup", "Database", "key", "AES-256-GCM", "256 bits", "Encryption", None, "AES-256-GCM", "AWS KMS Backup Key", "No", "No", 0, "Low", "Completed", "AES-256-GCM"),
        ("CBOM-0010", "PRJ-001", "Partner mTLS Client", "API service", "certificate", "ECDSA", "P-256", "Authentication", "TLS 1.3", "TLS_AES_128_GCM_SHA256", "partner-mtls.paymentgateway.com", "Yes", "No", 61, "Medium", "Planned", "ML-DSA-65"),
        ("CBOM-0104", "PRJ-002", "Service Mesh CA", "Infrastructure", "certificate", "EdDSA (Ed25519)", "256 bits", "Authentication", "mTLS", "TLS_AES_256_GCM_SHA384", "Istio Root CA", "Yes", "No", 58, "Medium", "Planned", "ML-DSA-44"),
        ("CBOM-0105", "PRJ-002", "Session Cache Store", "Database", "key", "AES-128-GCM", "128 bits", "Encryption", None, "AES-128-GCM", "Redis TLS Session Key", "No", "No", 20, "Low", "Planned", "AES-256-GCM"),
        ("CBOM-0201", "PRJ-003", "fapi.openbanking.eu", "TLS endpoint", "certificate", "RSA", "2048 bits", "Authentication", "TLS 1.2", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "fapi.openbanking.eu:443", "Yes", "No", 81, "High", "Planned", "ML-DSA-65"),
        ("CBOM-0202", "PRJ-003", "fapi.openbanking.eu", "TLS endpoint", "protocol", "ECDH / ECDHE", "P-384", "Key establishment", "TLS 1.3", "TLS_AES_256_GCM_SHA384", "fapi.openbanking.eu:443", "Yes", "Yes", 87, "High", "Planned", "X25519 + ML-KEM-768"),
        ("CBOM-0203", "PRJ-003", "FAPI JWS Signer", "API service", "key", "ECDSA", "P-256", "Signing", "FAPI 2.0", "ES256", "HSM Slot 9", "Yes", "No", 70, "High", "Planned", "ML-DSA-44"),
        ("CBOM-0204", "PRJ-003", "FAPI PQC Pilot", "API service", "protocol", "ML-KEM-1024", "1568 bytes", "Key establishment", "TLS 1.3", "X25519MLKEM1024", "Sandbox Ingress", "No", "No", 0, "Low", "Completed", "ML-KEM-1024"),
        # PRJ-004 Crypto Assets
        ("CBOM-0301", "PRJ-004", "portal.healthcare.org", "TLS endpoint", "certificate", "RSA", "2048 bits", "Authentication", "TLS 1.2", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "portal.healthcare.org:443", "Yes", "Yes", 90, "High", "Planned", "ML-DSA-65"),
        ("CBOM-0302", "PRJ-004", "ehr-phi-vault-db", "Database", "key", "AES-256-GCM", "256 bits", "Encryption", None, "AES-256-GCM", "Azure Key Vault PHI CMK", "No", "No", 0, "Low", "Completed", "AES-256-GCM"),
        ("CBOM-0303", "PRJ-004", "Telehealth DTLS-SRTP", "API service", "protocol", "ECDH / ECDHE", "P-256", "Key establishment", "DTLS 1.2", "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "webrtc-media-relay:3478", "Yes", "Yes", 86, "High", "In Progress", "X25519 + ML-KEM-768"),
        ("CBOM-0304", "PRJ-004", "FHIR Patient Signer", "API service", "key", "RSA", "2048 bits", "Signing", "SMART on FHIR", "RS384", "fhir-ehr-api/jwt_signer.cs:L42", "Yes", "No", 72, "High", "Planned", "ML-DSA-44"),
        ("CBOM-0305", "PRJ-004", "DICOM Imaging Hash", "Database", "algorithm", "SHA-256", "256 bits", "Integrity", None, "SHA-256", "pacs-integrity-service:L18", "No", "No", 0, "Low", "Completed", "SHA-256"),
        # PRJ-005 Crypto Assets
        ("CBOM-0401", "PRJ-005", "ztna-wireguard-concentrator", "Network appliance", "protocol", "ChaCha20-Poly1305", "256 bits", "Encryption", "WireGuard Noise_IK", "ChaCha20Poly1305 + Curve25519", "wg0-concentrator:51820", "Yes", "Yes", 82, "High", "In Progress", "PQ-WireGuard (Rosenpass ML-KEM)"),
        ("CBOM-0402", "PRJ-005", "IPsec Fallback Gateway", "Network appliance", "protocol", "ECDH / ECDHE", "P-384", "Key establishment", "IKEv2", "AES_GCM_16_256 / ECP_384", "strongswan/ipsec.conf:L24", "Yes", "Yes", 84, "High", "Planned", "IKEv2 PPK + ML-KEM-768"),
        ("CBOM-0403", "PRJ-005", "sso.corp-iam.internal", "TLS endpoint", "certificate", "ECDSA", "P-384", "Authentication", "TLS 1.3", "TLS_AES_256_GCM_SHA384", "sso.corp-iam.internal:443", "Yes", "No", 64, "Medium", "Planned", "ML-DSA-65"),
        ("CBOM-0404", "PRJ-005", "FIDO2 WebAuthn Verifier", "API service", "key", "EdDSA (Ed25519)", "256 bits", "Authentication", "FIDO2 / CTAP2", "Ed25519", "iam-sso/webauthn.go:L91", "Yes", "No", 55, "Medium", "Planned", "ML-DSA-44"),
        ("CBOM-0405", "PRJ-005", "Corp PQC Lab Tunnel", "Network appliance", "protocol", "ML-KEM-768", "1184 bytes", "Key establishment", "TLS 1.3", "X25519MLKEM768", "liboqs-gateway:8443", "No", "No", 0, "Low", "Completed", "ML-KEM-768"),
        # PRJ-006 Crypto Assets
        ("CBOM-0501", "PRJ-006", "kafka-tx-event-bus", "Message broker", "protocol", "ECDH / ECDHE", "P-256", "Key establishment", "TLS 1.3", "TLS_AES_256_GCM_SHA384", "kafka-broker.internal:9093", "Yes", "No", 62, "Medium", "Planned", "X25519 + ML-KEM-768"),
        ("CBOM-0502", "PRJ-006", "ml-model-registry.internal", "TLS endpoint", "certificate", "RSA", "4096 bits", "Authentication", "TLS 1.3", "TLS_AES_256_GCM_SHA384", "ml-model-registry.internal:443", "Yes", "No", 59, "Medium", "Planned", "ML-DSA-65"),
        ("CBOM-0503", "PRJ-006", "Model Weight Signer", "Container image", "key", "ECDSA", "P-256", "Signing", "Sigstore Cosign", "ECDSA-P256-SHA256", "mlops/sign_model.py:L27", "Yes", "No", 66, "Medium", "Planned", "ML-DSA-44"),
        ("CBOM-0504", "PRJ-006", "Feature Store Encryption", "Database", "key", "AES-256-GCM", "256 bits", "Encryption", None, "AES-256-GCM", "GCP KMS feature-store-cmek", "No", "No", 0, "Low", "Completed", "AES-256-GCM"),
        ("CBOM-0505", "PRJ-006", "Fraud Inference gRPC", "Container image", "algorithm", "ChaCha20-Poly1305", "256 bits", "Encryption", "TLS 1.3", "TLS_CHACHA20_POLY1305_SHA256", "triton-grpc:8001", "No", "No", 0, "Low", "Completed", "ChaCha20-Poly1305"),
    ]
    for cid, pid, aname, acat, ctype, algo, klen, ucase, proto, csuite, evid, qv, hndl, score, prio, mstat, targ in extra_crypto:
        db.add(CryptoAsset(
            cbom_id=cid, project_id=pid, asset_name=aname, asset_category=acat,
            environment="Production", hosting_location="AWS / On-premises",
            crypto_asset_type=ctype, algorithm=algo, key_length=klen, use_case=ucase,
            protocol_version=proto, cipher_suite=csuite, library_version="OpenSSL / BouncyCastle",
            implementation_type="Protocol-negotiated", location_evidence=evid,
            data_sensitivity="High", data_protection_lifetime=7.0, exposure="Public Internet",
            system_remaining_life=8.0, criticality="High", quantum_vulnerable=qv,
            recommended_replacement=targ, hndl_exposure=hndl, priority_score=score,
            suggested_priority=prio, migration_priority=prio, target_algorithm=targ,
            migration_status=mstat, target_date=date(2028, 6, 30),
            discovery_source="Automated X-BOM Scanner", confidence="High", last_verified=datetime.utcnow()
        ))

    extra_certs = [
        ("PRJ-001", "CN=partner-mtls.paymentgateway.com", "DigiCert Client CA", 48, "ECDSA", 256, "partner-mtls.paymentgateway.com:443", "Pending"),
        ("PRJ-003", "CN=fapi.openbanking.eu", "QuoVadis QWAC EU CA", 19, "RSA", 2048, "fapi.openbanking.eu:443", "Pending"),
        ("PRJ-003", "CN=signing.openbanking.eu", "QuoVadis QSealC EU CA", 112, "ECDSA", 256, "signing.openbanking.eu:443", "Renewed"),
        ("PRJ-004", "CN=portal.healthcare.org", "DigiCert TLS RSA SHA256 2020 CA1", 12, "RSA", 2048, "portal.healthcare.org:443", "Pending"),
        ("PRJ-004", "CN=fhir.healthcare.org", "Sectigo ECC Domain Validation CA", 94, "ECDSA", 384, "fhir.healthcare.org:443", "Renewed"),
        ("PRJ-005", "CN=sso.corp-iam.internal", "Enterprise Root PKI CA G3", 28, "ECDSA", 384, "sso.corp-iam.internal:443", "Scheduled"),
        ("PRJ-005", "CN=vpn-gateway.corp-iam.internal", "Enterprise Root PKI CA G3", 160, "RSA", 4096, "vpn-gateway.corp-iam.internal:443", "Renewed"),
        ("PRJ-006", "CN=ml-model-registry.internal", "GCP Private CA Authority", 35, "RSA", 4096, "ml-model-registry.internal:443", "Scheduled"),
        ("PRJ-006", "CN=kafka-broker.internal", "Confluent Internal TLS CA", 210, "ECDSA", 256, "kafka-broker.internal:9093", "Renewed"),
    ]
    for pid, subj, iss, days, palg, psize, ep, rstat in extra_certs:
        db.add(Certificate(
            project_id=pid, subject=subj, issuer=iss, serial_number=f"SER-{days}-{psize}",
            fingerprint_sha256=f"FP-{pid}-{days}-ABCDEF0123456789",
            validity_start=datetime.utcnow() - timedelta(days=300),
            validity_end=datetime.utcnow() + timedelta(days=days),
            days_remaining=days, signature_algorithm=f"SHA256with{palg}",
            public_key_algorithm=palg, public_key_size=psize,
            san_list=[subj.replace("CN=", "")], associated_endpoint=ep,
            associated_application=pid, owner="PKI Operations", renewal_status=rstat
        ))

    extra_rels = [
        ("REL-010", "PRJ-001", "SCAN-001", "SW-018", "CBOM-0008", "implements", "Verified", "High", "libcrypto3 provides legacy HMAC-SHA1 webhook signing"),
        ("REL-011", "PRJ-001", "SCAN-001", "SW-020", "CBOM-0009", "uses", "Verified", "High", "pycryptodome wraps AES-256-GCM vault backup encryption"),
        ("REL-012", "PRJ-001", "SCAN-001", "SW-017", "CBOM-0010", "uses", "Candidate", "Medium", "curl mTLS client uses ECDSA-P256 client certificate"),
        ("REL-013", "PRJ-002", "SCAN-002", "SW-109", "CBOM-0104", "implements", "Verified", "High", "rustls verifies Ed25519 Istio Root CA certificates"),
        ("REL-014", "PRJ-002", "SCAN-002", "SW-105", "CBOM-0105", "configured_with", "Candidate", "Medium", "redis 7.2.4 configured with AES-128-GCM session cache"),
        ("REL-015", "PRJ-003", "SCAN-003", "SW-201", "CBOM-0201", "implements", "Verified", "High", "BouncyCastle 1.77 handles FAPI RSA-2048 certificate chain"),
        ("REL-016", "PRJ-003", "SCAN-003", "SW-201", "CBOM-0202", "implements", "Verified", "High", "BouncyCastle 1.77 negotiates ECDHE P-384 key agreement"),
        ("REL-017", "PRJ-003", "SCAN-003", "SW-205", "CBOM-0203", "uses", "Verified", "High", "nimbus-jose-jwt signs FAPI payloads using ES256 HSM key"),
        ("REL-018", "PRJ-004", "SCAN-004", "SW-302", "CBOM-0301", "implements", "Verified", "High", "OpenSSL 3.0.12 terminates TLS 1.2 RSA-2048 on portal.healthcare.org"),
        ("REL-019", "PRJ-004", "SCAN-004", "SW-304", "CBOM-0302", "uses", "Verified", "High", "azure-keyvault-keys wraps PHI database AES-256-GCM CMK"),
        ("REL-020", "PRJ-004", "SCAN-004", "SW-305", "CBOM-0303", "implements", "Verified", "High", "webrtc-native negotiates DTLS-SRTP ECDHE-P256 media encryption"),
        ("REL-021", "PRJ-004", "SCAN-004", "SW-301", "CBOM-0304", "uses", "Candidate", "Medium", "hapi-fhir-base signs SMART-on-FHIR tokens with RS384"),
        ("REL-022", "PRJ-005", "SCAN-005", "SW-401", "CBOM-0401", "implements", "Verified", "High", "wireguard-go implements Noise_IK ChaCha20-Poly1305 VPN tunnels"),
        ("REL-023", "PRJ-005", "SCAN-005", "SW-402", "CBOM-0402", "implements", "Verified", "High", "strongswan negotiates IKEv2 ECDHE-P384 IPsec fallback tunnels"),
        ("REL-024", "PRJ-005", "SCAN-005", "SW-404", "CBOM-0404", "implements", "Verified", "High", "go-webauthn verifies Ed25519 hardware FIDO2 assertions"),
        ("REL-025", "PRJ-005", "SCAN-005", "SW-405", "CBOM-0405", "implements", "Verified", "High", "liboqs powers X25519MLKEM768 hybrid PQC lab tunnel"),
        ("REL-026", "PRJ-006", "SCAN-006", "SW-503", "CBOM-0501", "implements", "Verified", "High", "kafka-clients negotiates TLS 1.3 ECDHE-P256 for event streaming"),
        ("REL-027", "PRJ-006", "SCAN-006", "SW-505", "CBOM-0503", "uses", "Verified", "High", "cryptography signs ML model artifacts using ECDSA-P256"),
        ("REL-028", "PRJ-006", "SCAN-006", "SW-504", "CBOM-0505", "implements", "Candidate", "High", "triton-inference-server uses ChaCha20-Poly1305 gRPC transport"),
    ]
    for rid, pid, sid, src, tgt, rtype, stat, conf, evid in extra_rels:
        db.add(AssetRelationship(
            relationship_id=rid, project_id=pid, scan_id=sid,
            source_id=src, source_type="software_component", target_id=tgt, target_type="crypto_asset",
            relationship_type=rtype, status=stat, confidence=conf, evidence=evid,
            discovery_source="Correlation Engine", verified_by="SecOps Architect" if stat == "Verified" else None
        ))

    extra_vendors = [
        ("Legion of the Bouncy Castle", "bcprov-jdk18on", "1.77", "Both", "Supported", "Yes", "Yes", "Yes", "ML-KEM & ML-DSA experimental support included", "Yes"),
        ("Envoy Proxy / CNCF", "Envoy", "1.29.1", "Both", "Supported", "Yes", "Yes", "Partial", "BoringSSL hybrid PQC roadmap", "Under negotiation"),
        ("Red Hat / Keycloak", "Keycloak", "24.0.1", "Software", "Supported", "Yes", "Yes", "No", "Aligned with OpenJDK PQC timeline", "No"),
        ("VMware / Broadcom", "Spring Boot", "3.2.4", "Software", "Supported", "Yes", "Yes", "No", "Inherits JDK JCA provider PQC support", "No"),
        ("HashiCorp", "Vault Enterprise", "1.15.6", "Both", "Supported", "Yes", "Yes", "Yes", "HSM PKCS#11 PQC key-wrap roadmap", "Yes"),
        ("Microsoft Azure", "Azure Key Vault", "Current", "Cryptography", "Supported", "Yes", "Yes", "Yes", "SymCrypt ML-KEM/ML-DSA preview", "Yes"),
        ("Open Quantum Safe", "liboqs", "0.10.0", "Cryptography", "Supported", "Yes", "No", "Yes", "PQC reference library (ML-KEM, ML-DSA)", "Yes"),
        ("Confluent", "Confluent Kafka", "3.7.0", "Both", "Supported", "Yes", "Yes", "Partial", "Inherits JVM JSSE / OpenSSL PQC", "Under negotiation"),
        ("NVIDIA", "Triton Inference Server", "24.02", "Software", "Supported", "Yes", "Yes", "No", "Uses BoringSSL / OpenSSL TLS stack", "No"),
    ]
    for vend, prod, ver, dtype, sup, sb, vx, cb, pqc_st, clause in extra_vendors:
        db.add(VendorReadiness(
            vendor=vend, product=prod, version=ver, dependency_type=dtype,
            support_status=sup, sbom_available=sb, vex_available=vx, cbom_available=cb,
            pqc_roadmap_status=pqc_st, pqc_clause=clause, contact_reference=f"security@{prod.lower().replace(' ', '')}.org"
        ))

    extra_tasks = [
        ("REM-006", "PRJ-001", "Replace HMAC-SHA1 Webhook Signing with HMAC-SHA256", "crypto_migration", "High", "In progress", "API Team", date(2027, 1, 31)),
        ("REM-007", "PRJ-001", "Upgrade libcrypto3 to 3.0.14 (CVE-2024-2511 KEV)", "vulnerability", "Critical", "Open", "Platform Engineering", date(2026, 12, 12)),
        ("REM-008", "PRJ-003", "Renew fapi.openbanking.eu QWAC Certificate (19d left)", "certificate", "Critical", "Open", "PKI Operations", date(2026, 12, 8)),
        ("REM-009", "PRJ-003", "Upgrade BouncyCastle 1.77 to 1.78 (CVE-2024-29857 KEV)", "vulnerability", "High", "Open", "API Security", date(2026, 12, 14)),
        ("REM-010", "PRJ-002", "Upgrade go-jose to 4.0.1 (CVE-2024-28180)", "vulnerability", "High", "Planned", "Mesh Team", date(2026, 12, 20)),
        ("REM-011", "PRJ-004", "Renew portal.healthcare.org TLS Cert (12d left)", "certificate", "Critical", "Open", "Clinical Platform", date(2026, 12, 5)),
        ("REM-012", "PRJ-004", "Upgrade OpenSSL 3.0.12 to 3.0.14 (CVE-2024-0727 KEV)", "vulnerability", "Critical", "In progress", "SecOps", date(2026, 12, 10)),
        ("REM-013", "PRJ-004", "Upgrade hapi-fhir-base to 7.0.4 (PHI Authorization Fix)", "vulnerability", "High", "Open", "Clinical Platform", date(2026, 12, 18)),
        ("REM-014", "PRJ-005", "Patch OpenSSH 9.6p1 to 9.8p1 (CVE-2024-6387 regreSSHion)", "vulnerability", "Critical", "In progress", "Zero-Trust Infra", date(2026, 12, 4)),
        ("REM-015", "PRJ-005", "Deploy Rosenpass ML-KEM Key Exchange on WireGuard Concentrator", "crypto_migration", "High", "In progress", "NetSec Team", date(2027, 4, 30)),
        ("REM-016", "PRJ-005", "Upgrade HashiCorp Vault to 1.16.1 (PKI CRL Fix)", "vulnerability", "High", "Open", "Platform Sec", date(2026, 12, 22)),
        ("REM-017", "PRJ-006", "Upgrade Ray 2.9.3 to 2.10.0 (CVE-2023-48022 ShadowRay)", "vulnerability", "Critical", "Open", "ML Platform", date(2026, 12, 3)),
        ("REM-018", "PRJ-006", "Upgrade PyTorch 2.2.1 to 2.2.2 (CVE-2024-31580)", "vulnerability", "Critical", "In progress", "ML Platform", date(2026, 12, 9)),
        ("REM-019", "PRJ-006", "Migrate Sigstore Model Signing from ECDSA-P256 to ML-DSA-44", "crypto_migration", "Medium", "Planned", "MLOps", date(2028, 6, 30)),
    ]
    for tid, pid, title, ftype, prio, stat, assg, due in extra_tasks:
        db.add(RemediationTask(
            task_id=tid, project_id=pid, title=title, finding_type=ftype,
            priority=prio, status=stat, assignee=assg, due_date=due
        ))

    extra_keys = [
        ("PRJ-003", "hsm://eu-hsm-01/slot-9/fapi-es256", "ECDSA", 256, "FAPI 2.0 JWS Signing", "active", "On-Premises HSM", "slot-9", "Auto-rotated (90d)", "API Security"),
        ("PRJ-004", "https://healthcare-kv.vault.azure.net/keys/phi-cmk", "AES-256-GCM", 256, "HIPAA PHI Database CMK", "active", "Azure Key Vault", "phi-cmk", "Auto-rotated (90d)", "Clinical Compliance"),
        ("PRJ-005", "hsm://corp-vault/transit/fido2-ed25519", "EdDSA (Ed25519)", 256, "FIDO2 Assertion Verification", "active", "HashiCorp Vault", "fido2-ed25519", "Auto-rotated (180d)", "IAM Engineering"),
        ("PRJ-006", "projects/fraud-ml/locations/us-central1/keyRings/fs/cryptoKeys/cmek", "AES-256-GCM", 256, "Feature Store CMEK", "active", "GCP KMS", "feature-store-cmek", "Auto-rotated (90d)", "MLOps"),
    ]
    for pid, kid, alg, ksize, purp, kstate, stype, kref, rstat, own in extra_keys:
        db.add(CryptoKeyMetadata(
            project_id=pid, key_identifier=kid, algorithm=alg, key_size=ksize,
            purpose=purp, key_state=kstate, storage_type=stype, kms_reference=kref,
            rotation_status=rstat, owner=own
        ))

    extra_licenses = [
        ("LIC-005", "SW-203", "GPL-2.0-with-classpath-exception", "GPL-2.0-with-classpath-exception", "Approved", "Legal & Compliance", "Completed", "Classpath exception permits commercial linking."),
        ("LIC-006", "SW-307", "GPL-2.0", "GPL-2.0", "Conditional", "Open Source Review Board", "Completed", "Standalone binary reverse-proxy deployment only."),
        ("LIC-007", "SW-403", "BSL-1.1", "BSL-1.1", "Under Review", "Legal & Compliance", "Pending", "Verify internal-only HashiCorp Vault usage rights."),
        ("LIC-008", "SW-501", "BSD-3-Clause", "BSD-3-Clause", "Approved", "Open Source Review Board", "Completed", "Permissive ML framework license."),
    ]
    for rid, sid, dec, con, pol, own, stat, note in extra_licenses:
        db.add(LicenseReview(
            review_id=rid, sbom_id=sid, declared_license=dec, concluded_license=con,
            policy_decision=pol, owner=own, status=stat, notes=note
        ))

    extra_logs = [
        AuditLog(timestamp=datetime.utcnow() - timedelta(minutes=45), user_email="admin@xbom.enterprise", action="SCAN_COMPLETED", resource_type="scan_job", resource_id="SCAN-004", ip_address="10.0.4.12"),
        AuditLog(timestamp=datetime.utcnow() - timedelta(minutes=30), user_email="admin@xbom.enterprise", action="SCAN_COMPLETED", resource_type="scan_job", resource_id="SCAN-005", ip_address="10.0.4.12"),
        AuditLog(timestamp=datetime.utcnow() - timedelta(minutes=15), user_email="admin@xbom.enterprise", action="SCAN_COMPLETED", resource_type="scan_job", resource_id="SCAN-006", ip_address="10.0.4.12"),
        AuditLog(timestamp=datetime.utcnow() - timedelta(minutes=5), user_email="admin@xbom.enterprise", action="RELATIONSHIP_VERIFIED", resource_type="asset_relationship", resource_id="REL-022", ip_address="10.0.4.12"),
    ]
    db.add_all(extra_logs)

    db.commit()
    print("Database seeding completed successfully!")
    db.close()

if __name__ == "__main__":
    init_db()
