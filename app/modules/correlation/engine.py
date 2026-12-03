from typing import List, Dict, Any, Optional
from datetime import datetime
from sqlalchemy.orm import Session
from app.models.entities import SoftwareComponent, CryptoAsset, AssetRelationship

def relationship_status_from_evidence(has_direct_evidence: bool) -> str:
    """Return Verified only for direct, independently traceable evidence."""
    return "Verified" if has_direct_evidence else "Candidate"

KNOWN_CRYPTO_LIBRARIES = {
    "openssl": {
        "provides": ["RSA", "ECDSA", "AES", "AES-256-GCM", "SHA-256", "TLS 1.2", "TLS 1.3"],
        "confidence": "High",
        "evidence": "OpenSSL libcrypto / libssl standard symbols and header definitions"
    },
    "cryptography": {
        "provides": ["RSA", "ECDSA", "Ed25519", "AES", "AES-GCM", "ChaCha20", "X.509"],
        "confidence": "High",
        "evidence": "Python cryptography hazmat primitive bindings"
    },
    "pycryptodome": {
        "provides": ["RSA", "AES", "DES", "SHA-256"],
        "confidence": "High",
        "evidence": "PyCryptodome Crypto.Cipher and Crypto.PublicKey modules"
    },
    "bouncycastle": {
        "provides": ["RSA", "ECDSA", "ML-KEM", "AES", "DSA"],
        "confidence": "High",
        "evidence": "Bouncy Castle JCE provider classes"
    },
    "bcrypt": {
        "provides": ["bcrypt", "Blowfish"],
        "confidence": "High",
        "evidence": "Password hashing derivative based on Blowfish cipher"
    },
    "jsonwebtoken": {
        "provides": ["RS256", "HS256", "ES256"],
        "confidence": "Medium",
        "evidence": "JWT signature verification and signing algorithms"
    },
    "fastapi": {
        "provides": ["TLS 1.3", "HTTPS"],
        "confidence": "Medium",
        "evidence": "Web framework ASGI TLS deployment configuration"
    },
    "uvicorn": {
        "provides": ["TLS 1.3", "TLS 1.2"],
        "confidence": "Medium",
        "evidence": "ASGI server SSL/TLS context configuration"
    }
}

class CorrelationEngine:
    def __init__(self, db: Session):
        self.db = db

    def correlate_project(self, project_id: str, scan_id: Optional[str] = None) -> List[Dict[str, Any]]:
        """
        Executes automated correlation between Software Components and Cryptographic Assets
        for a given project or scan.
        """
        comp_query = self.db.query(SoftwareComponent).filter(SoftwareComponent.project_id == project_id)
        crypto_query = self.db.query(CryptoAsset).filter(CryptoAsset.project_id == project_id)
        
        if scan_id:
            comp_query = comp_query.filter(SoftwareComponent.scan_id == scan_id)
            crypto_query = crypto_query.filter(CryptoAsset.scan_id == scan_id)

        components = comp_query.all()
        crypto_assets = crypto_query.all()

        correlations_created = []

        for comp in components:
            comp_name_lower = comp.name.lower()
            matched_crypto_items = []
            
            # Check if component is a known crypto provider
            for lib_name, lib_meta in KNOWN_CRYPTO_LIBRARIES.items():
                if lib_name in comp_name_lower:
                    for crypto in crypto_assets:
                        algo_match = any(p.lower() in crypto.algorithm.lower() for p in lib_meta["provides"])
                        lib_in_crypto = comp_name_lower in (crypto.library_version or "").lower() or comp_name_lower in (crypto.vendor_dependency or "").lower()
                        
                        if algo_match or lib_in_crypto:
                            matched_crypto_items.append((crypto, lib_meta))

            # If matched, create or update AssetRelationship
            rel_count = 0
            for crypto, lib_meta in matched_crypto_items:
                rel_id = f"REL-{comp.sbom_id}-{crypto.cbom_id}"
                
                existing = self.db.query(AssetRelationship).filter(
                    AssetRelationship.relationship_id == rel_id
                ).first()

                direct_evidence = bool(
                    crypto.location_evidence
                    and (
                        comp_name_lower in (crypto.location_evidence or "").lower()
                        or comp_name_lower in (crypto.library_version or "").lower()
                    )
                )
                status = relationship_status_from_evidence(direct_evidence)

                if not existing:
                    new_rel = AssetRelationship(
                        relationship_id=rel_id,
                        project_id=project_id,
                        scan_id=scan_id or comp.scan_id,
                        source_id=comp.sbom_id,
                        source_type="software_component",
                        target_id=crypto.cbom_id,
                        target_type="crypto_asset",
                        relationship_type="implements" if "algorithm" in crypto.crypto_asset_type.lower() else "uses",
                        status=status,
                        confidence=lib_meta["confidence"],
                        evidence=f"Correlated via {comp.name}@{comp.version} -> {crypto.algorithm} ({lib_meta['evidence']})",
                        discovery_source="Correlation Engine",
                        first_observed=datetime.utcnow(),
                        last_observed=datetime.utcnow()
                    )
                    self.db.add(new_rel)
                    correlations_created.append({
                        "relationship_id": rel_id,
                        "source": comp.name,
                        "target": crypto.algorithm,
                        "status": status
                    })
                    rel_count += 1
                else:
                    existing.last_observed = datetime.utcnow()
                    rel_count += 1

            if rel_count > 0:
                comp.cbom_link_status = "Verified"
            else:
                comp.cbom_link_status = "No crypto" if comp.cbom_link_status == "Candidate" else comp.cbom_link_status

        self.db.commit()
        return correlations_created
