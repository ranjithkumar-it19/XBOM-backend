import os
import shutil
from typing import Dict, Any


class IntegrationRegistry:
    def status(self) -> Dict[str, Any]:
        def binary(name: str) -> Dict[str, Any]:
            path = shutil.which(name)
            return {"available": bool(path), "status": "Available" if path else "Unavailable", "path": path}

        return {
            "vulnerability_sources": {
                "OSV": {"available": True, "status": "Available", "auth_required": False},
                "NVD": {
                    "available": bool(os.getenv("NVD_API_KEY")),
                    "status": "Available" if os.getenv("NVD_API_KEY") else "Credential required",
                },
                "GitHub Security Advisories": {
                    "available": bool(os.getenv("GITHUB_TOKEN")),
                    "status": "Available" if os.getenv("GITHUB_TOKEN") else "Credential required",
                },
                "CISA KEV": {"available": True, "status": "Available", "auth_required": False},
                "FIRST EPSS": {"available": True, "status": "Available", "auth_required": False},
            },
            "sbom_scanners": {
                "Syft": binary("syft"),
                "Trivy": binary("trivy"),
                "Grype": binary("grype"),
                "OSV-Scanner": binary("osv-scanner"),
            },
            "cbom_collectors": {
                "OpenSSL": binary("openssl"),
                "testssl.sh": binary("testssl.sh"),
                "CBOMkit": {"available": bool(os.getenv("CBOMKIT_ENDPOINT")), "status": "Configured" if os.getenv("CBOMKIT_ENDPOINT") else "Unavailable"},
                "Semgrep": binary("semgrep"),
            },
            "attestation": {
                "Cosign": binary("cosign"),
                "in-toto": binary("in-toto"),
                "SLSA verifier": binary("slsa-verifier"),
            },
            "cloud_kms": {
                "AWS": {"available": bool(os.getenv("AWS_ROLE_ARN") or os.getenv("AWS_PROFILE")), "status": "Configured" if os.getenv("AWS_ROLE_ARN") or os.getenv("AWS_PROFILE") else "Credential required"},
                "Azure": {"available": bool(os.getenv("AZURE_TENANT_ID")), "status": "Configured" if os.getenv("AZURE_TENANT_ID") else "Credential required"},
                "GCP": {"available": bool(os.getenv("GOOGLE_APPLICATION_CREDENTIALS")), "status": "Configured" if os.getenv("GOOGLE_APPLICATION_CREDENTIALS") else "Credential required"},
            },
        }
