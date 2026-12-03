import os
from typing import Dict, Any


def aws_kms_status() -> Dict[str, Any]:
    if not (os.getenv("AWS_ROLE_ARN") or os.getenv("AWS_PROFILE")):
        return {"provider": "AWS", "status": "Credential required", "keys": []}
    return {
        "provider": "AWS",
        "status": "Configured",
        "keys": [],
        "limitations": "Use the AWS SDK with least-privilege kms:ListKeys/GetKeyMetadata access; private key material is never collected.",
    }


def azure_key_vault_status() -> Dict[str, Any]:
    if not os.getenv("AZURE_TENANT_ID"):
        return {"provider": "Azure", "status": "Credential required", "keys": []}
    return {
        "provider": "Azure",
        "status": "Configured",
        "keys": [],
        "limitations": "Use Azure credential and Key Vault metadata APIs only; key bytes are never collected.",
    }


def gcp_kms_status() -> Dict[str, Any]:
    if not os.getenv("GOOGLE_APPLICATION_CREDENTIALS"):
        return {"provider": "GCP", "status": "Credential required", "keys": []}
    return {
        "provider": "GCP",
        "status": "Configured",
        "keys": [],
        "limitations": "Use Cloud KMS metadata APIs with scoped IAM; key material is never collected.",
    }
