import hashlib
import shutil
import subprocess
from typing import Dict, Any


def verify_artifact_digest(observed: str, expected: str, algorithm: str = "sha256") -> Dict[str, Any]:
    normalized_algorithm = algorithm.lower()
    if normalized_algorithm not in ("sha256", "sha512"):
        return {"status": "Unsupported", "reason": "Only SHA-256 and SHA-512 are supported."}
    if not expected:
        return {"status": "Unverified", "reason": "No trusted expected hash was provided."}
    match = hashlib.sha256(observed.encode()).hexdigest().lower() == expected.lower() if normalized_algorithm == "sha256" else hashlib.sha512(observed.encode()).hexdigest().lower() == expected.lower()
    return {
        "status": "Verified" if match else "Mismatch",
        "algorithm": normalized_algorithm,
        "observed_hash": observed,
        "expected_hash": expected,
    }


def cosign_verify(bundle_reference: str, artifact_reference: str) -> Dict[str, Any]:
    cosign = shutil.which("cosign")
    if not cosign:
        return {"status": "Unavailable", "reason": "cosign binary is not installed."}
    command = [cosign, "verify", "--bundle", bundle_reference, artifact_reference]
    try:
        completed = subprocess.run(command, capture_output=True, text=True, timeout=60, check=False)
        return {
            "status": "Verified" if completed.returncode == 0 else "Failed",
            "stdout": completed.stdout[:2000],
            "sanitized_stderr": completed.stderr[:2000].replace(bundle_reference, "[REFERENCE]").replace(artifact_reference, "[REFERENCE]"),
        }
    except subprocess.TimeoutExpired:
        return {"status": "Failed", "reason": "cosign verification timed out."}
