import os
import re
from typing import Dict, Any, List
from app.scanners.base import BaseScanner, ScannerCapabilities, ScanResult, DiscoveredCryptoAsset

CRYPTO_PATTERNS = [
    (r"\b(AES[-_]?(128|192|256)?[-_]?(GCM|CBC|CTR|ECB)?)\b", "AES", "Symmetric encryption", "algorithm"),
    (r"\b(RSA[-_]?(2048|3072|4096)?)\b", "RSA", "Digital signature, Key transport", "algorithm"),
    (r"\b(ECDSA|P-256|P-384|secp256k1|secp256r1)\b", "ECDSA", "Digital signature", "algorithm"),
    (r"\b(ECDH|X25519|X448)\b", "ECDH / ECDHE", "Key agreement", "algorithm"),
    (r"\b(Ed25519|Ed448)\b", "EdDSA (Ed25519, Ed448)", "Digital signature", "algorithm"),
    (r"\b(SHA[-_]?(256|384|512|1|3))\b", "SHA", "Integrity, Hash function", "algorithm"),
    (r"\b(MD5|DES|3DES|TripleDES|RC4)\b", "DES / Legacy Weak", "Legacy encryption", "algorithm"),
    (r"\b(ML-KEM|Kyber|ML-DSA|Dilithium|SLH-DSA|SPHINCS\+)\b", "ML-KEM (FIPS 203)", "Post-quantum Key encapsulation", "algorithm"),
    (r"\b(TLSv1\.3|TLS 1\.3)\b", "TLS 1.3", "Secure transport protocol", "protocol"),
    (r"\b(TLSv1\.2|TLS 1\.2)\b", "TLS 1.2", "Secure transport protocol", "protocol"),
]

class CryptoSourceScanner(BaseScanner):
    def get_capabilities(self) -> ScannerCapabilities:
        return ScannerCapabilities(
            name="Static Cryptography Source Scanner",
            target_types=["Source-code repository", "Directory", "Filesystem"],
            ecosystems=["python", "javascript", "go", "java", "rust", "c_cpp"],
            supports_sbom=False,
            supports_cbom=True,
            description="Scans source files for cryptographic API calls, algorithm usage, and security parameters."
        )

    async def scan(self, target_type: str, locator: str, config: Dict[str, Any]) -> ScanResult:
        result = ScanResult(success=True)
        discovered: List[DiscoveredCryptoAsset] = []

        if not os.path.exists(locator):
            return ScanResult(success=False, errors=[f"Locator not found: {locator}"])

        valid_exts = {".py", ".js", ".ts", ".go", ".java", ".rs", ".c", ".cpp", ".h", ".cs", ".php", ".rb", ".json", ".yaml", ".yml"}
        excluded_manifests = {"package.json", "package-lock.json"}
        target_files = []
        if os.path.isfile(locator):
            if os.path.basename(locator).lower() not in excluded_manifests:
                target_files.append(locator)
        else:
            for root, _, files in os.walk(locator):
                for f in files:
                    ext = os.path.splitext(f)[1].lower()
                    if (
                        ext in valid_exts
                        and f.lower() not in excluded_manifests
                        and "node_modules" not in root
                        and ".git" not in root
                        and "venv" not in root
                    ):
                        target_files.append(os.path.join(root, f))

        seen_algo_files = set()
        for file_path in target_files:
            try:
                with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                    for line_no, line in enumerate(f, 1):
                        for pattern, canonical_name, use_case, asset_type in CRYPTO_PATTERNS:
                            match = re.search(pattern, line, re.IGNORECASE)
                            if match:
                                matched_str = match.group(0)
                                key = (canonical_name, file_path)
                                if key not in seen_algo_files:
                                    seen_algo_files.add(key)
                                    discovered.append(DiscoveredCryptoAsset(
                                        algorithm=canonical_name,
                                        crypto_asset_type=asset_type,
                                        key_length="256 bits" if "256" in matched_str else ("2048 bits" if "2048" in matched_str else None),
                                        use_case=use_case,
                                        evidence=f"{os.path.basename(file_path)}:L{line_no}: {line.strip()[:100]}",
                                        source_file=file_path
                                    ))
            except Exception as e:
                result.errors.append(f"Could not read {file_path}: {str(e)}")

        result.crypto_assets = discovered
        result.log = f"Scanned {len(target_files)} source files. Discovered {len(discovered)} cryptographic asset references."
        return result
