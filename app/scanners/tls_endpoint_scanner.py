import socket
import ssl
from datetime import datetime
from typing import Dict, Any, List
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from app.scanners.base import BaseScanner, ScannerCapabilities, ScanResult, DiscoveredCryptoAsset

class TLSEndpointScanner(BaseScanner):
    def get_capabilities(self) -> ScannerCapabilities:
        return ScannerCapabilities(
            name="Live TLS Endpoint Scanner",
            target_types=["TLS Endpoint", "Web Server", "API Service"],
            ecosystems=["network", "x509"],
            supports_sbom=False,
            supports_cbom=True,
            description="Performs live TLS handshake inspection, retrieves X.509 cert chains, cipher suites, and key sizes."
        )

    async def scan(self, target_type: str, locator: str, config: Dict[str, Any]) -> ScanResult:
        result = ScanResult(success=True)
        crypto_assets: List[DiscoveredCryptoAsset] = []

        # Parse host and port from locator (e.g., "example.com:443" or "example.com")
        locator_clean = locator.replace("https://", "").replace("http://", "").split("/")[0]
        if ":" in locator_clean:
            host, port_str = locator_clean.split(":", 1)
            port = int(port_str)
        else:
            host = locator_clean
            port = 443

        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE

            with socket.create_connection((host, port), timeout=6.0) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cipher_info = ssock.cipher() # (name, version, bits)
                    tls_version = ssock.version()
                    cert_der = ssock.getpeercert(binary_form=True)

                    cipher_name = cipher_info[0] if cipher_info else "Unknown"
                    tls_proto = tls_version or "TLS 1.3"

                    # 1. Add Protocol & Cipher suite asset
                    crypto_assets.append(DiscoveredCryptoAsset(
                        algorithm=cipher_name,
                        crypto_asset_type="protocol",
                        use_case="Data in transit encryption",
                        protocol_version=tls_proto,
                        cipher_suite=cipher_name,
                        evidence=f"Live TLS handshake at {host}:{port} negotiated {tls_proto} with {cipher_name}"
                    ))

                    # 2. Parse X.509 Certificate
                    if cert_der:
                        cert = x509.load_der_x509_certificate(cert_der, default_backend())
                        subject = cert.subject.rfc4514_string()
                        issuer = cert.issuer.rfc4514_string()
                        not_after = cert.not_valid_after_utc.strftime("%Y-%m-%d %H:%M:%S")
                        pub_key = cert.public_key()
                        
                        algo_name = "RSA"
                        key_size_str = "2048 bits"
                        if hasattr(pub_key, "key_size"):
                            key_size_str = f"{pub_key.key_size} bits"
                        if "EllipticCurve" in pub_key.__class__.__name__:
                            algo_name = "ECDSA"
                            key_size_str = f"{pub_key.curve.name}"

                        crypto_assets.append(DiscoveredCryptoAsset(
                            algorithm=algo_name,
                            crypto_asset_type="certificate",
                            key_length=key_size_str,
                            use_case="Authentication",
                            protocol_version=tls_proto,
                            cipher_suite=cipher_name,
                            cert_subject=subject,
                            trust_anchor=issuer,
                            cert_expiration=not_after,
                            evidence=f"Server X.509 certificate presented by {host}:{port}; Serial: {cert.serial_number}"
                        ))

            result.crypto_assets = crypto_assets
            result.log = f"Successfully scanned TLS endpoint {host}:{port}. Discovered {len(crypto_assets)} cryptographic assets."
        except Exception as e:
            result.success = False
            result.errors.append(f"TLS connection to {host}:{port} failed: {str(e)}")
            result.log = f"Handshake failed: {str(e)}"

        return result
