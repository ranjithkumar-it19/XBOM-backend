from abc import ABC, abstractmethod
from typing import Dict, Any, List, Optional
from pydantic import BaseModel

class ScannerCapabilities(BaseModel):
    name: str
    target_types: List[str]
    ecosystems: List[str]
    supports_sbom: bool
    supports_cbom: bool
    description: str

class DiscoveredComponent(BaseModel):
    name: str
    version: str
    component_type: str = "Library"
    ecosystem: str = "generic"
    purl: Optional[str] = None
    cpe: Optional[str] = None
    license: Optional[str] = None
    dependency_scope: str = "Runtime"
    directness: str = "Direct"
    install_path: Optional[str] = None
    evidence: Optional[str] = None

class DiscoveredCryptoAsset(BaseModel):
    algorithm: str
    crypto_asset_type: str = "algorithm" # algorithm, certificate, protocol, key
    key_length: Optional[str] = None
    use_case: str = "General"
    protocol_version: Optional[str] = None
    cipher_suite: Optional[str] = None
    library_version: Optional[str] = None
    cert_subject: Optional[str] = None
    trust_anchor: Optional[str] = None
    cert_expiration: Optional[str] = None
    evidence: str
    source_file: Optional[str] = None

class ScanResult(BaseModel):
    success: bool
    components: List[DiscoveredComponent] = []
    crypto_assets: List[DiscoveredCryptoAsset] = []
    errors: List[str] = []
    log: str = ""

class BaseScanner(ABC):
    @abstractmethod
    def get_capabilities(self) -> ScannerCapabilities:
        pass

    @abstractmethod
    async def scan(self, target_type: str, locator: str, config: Dict[str, Any]) -> ScanResult:
        pass
