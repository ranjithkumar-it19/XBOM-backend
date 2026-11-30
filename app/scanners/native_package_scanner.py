import os
import json
import re
from typing import Dict, Any, List
from app.scanners.base import BaseScanner, ScannerCapabilities, ScanResult, DiscoveredComponent

class NativePackageScanner(BaseScanner):
    def get_capabilities(self) -> ScannerCapabilities:
        return ScannerCapabilities(
            name="Native Package Scanner",
            target_types=["Directory", "Repository", "Archive", "Filesystem"],
            ecosystems=["pypi", "npm", "cargo", "golang", "maven"],
            supports_sbom=True,
            supports_cbom=False,
            description="High-performance native parser for lockfiles and package manifests."
        )

    async def scan(self, target_type: str, locator: str, config: Dict[str, Any]) -> ScanResult:
        result = ScanResult(success=True)
        components: List[DiscoveredComponent] = []

        if not os.path.exists(locator):
            return ScanResult(
                success=False,
                errors=[f"Target path does not exist: {locator}"],
                log=f"Path not found: {locator}"
            )

        # Walk directory or read single file
        target_files = []
        if os.path.isfile(locator):
            target_files.append(locator)
        else:
            for root, _, files in os.walk(locator):
                for f in files:
                    target_files.append(os.path.join(root, f))

        for file_path in target_files:
            fname = os.path.basename(file_path).lower()
            try:
                # 1. Python requirements.txt
                if fname.endswith("requirements.txt") or fname == "requirements":
                    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                        for line in f:
                            line = line.strip()
                            if not line or line.startswith("#"):
                                continue
                            # parse package==version or >=
                            match = re.match(r"^([a-zA-Z0-9_\-\.]+)\s*([=><~^!]+)\s*([a-zA-Z0-9_\-\.]+)", line)
                            if match:
                                pkg, op, ver = match.group(1), match.group(2), match.group(3)
                                components.append(DiscoveredComponent(
                                    name=pkg,
                                    version=ver,
                                    component_type="Library",
                                    ecosystem="pypi",
                                    purl=f"pkg:pypi/{pkg}@{ver}",
                                    install_path=file_path,
                                    evidence=f"Manifest: {line}"
                                ))

                # 2. Node package.json / package-lock.json
                elif fname == "package.json":
                    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                        data = json.load(f)
                        deps = data.get("dependencies", {})
                        for pkg, ver_spec in deps.items():
                            clean_ver = re.sub(r"[^0-9\.]", "", ver_spec) or ver_spec
                            components.append(DiscoveredComponent(
                                name=pkg,
                                version=clean_ver,
                                component_type="Library",
                                ecosystem="npm",
                                purl=f"pkg:npm/{pkg}@{clean_ver}",
                                install_path=file_path,
                                evidence=f"package.json dependencies: {pkg}:{ver_spec}"
                            ))

                # 3. Cargo.lock
                elif fname == "cargo.lock":
                    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read()
                        packages = re.findall(r'\[\[package\]\]\s+name\s*=\s*"([^"]+)"\s+version\s*=\s*"([^"]+)"', content)
                        for pkg, ver in packages:
                            components.append(DiscoveredComponent(
                                name=pkg,
                                version=ver,
                                component_type="Library",
                                ecosystem="cargo",
                                purl=f"pkg:cargo/{pkg}@{ver}",
                                install_path=file_path,
                                evidence="Cargo.lock [[package]] block"
                            ))

                # 4. go.mod
                elif fname == "go.mod":
                    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                        for line in f:
                            line = line.strip()
                            match = re.match(r"^([a-zA-Z0-9_\-\./]+)\s+(v[0-9\.\-]+)", line)
                            if match:
                                pkg, ver = match.group(1), match.group(2)
                                components.append(DiscoveredComponent(
                                    name=pkg,
                                    version=ver,
                                    component_type="Module",
                                    ecosystem="golang",
                                    purl=f"pkg:golang/{pkg}@{ver}",
                                    install_path=file_path,
                                    evidence=f"go.mod require: {line}"
                                ))

            except Exception as e:
                result.errors.append(f"Error parsing {file_path}: {str(e)}")

        result.components = components
        result.log = f"Discovered {len(components)} software components in {locator}."
        return result
