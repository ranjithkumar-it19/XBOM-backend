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

        package_lock_directories = {
            os.path.dirname(path)
            for path in target_files
            if os.path.basename(path).lower() == "package-lock.json"
        }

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

                # 2. Node package-lock.json
                elif fname == "package-lock.json":
                    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                        data = json.load(f)

                    seen_packages = set()

                    def add_package(name, package_data, evidence, directness):
                        if not isinstance(package_data, dict):
                            return
                        version = package_data.get("version")
                        if not isinstance(name, str) or not name or not isinstance(version, str) or not version:
                            return

                        identity = (name, version)
                        if identity in seen_packages:
                            return
                        seen_packages.add(identity)
                        components.append(DiscoveredComponent(
                            name=name,
                            version=version,
                            component_type="Library",
                            ecosystem="npm",
                            purl=f"pkg:npm/{name}@{version}",
                            dependency_scope="Development" if package_data.get("dev") else "Runtime",
                            directness=directness,
                            install_path=file_path,
                            evidence=evidence
                        ))

                    packages = data.get("packages", {})
                    if isinstance(packages, dict):
                        for package_path, package_data in packages.items():
                            if not package_path or not isinstance(package_data, dict):
                                continue
                            package_name = package_data.get("name")
                            if not package_name:
                                package_name = package_path.rsplit("node_modules/", 1)[-1]
                            directness = (
                                "Direct"
                                if package_path.count("node_modules/") == 1
                                else "Transitive"
                            )
                            add_package(
                                package_name,
                                package_data,
                                f"package-lock.json package entry: {package_path}",
                                directness,
                            )

                    def add_v1_dependencies(dependencies, direct=True):
                        if not isinstance(dependencies, dict):
                            return
                        for package_name, package_data in dependencies.items():
                            add_package(
                                package_name,
                                package_data,
                                f"package-lock.json dependency: {package_name}",
                                "Direct" if direct else "Transitive",
                            )
                            if isinstance(package_data, dict):
                                add_v1_dependencies(package_data.get("dependencies"), direct=False)

                    if not packages:
                        add_v1_dependencies(data.get("dependencies"))

                # 3. Node package.json fallback when no lockfile is present
                elif fname == "package.json":
                    if os.path.dirname(file_path) in package_lock_directories:
                        continue

                    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                        data = json.load(f)
                        for section, scope in (
                            ("dependencies", "Runtime"),
                            ("devDependencies", "Development"),
                        ):
                            deps = data.get(section, {})
                            if not isinstance(deps, dict):
                                continue
                            for pkg, ver_spec in deps.items():
                                if not isinstance(ver_spec, str):
                                    continue
                                clean_ver = re.sub(r"[^0-9\.]", "", ver_spec) or ver_spec
                                components.append(DiscoveredComponent(
                                    name=pkg,
                                    version=clean_ver,
                                    component_type="Library",
                                    ecosystem="npm",
                                    purl=f"pkg:npm/{pkg}@{clean_ver}",
                                    dependency_scope=scope,
                                    install_path=file_path,
                                    evidence=f"package.json {section}: {pkg}:{ver_spec}"
                                ))

                # 4. Cargo.lock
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

                # 5. go.mod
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
