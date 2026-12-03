import asyncio
import io
import json
import zipfile
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database.session import Base
from app.models.entities import CryptoAsset, Project, ScanJob, SoftwareComponent
from app.scanners import repository_source, runner
from app.scanners.runner import is_tls_target
from app.scanners.crypto_source_scanner import CryptoSourceScanner
from app.scanners.native_package_scanner import NativePackageScanner
from app.scanners.repository_source import prepare_repository_target


def test_repository_url_is_not_mistaken_for_tls_endpoint():
    assert not is_tls_target(
        "Repository",
        "https://github.com/ranjithkumar-it19/XBOM-frontend",
    )
    assert is_tls_target("TLS Endpoint", "https://example.com")


def test_public_github_repository_is_materialized_without_running_its_code(monkeypatch):
    archive_buffer = io.BytesIO()
    with zipfile.ZipFile(archive_buffer, "w") as archive:
        archive.writestr("XBOM-frontend-main/package.json", '{"name":"xbom-frontend"}')
    archive_bytes = archive_buffer.getvalue()

    class Response:
        def __init__(self, data):
            self.data = data
            self.headers = {}

        def read(self, size=-1):
            if size < 0:
                data, self.data = self.data, b""
                return data
            data, self.data = self.data[:size], self.data[size:]
            return data

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

    def fake_open_url(request, timeout):
        if "api.github.com/repos/" in request.full_url:
            return Response(b'{"default_branch":"main"}')
        assert "codeload.github.com/" in request.full_url
        return Response(archive_bytes)

    monkeypatch.setattr(
        "app.scanners.repository_source._open_url", fake_open_url
    )

    with prepare_repository_target(
        "Repository",
        "https://github.com/ranjithkumar-it19/XBOM-frontend",
    ) as local_path:
        materialized_path = Path(local_path)
        assert (local_path / "XBOM-frontend-main" / "package.json").is_file()
    assert not materialized_path.exists()


def test_github_repository_archive_rejects_path_traversal(monkeypatch):
    archive_buffer = io.BytesIO()
    with zipfile.ZipFile(archive_buffer, "w") as archive:
        archive.writestr("../outside.txt", "unsafe")
    archive_bytes = archive_buffer.getvalue()

    class Response:
        headers = {}

        def __init__(self, data):
            self.data = data

        def read(self, size=-1):
            if size < 0:
                data, self.data = self.data, b""
                return data
            data, self.data = self.data[:size], self.data[size:]
            return data

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

    def fake_open_url(request, timeout):
        if "api.github.com/repos/" in request.full_url:
            return Response(b'{"default_branch":"main"}')
        return Response(archive_bytes)

    monkeypatch.setattr(
        "app.scanners.repository_source._open_url", fake_open_url
    )

    with pytest.raises(ValueError, match="unsafe archive path"):
        with prepare_repository_target(
            "Repository", "https://github.com/example/project"
        ):
            pass


def test_only_github_repository_urls_are_accepted_for_remote_scans():
    with pytest.raises(ValueError, match="public GitHub"):
        with prepare_repository_target(
            "Repository", "https://127.0.0.1/owner/repo"
        ):
            pass


def test_npm_lockfile_discovers_resolved_transitive_components(tmp_path):
    lockfile = {
        "name": "sample-app",
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "sample-app", "version": "1.0.0"},
            "node_modules/react": {"version": "19.0.0"},
            "node_modules/@scope/crypto-utils": {"version": "2.1.0"},
            "node_modules/react/node_modules/scheduler": {"version": "0.25.0"},
        },
    }
    (tmp_path / "package-lock.json").write_text(json.dumps(lockfile), encoding="utf-8")

    result = asyncio.run(
        NativePackageScanner().scan("Repository", str(tmp_path), {})
    )

    assert result.success
    components = {(component.name, component.version) for component in result.components}
    assert components == {
        ("react", "19.0.0"),
        ("@scope/crypto-utils", "2.1.0"),
        ("scheduler", "0.25.0"),
    }
    assert all(component.purl for component in result.components)


def test_crypto_scanner_ignores_package_lock_integrity_hashes(tmp_path):
    lockfile = {
        "lockfileVersion": 3,
        "packages": {
            "node_modules/example": {
                "version": "1.0.0",
                "integrity": "sha512-a1b2c3",
            }
        },
    }
    (tmp_path / "package-lock.json").write_text(json.dumps(lockfile), encoding="utf-8")

    result = asyncio.run(
        CryptoSourceScanner().scan("Repository", str(tmp_path), {})
    )

    assert result.crypto_assets == []


def test_xbom_scan_of_github_repository_persists_sbom_and_cbom_records(monkeypatch):
    archive_buffer = io.BytesIO()
    with zipfile.ZipFile(archive_buffer, "w") as archive:
        archive.writestr(
            "sample-repo-main/package-lock.json",
            json.dumps({
                "name": "sample-repo",
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "sample-repo", "version": "1.0.0"},
                    "node_modules/react": {"version": "19.0.0"},
                },
            }),
        )
        archive.writestr(
            "sample-repo-main/src/crypto.ts",
            'export const cipher = "AES-256-GCM";\n',
        )
    archive_bytes = archive_buffer.getvalue()

    class Response:
        def __init__(self, data):
            self.data = data
            self.headers = {}

        def read(self, size=-1):
            if size < 0:
                data, self.data = self.data, b""
                return data
            data, self.data = self.data[:size], self.data[size:]
            return data

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

    def fake_open_url(request, timeout):
        if "api.github.com/repos/" in request.full_url:
            return Response(b'{"default_branch":"main"}')
        return Response(archive_bytes)

    monkeypatch.setattr(repository_source, "_open_url", fake_open_url)
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    db = sessionmaker(bind=engine)()
    try:
        db.add(Project(id="PRJ-SCAN", name="Scanner test"))
        db.add(ScanJob(
            id="SCAN-TEST",
            project_id="PRJ-SCAN",
            target_type="Repository",
            target_locator="https://github.com/example/sample-repo",
            scan_mode="xbom",
        ))
        db.commit()

        asyncio.run(runner.execute_scan_job("SCAN-TEST", db))

        scan = db.query(ScanJob).filter_by(id="SCAN-TEST").one()
        assert scan.status == "completed"
        assert scan.total_components == 1
        assert scan.total_crypto == 1
        assert "Fetched public GitHub repository source" in scan.log_output
        assert db.query(SoftwareComponent).filter_by(scan_id="SCAN-TEST").one().name == "react"
        assert db.query(CryptoAsset).filter_by(scan_id="SCAN-TEST").one().algorithm == "AES"
    finally:
        db.close()
        engine.dispose()
