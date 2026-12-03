import io
import json
import os
import re
import stat
import tempfile
import zipfile
from contextlib import contextmanager
from pathlib import Path, PurePosixPath
from typing import Iterator, Union
from urllib.parse import quote, urlsplit
from urllib.request import (
    HTTPRedirectHandler,
    Request,
    build_opener,
)


_GITHUB_HOSTS = {"api.github.com", "codeload.github.com"}
_MAX_METADATA_BYTES = 1024 * 1024
_MAX_ARCHIVE_BYTES = 50 * 1024 * 1024
_MAX_ARCHIVE_FILES = 20000
_MAX_EXTRACTED_BYTES = 250 * 1024 * 1024


class _GitHubRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, new_url):
        destination = urlsplit(new_url)
        try:
            port = destination.port
        except ValueError as exc:
            raise ValueError("GitHub repository redirects must remain on GitHub.") from exc
        if (
            destination.scheme != "https"
            or destination.hostname not in _GITHUB_HOSTS
            or destination.username is not None
            or destination.password is not None
            or port not in (None, 443)
        ):
            raise ValueError("GitHub repository redirects must remain on GitHub.")
        return super().redirect_request(req, fp, code, msg, headers, new_url)


def _open_url(request: Request, timeout: int):
    opener = build_opener(_GitHubRedirectHandler)
    return opener.open(request, timeout=timeout)


def _read_limited(response, limit: int) -> bytes:
    content_length = response.headers.get("Content-Length")
    if content_length:
        try:
            content_length = int(content_length)
        except ValueError as exc:
            raise ValueError("GitHub repository response has an invalid size.") from exc
        if content_length > limit:
            raise ValueError("GitHub repository response exceeds the size limit.")

    content = response.read(limit + 1)
    if len(content) > limit:
        raise ValueError("GitHub repository response exceeds the size limit.")
    return content


def _github_repository_parts(locator: str) -> tuple[str, str]:
    parsed = urlsplit(locator.strip())
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Only public GitHub repository URLs are supported.") from exc

    if (
        parsed.scheme.lower() != "https"
        or parsed.hostname != "github.com"
        or parsed.username is not None
        or parsed.password is not None
        or port not in (None, 443)
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("Only public GitHub repository URLs are supported.")

    parts = parsed.path.strip("/").split("/")
    if len(parts) != 2:
        raise ValueError("Use a GitHub repository URL in the form https://github.com/owner/repository.")

    owner, repository = parts
    repository = re.sub(r"\.git$", "", repository, flags=re.IGNORECASE)
    valid_segment = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")
    if (
        not valid_segment.fullmatch(owner)
        or not valid_segment.fullmatch(repository)
        or owner in {".", ".."}
        or repository in {".", ".."}
    ):
        raise ValueError("The GitHub repository URL contains an invalid owner or repository name.")
    return owner, repository


def _download_archive(owner: str, repository: str) -> bytes:
    api_url = (
        f"https://api.github.com/repos/{quote(owner, safe='')}/"
        f"{quote(repository, safe='')}"
    )
    metadata_request = Request(
        api_url,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": "X-BOM-Repository-Scanner",
        },
    )
    with _open_url(metadata_request, timeout=15) as response:
        metadata = json.loads(_read_limited(response, _MAX_METADATA_BYTES))

    if not isinstance(metadata, dict):
        raise ValueError("GitHub returned invalid repository metadata.")

    default_branch = metadata.get("default_branch")
    if (
        not isinstance(default_branch, str)
        or not default_branch
        or len(default_branch) > 255
        or default_branch.startswith("/")
        or default_branch.endswith("/")
        or ".." in default_branch.split("/")
        or any(ord(char) < 32 for char in default_branch)
    ):
        raise ValueError("GitHub did not provide a valid default branch for this repository.")

    archive_url = (
        f"https://codeload.github.com/{quote(owner, safe='')}/"
        f"{quote(repository, safe='')}/zip/refs/heads/{quote(default_branch, safe='/')}"
    )
    archive_request = Request(
        archive_url,
        headers={"User-Agent": "X-BOM-Repository-Scanner"},
    )
    with _open_url(archive_request, timeout=30) as response:
        return _read_limited(response, _MAX_ARCHIVE_BYTES)


def _extract_archive(archive_bytes: bytes, destination: Path) -> None:
    try:
        archive = zipfile.ZipFile(io.BytesIO(archive_bytes))
    except zipfile.BadZipFile as exc:
        raise ValueError("GitHub returned an invalid repository archive.") from exc

    with archive:
        members = archive.infolist()
        if len(members) > _MAX_ARCHIVE_FILES:
            raise ValueError("GitHub repository archive contains too many files.")

        destination_resolved = destination.resolve()
        extracted_size = 0
        seen_paths = set()

        for member in members:
            normalized_name = member.filename.replace("\\", "/")
            relative_path = PurePosixPath(normalized_name)
            if (
                relative_path.is_absolute()
                or not relative_path.parts
                or any(part in {"", ".", ".."} or ":" in part for part in relative_path.parts)
            ):
                raise ValueError("GitHub repository archive contains an unsafe archive path.")
            if member.is_dir():
                continue
            member_mode = member.external_attr >> 16
            member_type = stat.S_IFMT(member_mode)
            if stat.S_ISLNK(member_mode):
                raise ValueError("GitHub repository archive contains an unsupported symbolic link.")
            if member_type not in (0, stat.S_IFREG):
                raise ValueError("GitHub repository archive contains an unsupported file type.")

            extracted_size += member.file_size
            if extracted_size > _MAX_EXTRACTED_BYTES:
                raise ValueError("GitHub repository archive exceeds the extracted size limit.")

            target = destination.joinpath(*relative_path.parts)
            target_resolved = target.resolve()
            try:
                if os.path.commonpath((str(destination_resolved), str(target_resolved))) != str(destination_resolved):
                    raise ValueError("GitHub repository archive contains an unsafe archive path.")
            except ValueError as exc:
                raise ValueError("GitHub repository archive contains an unsafe archive path.") from exc

            normalized_target = str(target_resolved).casefold()
            if normalized_target in seen_paths:
                raise ValueError("GitHub repository archive contains duplicate paths.")
            seen_paths.add(normalized_target)

            target.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(member) as source, target.open("wb") as output:
                copied = 0
                while True:
                    chunk = source.read(64 * 1024)
                    if not chunk:
                        break
                    copied += len(chunk)
                    if copied > member.file_size:
                        raise ValueError("GitHub repository archive contains invalid file data.")
                    output.write(chunk)
                if copied != member.file_size:
                    raise ValueError("GitHub repository archive contains incomplete file data.")


@contextmanager
def prepare_repository_target(
    target_type: str, locator: str
) -> Iterator[Union[str, Path]]:
    repository_types = {"Repository", "Source-code repository", "Source Repository"}
    if target_type not in repository_types or not locator.lower().startswith(("http://", "https://")):
        yield locator
        return

    owner, repository = _github_repository_parts(locator)
    archive_bytes = _download_archive(owner, repository)
    with tempfile.TemporaryDirectory(prefix="xbom-repository-") as temporary_directory:
        extraction_path = Path(temporary_directory)
        _extract_archive(archive_bytes, extraction_path)
        yield extraction_path
