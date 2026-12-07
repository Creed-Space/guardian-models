#!/usr/bin/env python3
"""Strict supply-chain & schema validator for guardian-models/version.json."""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

MAX_MANIFEST_BYTES = 64 * 1024  # 64 KiB ceiling for version.json
MAX_REPO_FILE_BYTES = 100 * 1024 * 1024  # 100 MiB GitHub file limit

EXPECTED_REPO_SLUG = "Creed-Space/guardian-models"
ALLOWED_REDIRECT_HOSTS = frozenset(
    {
        "github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
        "github-releases.githubusercontent.com",
    }
)

EMPTY_SHA256_HEX = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

SEMVER_RE = re.compile(
    r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$"
)
MODEL_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,63}$")
ARTIFACT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*\.gguf$")
SHA256_RE = re.compile(r"^sha256:([0-9a-f]{64})$")
CONTROL_AND_BIDI_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]"
)
FORBIDDEN_TRACKED_SUFFIXES = (
    ".gguf",
    ".safetensors",
    ".bin",
    ".pt",
    ".pth",
    ".onnx",
)
FORBIDDEN_TRACKED_NAMES = frozenset({".DS_Store", "Thumbs.db", ".env"})


class ManifestValidationError(ValueError):
    """Raised when version.json or repository hygiene fails validation."""


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Decode JSON objects while rejecting duplicate keys (RFC 8259 differential guard)."""
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ManifestValidationError(f"Duplicate JSON key detected: {key!r}")
        obj[key] = value
    return obj


def _ensure_clean_text(
    value: Any,
    field: str,
    *,
    max_len: int,
    allow_newlines: bool = False,
) -> str:
    if not isinstance(value, str):
        raise ManifestValidationError(f"{field!r} must be a string")
    if not value.strip():
        raise ManifestValidationError(f"{field!r} must not be empty")
    if len(value) > max_len:
        raise ManifestValidationError(
            f"{field!r} exceeds max length of {max_len} characters"
        )
    if CONTROL_AND_BIDI_RE.search(value):
        raise ManifestValidationError(
            f"{field!r} contains forbidden control or bidirectional characters"
        )
    if "\r" in value:
        raise ManifestValidationError(f"{field!r} must not contain CR (\\r) characters")
    if not allow_newlines and "\n" in value:
        raise ManifestValidationError(f"{field!r} must be a single-line string")
    return value


def validate_download_url(url: Any, expected_version: str) -> str:
    """Validate that downloadUrl targets an official HTTPS GitHub Release GGUF asset."""
    clean_url = _ensure_clean_text(url, "downloadUrl", max_len=512)
    if any(ch.isspace() for ch in clean_url) or "\\" in clean_url:
        raise ManifestValidationError(
            "'downloadUrl' must not contain whitespace or backslashes"
        )

    parsed = urlparse(clean_url)
    if parsed.scheme != "https":
        raise ManifestValidationError("'downloadUrl' must use HTTPS")
    if parsed.username is not None or parsed.password is not None:
        raise ManifestValidationError("'downloadUrl' must not include credentials")
    if parsed.netloc != "github.com":
        raise ManifestValidationError(
            "'downloadUrl' must be hosted on https://github.com (no custom port)"
        )
    if parsed.query or parsed.fragment or parsed.params:
        raise ManifestValidationError(
            "'downloadUrl' must not contain query parameters or fragments"
        )

    expected_prefix = f"/{EXPECTED_REPO_SLUG}/releases/download/v{expected_version}/"
    if not parsed.path.startswith(expected_prefix):
        raise ManifestValidationError(
            f"'downloadUrl' path must start with {expected_prefix!r}"
        )

    filename = parsed.path[len(expected_prefix) :]
    if "/" in filename or ".." in filename or not ARTIFACT_NAME_RE.fullmatch(filename):
        raise ManifestValidationError(
            "'downloadUrl' artifact filename must be a clean *.gguf basename"
        )

    return clean_url


def validate_checksum(checksum: Any) -> str:
    """Validate a strict lowercase SHA-256 checksum and reject placeholder digests."""
    clean = _ensure_clean_text(checksum, "checksum", max_len=80)
    match = SHA256_RE.fullmatch(clean)
    if not match:
        raise ManifestValidationError(
            "'checksum' must match 'sha256:<64 lowercase hex chars>'"
        )
    digest = match.group(1)
    if digest == EMPTY_SHA256_HEX:
        raise ManifestValidationError(
            "'checksum' matches the empty-file SHA-256 digest"
        )
    if len(set(digest)) == 1:
        raise ManifestValidationError(
            "'checksum' appears to be a synthetic repeated-character placeholder"
        )
    return clean


def validate_manifest_data(data: Any) -> dict[str, Any]:
    """Validate parsed version.json manifest dictionary."""
    if not isinstance(data, dict):
        raise ManifestValidationError("Manifest root must be a JSON object")

    if "available" not in data or not isinstance(data["available"], bool):
        raise ManifestValidationError(
            "Manifest must include an explicit boolean 'available' field"
        )

    available: bool = data["available"]
    keys = set(data.keys())

    if not available:
        expected_unavailable_keys = {"available", "reason"}
        extra = keys - expected_unavailable_keys
        missing = expected_unavailable_keys - keys
        if missing:
            raise ManifestValidationError(
                f"Unavailable manifest missing required keys: {sorted(missing)}"
            )
        if extra:
            raise ManifestValidationError(
                f"Unavailable manifest must not expose release keys: {sorted(extra)}"
            )
        _ensure_clean_text(data["reason"], "reason", max_len=500)
        return data

    expected_available_keys = {
        "available",
        "version",
        "modelName",
        "releaseNotes",
        "sizeMb",
        "downloadUrl",
        "checksum",
    }
    missing = expected_available_keys - keys
    extra = keys - expected_available_keys
    if missing:
        raise ManifestValidationError(
            f"Available manifest missing required keys: {sorted(missing)}"
        )
    if extra:
        raise ManifestValidationError(
            f"Available manifest contains unexpected keys: {sorted(extra)}"
        )

    version = _ensure_clean_text(data["version"], "version", max_len=64)
    if not SEMVER_RE.fullmatch(version):
        raise ManifestValidationError(
            f"'version' must be a valid semantic version, got {version!r}"
        )

    model_name = _ensure_clean_text(data["modelName"], "modelName", max_len=64)
    if ".." in model_name or not MODEL_NAME_RE.fullmatch(model_name):
        raise ManifestValidationError(
            "'modelName' must match ^[a-z0-9][a-z0-9._-]{1,63}$ without '..'"
        )

    _ensure_clean_text(
        data["releaseNotes"],
        "releaseNotes",
        max_len=16384,
        allow_newlines=True,
    )

    size_mb = data["sizeMb"]
    if (
        isinstance(size_mb, bool)
        or not isinstance(size_mb, (int, float))
        or not math.isfinite(size_mb)
        or size_mb <= 0
        or size_mb > 100_000
    ):
        raise ManifestValidationError(
            "'sizeMb' must be a finite positive number <= 100000"
        )

    validate_download_url(data["downloadUrl"], expected_version=version)
    validate_checksum(data["checksum"])
    return data


def validate_manifest_bytes(raw: bytes) -> dict[str, Any]:
    """Validate raw UTF-8 bytes of version.json including BOM and duplicate-key guards."""
    if not raw:
        raise ManifestValidationError("Manifest file is empty")
    if len(raw) > MAX_MANIFEST_BYTES:
        raise ManifestValidationError(
            f"Manifest exceeds maximum size of {MAX_MANIFEST_BYTES} bytes"
        )
    if raw.startswith(b"\xef\xbb\xbf"):
        raise ManifestValidationError("Manifest must not start with a UTF-8 BOM")

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ManifestValidationError("Manifest is not valid UTF-8") from exc

    try:
        parsed = json.loads(text, object_pairs_hook=_reject_duplicate_keys)
    except json.JSONDecodeError as exc:
        raise ManifestValidationError(f"Invalid JSON in manifest: {exc}") from exc

    return validate_manifest_data(parsed)


class _SafeGitHubRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Allow HTTPS redirects exclusively to GitHub's official release asset hosts."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        parsed = urlparse(newurl)
        hostname = (parsed.hostname or "").lower().rstrip(".")
        if parsed.scheme != "https" or hostname not in ALLOWED_REDIRECT_HOSTS:
            raise ManifestValidationError(
                f"Blocked unsafe redirect target while verifying release asset: {newurl}"
            )
        if parsed.username is not None or parsed.password is not None:
            raise ManifestValidationError(
                "Blocked redirect target containing userinfo credentials"
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def verify_remote_release_asset(
    url: str,
    timeout: float = 15.0,
    opener: urllib.request.OpenerDirector | None = None,
) -> None:
    """Confirm that an available release asset actually resolves on GitHub Releases."""
    active_opener = opener or urllib.request.build_opener(_SafeGitHubRedirectHandler())
    head_req = urllib.request.Request(
        url,
        method="HEAD",
        headers={"User-Agent": "creed-guardian-manifest-validator/1.0"},
    )
    try:
        with active_opener.open(head_req, timeout=timeout) as resp:
            status = getattr(resp, "status", 200)
            if status not in (200, 206):
                raise ManifestValidationError(
                    f"Release asset check returned unexpected HTTP {status}"
                )
            return
    except urllib.error.HTTPError as exc:
        if exc.code != 405:
            raise ManifestValidationError(
                f"Release asset is not reachable at {url} (HTTP {exc.code})"
            ) from exc
    except urllib.error.URLError as exc:
        raise ManifestValidationError(
            f"Network error verifying release asset {url}: {exc.reason}"
        ) from exc

    range_req = urllib.request.Request(
        url,
        method="GET",
        headers={
            "User-Agent": "creed-guardian-manifest-validator/1.0",
            "Range": "bytes=0-0",
        },
    )
    try:
        with active_opener.open(range_req, timeout=timeout) as resp:
            status = getattr(resp, "status", 200)
            if status not in (200, 206):
                raise ManifestValidationError(
                    f"Release asset range check returned unexpected HTTP {status}"
                )
    except urllib.error.HTTPError as exc:
        raise ManifestValidationError(
            f"Release asset is not reachable at {url} (HTTP {exc.code})"
        ) from exc
    except urllib.error.URLError as exc:
        raise ManifestValidationError(
            f"Network error verifying release asset {url}: {exc.reason}"
        ) from exc


def check_repo_hygiene(repo_root: Path) -> list[str]:
    """Verify tracked Git files contain no model binaries, secrets files, or >=100MB blobs."""
    output = subprocess.check_output(
        ["git", "ls-files", "-z"],
        cwd=str(repo_root),
    )
    rel_paths = [
        entry.decode("utf-8", errors="surrogateescape")
        for entry in output.split(b"\x00")
        if entry
    ]
    for rel in rel_paths:
        name = os.path.basename(rel)
        lower_name = name.lower()
        if name in FORBIDDEN_TRACKED_NAMES or lower_name.startswith(".env."):
            raise ManifestValidationError(
                f"Forbidden metadata or environment file tracked in Git: {rel}"
            )
        if lower_name.endswith(FORBIDDEN_TRACKED_SUFFIXES):
            raise ManifestValidationError(
                f"Model weight binary must not be tracked in Git: {rel}"
            )
        full_path = repo_root / rel
        if full_path.exists():
            size = full_path.stat().st_size
            if size >= MAX_REPO_FILE_BYTES:
                raise ManifestValidationError(
                    f"Tracked file exceeds 100 MiB limit: {rel} ({size} bytes)"
                )
    return rel_paths


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for validating version.json and repository hygiene."""
    parser = argparse.ArgumentParser(
        description="Validate guardian-models version.json and repository hygiene."
    )
    parser.add_argument(
        "manifest",
        nargs="?",
        default="version.json",
        help="Path to version.json manifest (default: version.json)",
    )
    parser.add_argument(
        "--verify-remote",
        action="store_true",
        help="Verify downloadUrl reachability on GitHub Releases when available=true",
    )
    parser.add_argument(
        "--check-repo",
        metavar="REPO_ROOT",
        help="Verify Git-tracked files in REPO_ROOT for forbidden binaries and >100MB blobs",
    )
    args = parser.parse_args(argv)

    manifest_path = Path(args.manifest)
    try:
        raw = manifest_path.read_bytes()
    except OSError as exc:
        print(f"ERROR: Cannot read manifest {manifest_path}: {exc}", file=sys.stderr)
        return 1

    try:
        manifest = validate_manifest_bytes(raw)
        if args.verify_remote and manifest["available"]:
            verify_remote_release_asset(manifest["downloadUrl"])
        if args.check_repo:
            check_repo_hygiene(Path(args.check_repo))
    except ManifestValidationError as exc:
        print(f"VALIDATION FAILED: {exc}", file=sys.stderr)
        return 1

    state = (
        f"available=true (v{manifest['version']})"
        if manifest["available"]
        else "available=false"
    )
    print(f"OK: {manifest_path} passed all validation checks ({state})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
