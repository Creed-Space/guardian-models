"""Unit and security regression tests for guardian-models manifest validation."""

from __future__ import annotations

import io
import json
import subprocess
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from scripts.validate_manifest import (
    EMPTY_SHA256_HEX,
    ManifestValidationError,
    _SafeGitHubRedirectHandler,
    check_repo_hygiene,
    main,
    validate_manifest_bytes,
    validate_manifest_data,
    verify_remote_release_asset,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
VALID_SHA256 = "sha256:" + ("a1b2c3d4" * 8)


def make_valid_available_manifest() -> dict[str, Any]:
    """Return a known-good available=true manifest fixture."""
    return {
        "available": True,
        "version": "2.1.0",
        "modelName": "creed-safety-v2.1",
        "releaseNotes": "Verified Creed Guardian safety model.\n\n- Audited weights",
        "sizeMb": 4200,
        "downloadUrl": (
            "https://github.com/Creed-Space/guardian-models/"
            "releases/download/v2.1.0/creed-safety-v2.1.gguf"
        ),
        "checksum": VALID_SHA256,
    }


class TestManifestValidator(unittest.TestCase):
    """Tests for version.json schema, cryptographic checksum, and SSRF rules."""

    def test_live_repository_version_json_is_valid(self) -> None:
        raw = (REPO_ROOT / "version.json").read_bytes()
        parsed = validate_manifest_bytes(raw)
        self.assertIsInstance(parsed["available"], bool)
        if not parsed["available"]:
            self.assertTrue(parsed["reason"].strip())

    def test_schema_json_is_well_formed(self) -> None:
        schema_path = REPO_ROOT / "schemas" / "version.schema.json"
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        self.assertEqual(
            schema["$schema"], "https://json-schema.org/draft/2020-12/schema"
        )
        self.assertEqual(len(schema["oneOf"]), 2)

    def test_historical_unverified_1a43f23_payload_is_rejected(self) -> None:
        """Regression test for commit 1a43f23 ('sha256:placeholder' without available)."""
        historical_payload = {
            "version": "1.0.0",
            "modelName": "creed-safety-v1",
            "releaseNotes": "Initial release of Creed Safety model.",
            "sizeMb": 4200,
            "downloadUrl": (
                "https://github.com/Creed-Space/guardian-models/"
                "releases/download/v1.0.0/creed-safety-v1.gguf"
            ),
            "checksum": "sha256:placeholder",
        }
        with self.assertRaisesRegex(ManifestValidationError, "available"):
            validate_manifest_data(historical_payload)

        historical_with_available = {**historical_payload, "available": True}
        with self.assertRaisesRegex(ManifestValidationError, "checksum"):
            validate_manifest_data(historical_with_available)

    def test_valid_available_manifest_passes(self) -> None:
        manifest = make_valid_available_manifest()
        encoded = json.dumps(manifest).encode("utf-8")
        result = validate_manifest_bytes(encoded)
        self.assertTrue(result["available"])
        self.assertEqual(result["version"], "2.1.0")

    def test_unavailable_manifest_rejects_leaked_download_fields(self) -> None:
        mixed = {
            "available": False,
            "reason": "Temporarily withdrawn",
            "downloadUrl": (
                "https://github.com/Creed-Space/guardian-models/"
                "releases/download/v1.0.0/creed-safety-v1.gguf"
            ),
        }
        with self.assertRaisesRegex(ManifestValidationError, "must not expose"):
            validate_manifest_data(mixed)

    def test_non_boolean_available_rejected(self) -> None:
        for bad_available in (1, 0, "false", "true", None):
            with self.subTest(bad_available=bad_available):
                with self.assertRaisesRegex(ManifestValidationError, "boolean"):
                    validate_manifest_data(
                        {"available": bad_available, "reason": "invalid type"}
                    )

    def test_duplicate_json_keys_rejected(self) -> None:
        """Prevent JSON parser-differential attacks via duplicate object keys."""
        raw = (
            b'{"available": false, "reason": "safe", '
            b'"available": true, "reason": "override"}'
        )
        with self.assertRaisesRegex(ManifestValidationError, "Duplicate JSON key"):
            validate_manifest_bytes(raw)

    def test_utf8_bom_and_empty_bytes_rejected(self) -> None:
        with self.assertRaisesRegex(ManifestValidationError, "empty"):
            validate_manifest_bytes(b"")
        bom_payload = b"\xef\xbb\xbf" + b'{"available": false, "reason": "No release"}'
        with self.assertRaisesRegex(ManifestValidationError, "BOM"):
            validate_manifest_bytes(bom_payload)

    def test_control_and_bidi_characters_rejected(self) -> None:
        for bad_reason in ("bad\x00reason", "spoof\u202ereason", "line1\nline2"):
            with self.subTest(bad_reason=bad_reason):
                with self.assertRaises(ManifestValidationError):
                    validate_manifest_data({"available": False, "reason": bad_reason})

    def test_checksum_rejects_placeholders_and_weak_digests(self) -> None:
        bad_checksums = [
            "sha256:placeholder",
            "sha256:" + ("0" * 64),
            "sha256:" + ("f" * 64),
            "sha256:" + EMPTY_SHA256_HEX,
            "sha256:" + ("A1B2C3D4" * 8),  # uppercase
            "sha256:1234",
            "md5:" + ("a1b2c3d4" * 4),
        ]
        for bad in bad_checksums:
            with self.subTest(checksum=bad):
                manifest = make_valid_available_manifest()
                manifest["checksum"] = bad
                with self.assertRaisesRegex(ManifestValidationError, "checksum"):
                    validate_manifest_data(manifest)

    def test_download_url_blocks_ssrf_downgrade_and_tag_mismatch(self) -> None:
        bad_urls = [
            # Plain HTTP downgrade
            (
                "http://github.com/Creed-Space/guardian-models/"
                "releases/download/v2.1.0/creed-safety-v2.1.gguf"
            ),
            # Arbitrary external domain / SSRF
            "https://evil.example.com/creed-safety-v2.1.gguf",
            "https://169.254.169.254/latest/meta-data/",
            # Custom port on github.com
            (
                "https://github.com:8443/Creed-Space/guardian-models/"
                "releases/download/v2.1.0/creed-safety-v2.1.gguf"
            ),
            # Embedded credentials
            (
                "https://token@github.com/Creed-Space/guardian-models/"
                "releases/download/v2.1.0/creed-safety-v2.1.gguf"
            ),
            # Mismatched release tag vs manifest version (v1.0.0 vs 2.1.0)
            (
                "https://github.com/Creed-Space/guardian-models/"
                "releases/download/v1.0.0/creed-safety-v2.1.gguf"
            ),
            # Wrong GitHub org/repo
            (
                "https://github.com/Other-Org/guardian-models/"
                "releases/download/v2.1.0/creed-safety-v2.1.gguf"
            ),
            # Query / fragment injection
            (
                "https://github.com/Creed-Space/guardian-models/"
                "releases/download/v2.1.0/creed-safety-v2.1.gguf?redirect=1"
            ),
            # Path traversal / non-gguf extension
            (
                "https://github.com/Creed-Space/guardian-models/"
                "releases/download/v2.1.0/..%2Fevil.gguf"
            ),
            (
                "https://github.com/Creed-Space/guardian-models/"
                "releases/download/v2.1.0/creed-safety-v2.1.exe"
            ),
        ]
        for bad_url in bad_urls:
            with self.subTest(url=bad_url):
                manifest = make_valid_available_manifest()
                manifest["downloadUrl"] = bad_url
                with self.assertRaisesRegex(ManifestValidationError, "downloadUrl"):
                    validate_manifest_data(manifest)

    def test_semver_and_size_bounds_enforced(self) -> None:
        for bad_ver in ("v2.1.0", "01.0.0", "2.1", "latest"):
            with self.subTest(version=bad_ver):
                manifest = make_valid_available_manifest()
                manifest["version"] = bad_ver
                with self.assertRaisesRegex(ManifestValidationError, "version"):
                    validate_manifest_data(manifest)

        for bad_size in (0, -10, True, float("nan"), float("inf"), 100_001):
            with self.subTest(sizeMb=bad_size):
                manifest = make_valid_available_manifest()
                manifest["sizeMb"] = bad_size
                with self.assertRaisesRegex(ManifestValidationError, "sizeMb"):
                    validate_manifest_data(manifest)

    def test_remote_redirect_handler_blocks_untrusted_hosts_and_http(self) -> None:
        handler = _SafeGitHubRedirectHandler()
        req = urllib.request.Request(make_valid_available_manifest()["downloadUrl"])

        allowed = handler.redirect_request(
            req,
            fp=None,
            code=302,
            msg="Found",
            headers={},
            newurl="https://objects.githubusercontent.com/github-production-release-asset/asset.gguf",
        )
        self.assertIsNotNone(allowed)

        for unsafe_target in (
            "http://objects.githubusercontent.com/asset.gguf",
            "https://169.254.169.254/latest/meta-data",
            "https://attacker.example.com/asset.gguf",
            "https://user:pass@objects.githubusercontent.com/asset.gguf",
        ):
            with self.subTest(target=unsafe_target):
                with self.assertRaisesRegex(ManifestValidationError, "redirect"):
                    handler.redirect_request(
                        req,
                        fp=None,
                        code=302,
                        msg="Found",
                        headers={},
                        newurl=unsafe_target,
                    )

    def test_verify_remote_release_asset_handles_404_and_405_fallback(self) -> None:
        url = make_valid_available_manifest()["downloadUrl"]

        class _FakeResponse(io.BytesIO):
            def __init__(self, status: int) -> None:
                super().__init__(b"G")
                self.status = status

            def __enter__(self) -> _FakeResponse:
                return self

            def __exit__(self, *args: object) -> None:
                self.close()

        class _NotFoundOpener:
            def open(
                self, req: urllib.request.Request, timeout: float = 15.0
            ) -> _FakeResponse:
                raise urllib.error.HTTPError(
                    req.full_url, 404, "Not Found", hdrs=None, fp=None  # type: ignore[arg-type]
                )

        with self.assertRaisesRegex(ManifestValidationError, "HTTP 404"):
            verify_remote_release_asset(
                url, opener=_NotFoundOpener()  # type: ignore[arg-type]
            )

        class _MethodNotAllowedThenRangeOkOpener:
            def __init__(self) -> None:
                self.methods: list[str | None] = []

            def open(
                self, req: urllib.request.Request, timeout: float = 15.0
            ) -> _FakeResponse:
                self.methods.append(req.get_method())
                if req.get_method() == "HEAD":
                    raise urllib.error.HTTPError(
                        req.full_url,
                        405,
                        "Method Not Allowed",
                        hdrs=None,  # type: ignore[arg-type]
                        fp=None,
                    )
                self.assertEqual(req.get_header("Range"), "bytes=0-0")
                return _FakeResponse(206)

            def assertEqual(self, a: object, b: object) -> None:
                if a != b:
                    raise AssertionError(f"{a!r} != {b!r}")

        fallback_opener = _MethodNotAllowedThenRangeOkOpener()
        verify_remote_release_asset(
            url, opener=fallback_opener  # type: ignore[arg-type]
        )
        self.assertEqual(fallback_opener.methods, ["HEAD", "GET"])

    def test_repo_hygiene_rejects_tracked_gguf_and_env_files(self) -> None:
        self.assertIn("version.json", check_repo_hygiene(REPO_ROOT))

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            subprocess.run(["git", "init", "-q"], cwd=tmp, check=True)
            bad_weight = tmp_path / "creed-safety.gguf"
            bad_weight.write_bytes(b"GGUF")
            subprocess.run(
                ["git", "add", "-f", "creed-safety.gguf"], cwd=tmp, check=True
            )
            with self.assertRaisesRegex(ManifestValidationError, "Model weight binary"):
                check_repo_hygiene(tmp_path)

    def test_cli_entrypoint_passes_on_live_repo(self) -> None:
        exit_code = main(
            [
                str(REPO_ROOT / "version.json"),
                "--check-repo",
                str(REPO_ROOT),
            ]
        )
        self.assertEqual(exit_code, 0)


if __name__ == "__main__":
    unittest.main()
