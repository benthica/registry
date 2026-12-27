#!/usr/bin/env python3
"""Unit tests for scripts/verify_registry.py (stdlib unittest, zero external deps)."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
VALIDATOR = REPO_ROOT / "scripts" / "verify_registry.py"

DUMMY_PK = "a" * (1952 * 2)
DUMMY_SIG = "b" * (3309 * 2)
DUMMY_REV = "0" * 40
DUMMY_SHA256 = "sha256:" + ("c" * 64)


def run_validator(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(VALIDATOR), *args],
        capture_output=True,
        text=True,
        check=False,
    )


def write_manifest(
    root: Path,
    name: str,
    version: str,
    extra_body: str = "",
    git: str = "https://github.com/benthica/example.git",
) -> Path:
    pkg_dir = root / "packages" / name
    pkg_dir.mkdir(parents=True, exist_ok=True)
    path = pkg_dir / f"{version}.toml"
    content = (
        f"schema = 2\n"
        f'name = "{name}"\n'
        f'version = "{version}"\n'
        f'git = "{git}"\n'
        f'rev = "{DUMMY_REV}"\n'
        f'entry = "src/main.isr"\n'
        f'checksum = "{DUMMY_SHA256}"\n'
        f"{extra_body}"
        f"\n[dependencies]\n"
        f"\n[signature]\n"
        f'algorithm = "ML-DSA-65"\n'
        f'public_key = "{DUMMY_PK}"\n'
        f'sig = "{DUMMY_SIG}"\n'
    )
    path.write_text(content, encoding="utf-8")
    return path


class VerifyRegistryTests(unittest.TestCase):
    def test_strict_passes_with_capabilities_and_provenance(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_manifest(
                root,
                "demo",
                "0.1.0",
                extra_body=(
                    'capabilities = ["Crypto"]\n'
                    "\n[provenance]\n"
                    "proved = true\n"
                    'builder = "github-actions"\n'
                    "reproducible = true\n"
                    f'source_sha256 = "{DUMMY_SHA256}"\n'
                ),
            )
            res = run_validator("--registry", str(root), "--strict", "--json")
            self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
            data = json.loads(res.stdout)
            self.assertEqual(data["mode"], "strict")
            self.assertEqual(data["error_count"], 0)
            self.assertTrue(data["ok"])

    def test_strict_fails_when_provenance_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_manifest(root, "legacy", "0.2.0")
            res = run_validator("--registry", str(root), "--strict", "--json")
            self.assertEqual(res.returncode, 1)
            data = json.loads(res.stdout)
            codes = {f["code"] for p in data["packages"] for f in p["findings"]}
            self.assertIn("E_CAP_MISSING", codes)
            self.assertIn("E_PROV_MISSING", codes)

    def test_warn_mode_allows_missing_provenance(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_manifest(root, "legacy", "0.2.0")
            res = run_validator("--registry", str(root), "--warn-missing-provenance", "--json")
            self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
            data = json.loads(res.stdout)
            self.assertEqual(data["mode"], "transition")
            codes = {f["code"] for p in data["packages"] for f in p["findings"]}
            self.assertIn("W_CAP_MISSING", codes)
            self.assertIn("W_PROV_MISSING", codes)

    def test_strict_rejects_unproved_and_unscoped_ffi(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_manifest(
                root,
                "badpkg",
                "0.1.0",
                extra_body='capabilities = ["FFI"]\nproved = false\n',
            )
            res = run_validator("--registry", str(root), "--strict", "--json")
            self.assertEqual(res.returncode, 1)
            data = json.loads(res.stdout)
            codes = {f["code"] for p in data["packages"] for f in p["findings"]}
            self.assertIn("E_FFI_UNSCOPED", codes)
            self.assertIn("E_PROV_UNPROVED", codes)

    def test_strict_rejects_unallowlisted_git_org(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_manifest(
                root,
                "ext",
                "0.1.0",
                extra_body='capabilities = []\nproved = true\n',
                git="https://github.com/untrusted-org/ext.git",
            )
            res = run_validator("--registry", str(root), "--strict", "--json")
            self.assertEqual(res.returncode, 1)
            data = json.loads(res.stdout)
            codes = {f["code"] for p in data["packages"] for f in p["findings"]}
            self.assertIn("E_GIT_URL", codes)

    def test_strict_and_warn_flags_are_mutually_exclusive(self) -> None:
        res = run_validator("--registry", str(REPO_ROOT), "--strict", "--warn-missing-provenance")
        self.assertEqual(res.returncode, 2)

    def test_strict_allows_only_exact_legacy_path_and_sha256(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dst = root / "packages" / "shoal" / "0.2.0.toml"
            dst.parent.mkdir(parents=True, exist_ok=True)
            original = (REPO_ROOT / "packages" / "shoal" / "0.2.0.toml").read_bytes()
            dst.write_bytes(original)

            ok_res = run_validator("--registry", str(root), "--strict", "--json")
            self.assertEqual(ok_res.returncode, 0, msg=ok_res.stdout + ok_res.stderr)
            ok_codes = {f["code"] for p in json.loads(ok_res.stdout)["packages"] for f in p["findings"]}
            self.assertIn("W_LEGACY_ALLOWLISTED", ok_codes)

            dst.write_bytes(original + b"\n")
            tampered_res = run_validator("--registry", str(root), "--strict", "--json")
            self.assertEqual(tampered_res.returncode, 1)
            tampered_codes = {
                f["code"] for p in json.loads(tampered_res.stdout)["packages"] for f in p["findings"]
            }
            self.assertNotIn("W_LEGACY_ALLOWLISTED", tampered_codes)
            self.assertIn("E_CAP_MISSING", tampered_codes)
            self.assertIn("E_PROV_MISSING", tampered_codes)

    def test_live_registry_modes(self) -> None:
        warn_res = run_validator("--registry", str(REPO_ROOT), "--warn-missing-provenance")
        self.assertEqual(warn_res.returncode, 0, msg=warn_res.stdout + warn_res.stderr)
        strict_res = run_validator("--registry", str(REPO_ROOT), "--strict")
        self.assertEqual(strict_res.returncode, 1, msg=strict_res.stdout + strict_res.stderr)


    def test_dotted_capabilities_reject_unscoped_ffi_and_flag_privileged(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_manifest(
                root,
                "dotted",
                "0.1.0",
                extra_body='capabilities = ["Crypto.Rng", "FS.Write", "FFI.sqlite3"]\nproved = true\n',
            )
            res = run_validator("--registry", str(root), "--strict", "--json")
            self.assertEqual(res.returncode, 1)
            codes = {f["code"] for p in json.loads(res.stdout)["packages"] for f in p["findings"]}
            self.assertIn("E_FFI_UNSCOPED", codes)
            self.assertIn("W_CAP_PRIVILEGED", codes)
            self.assertNotIn("W_CAP_UNKNOWN", codes)

    def test_whitespace_ffi_scope_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_manifest(
                root,
                "blankscope",
                "0.1.0",
                extra_body='capabilities = [\'FFI("   ")\']\nproved = true\n',
            )
            res = run_validator("--registry", str(root), "--strict", "--json")
            self.assertEqual(res.returncode, 1)
            codes = {f["code"] for p in json.loads(res.stdout)["packages"] for f in p["findings"]}
            self.assertIn("E_CAP_INVALID", codes)

    def test_section_after_signature_fails_with_e_sig_not_last(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = write_manifest(
                root,
                "trailing",
                "0.1.0",
                extra_body='capabilities = ["Crypto.Rng"]\nproved = true\n',
            )
            manifest.write_text(
                manifest.read_text(encoding="utf-8") + '\n[audit]\nobserved_capabilities = ["Crypto.Rng"]\n',
                encoding="utf-8",
            )
            res = run_validator("--registry", str(root), "--strict", "--json")
            self.assertEqual(res.returncode, 1)
            codes = {f["code"] for p in json.loads(res.stdout)["packages"] for f in p["findings"]}
            self.assertIn("E_SIG_NOT_LAST", codes)

    def test_provenance_mismatch_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_manifest(
                root,
                "mismatch",
                "0.1.0",
                extra_body=(
                    'capabilities = ["Crypto.Rng"]\n'
                    '[provenance]\n'
                    'proved = true\n'
                    'source_sha256 = "sha256:' + ("f" * 64) + '"\n'
                ),
            )
            res = run_validator("--registry", str(root), "--strict", "--json")
            self.assertEqual(res.returncode, 1)
            codes = {f["code"] for p in json.loads(res.stdout)["packages"] for f in p["findings"]}
            self.assertIn("E_PROV_MISMATCH", codes)

    def test_non_string_observed_capabilities_does_not_crash(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_manifest(
                root,
                "badobs",
                "0.1.0",
                extra_body=(
                    'capabilities = ["Crypto.Rng"]\n'
                    'proved = true\n'
                    '[audit]\n'
                    'observed_capabilities = [123, "Crypto.Rng"]\n'
                ),
            )
            res = run_validator("--registry", str(root), "--strict", "--json")
            self.assertEqual(res.returncode, 1)
            codes = {f["code"] for p in json.loads(res.stdout)["packages"] for f in p["findings"]}
            self.assertIn("E_CAP_INVALID", codes)

    def test_json_includes_summary_readiness_stats(self) -> None:
        res = run_validator("--registry", str(REPO_ROOT), "--warn-missing-provenance", "--json")
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
        data = json.loads(res.stdout)
        summary = data["summary"]
        self.assertEqual(
            summary["clean_count"] + summary["warn_only_count"] + summary["failed_count"],
            data["package_count"],
        )
        self.assertGreaterEqual(summary["legacy_allowlisted_count"], 2)
        self.assertFalse(summary["strict_ready"])


if __name__ == "__main__":
    unittest.main()
