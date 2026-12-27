#!/usr/bin/env python3
"""Zero-dependency strict validator for benthica/registry (Python 3.11+).

Audits every packages/<name>/<version>.toml manifest for:
  - Directory/file layout consistency & valid package name
  - Valid SemVer 2.0.0 version matching filename
  - Pinned benthica (or allowlisted) HTTPS git URL & 40-char lowercase hex commit rev
  - Safe relative entry path (no absolute paths, backslashes, colons, or '..')
  - SHA-256 content checksum format: sha256:<64 lowercase hex>
  - Schema version (schema = 2 required) & ML-DSA-65 signature field format
  - Explicit capabilities / uses declaration (flags undeclared IO/Net/FFI)
  - Formal proof & provenance metadata (proved = true / [provenance])

Exit codes:
  0  All checks passed (warnings allowed only when --warn-missing-provenance is set)
  1  One or more policy errors found
  2  CLI or registry path error
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import os
import sys
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

SEMVER_RE = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)"
    r"(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?"
    r"(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$"
)
PKG_NAME_RE = re.compile(r"^[A-Za-z0-9_-]+$")
REV_RE = re.compile(r"^[0-9a-f]{40}$")
SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
HEX_RE = re.compile(r"^[0-9a-f]+$")
# ML-DSA-65 (FIPS 204): 1952-byte public key, 3309-byte signature
MLDSA65_PK_HEX_LEN = 1952 * 2  # 3904
MLDSA65_SIG_HEX_LEN = 3309 * 2  # 6618

# Known capability taxonomy aligned with isurus/src/audit.rs and checker.rs
KNOWN_BASE_CAPS = {"IO", "FS", "Net", "Env", "Clock", "Rand", "FFI", "Spawn", "Unsafe", "Crypto"}
PRIVILEGED_CAPS = {"IO", "FS", "Net", "FFI"}
SCOPED_CAP_RE = re.compile(r'^([A-Za-z][A-Za-z0-9_]*)\("([^"]+)"\)$')
BARE_CAP_RE = re.compile(r"^([A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)*)$")

# Immutable legacy records published before Track 2 provenance/capability fields.
# Exact POSIX relative path -> lowercase SHA-256 hex digest of raw manifest bytes.
# Modifying any byte exits this allowlist and triggers strict errors.
LEGACY_PROVENANCE_ALLOWLIST: dict[str, str] = {
    "packages/shoal/0.2.0.toml": "0f8159b8c4e3e28de6546d9b81626143dcf11b78336f145aed6985bd3264d3b5",
    "packages/sonar/0.2.0.toml": "ae6aa30dd0903e1d9b77d6d782fdc67a8383a457ecfe2c6f239cf5cd18f39c60",
}


@dataclass
class Finding:
    severity: str  # "ERROR" | "WARN"
    code: str
    path: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {
            "severity": self.severity,
            "code": self.code,
            "path": self.path,
            "message": self.message,
        }


@dataclass
class PackageReport:
    path: str
    name: str
    version: str
    schema: Any = None
    git: str | None = None
    rev: str | None = None
    checksum: str | None = None
    capabilities: list[str] | None = None
    ffi_scopes: list[str] = field(default_factory=list)
    proved: bool | None = None
    yanked: bool = False
    findings: list[Finding] = field(default_factory=list)

    def error(self, code: str, msg: str) -> None:
        self.findings.append(Finding("ERROR", code, self.path, msg))

    def warn(self, code: str, msg: str) -> None:
        self.findings.append(Finding("WARN", code, self.path, msg))


def is_valid_relative_entry(entry: str) -> bool:
    if not entry or entry.startswith("/") or "\\" in entry or ":" in entry:
        return False
    return not any(seg in ("", ".", "..") for seg in entry.split("/"))


def is_valid_git_url(url: str, allowed_orgs: set[str], allow_any_https: bool) -> tuple[bool, str]:
    parsed = urlparse(url)
    if parsed.scheme != "https":
        return False, f"git URL must use https:// scheme (got {parsed.scheme!r})"
    if not parsed.netloc or parsed.username or parsed.password:
        return False, "git URL must have a clean host without embedded credentials"
    if not parsed.path or not parsed.path.endswith(".git"):
        return False, "git URL path must end with '.git'"

    if allow_any_https:
        return True, ""

    host = parsed.netloc.lower()
    parts = [p for p in parsed.path.split("/") if p]
    if host == "github.com" and len(parts) == 2:
        org = parts[0].lower()
        if org in allowed_orgs:
            return True, ""
        return False, (
            f"git URL org '{parts[0]}' is not in allowlist {sorted(allowed_orgs)} "
            "(pass --allow-org or --allow-any-https if explicitly verified)"
        )
    return False, (
        f"unverified git remote '{url}'; expected https://github.com/<allowed_org>/<repo>.git "
        f"with allowed_org in {sorted(allowed_orgs)}"
    )


def validate_capabilities(
    data: dict[str, Any], report: PackageReport, warn_missing: bool
) -> None:
    """Validate explicit capabilities / uses declarations.

    Accepts either:
      - top-level `capabilities = [...]` or `uses = [...]`
      - `[capabilities]` table with `uses = [...]` (and optional `pure = true` or `declared = [...]`)
    """
    raw_caps: Any = None
    cap_source: str | None = None

    if "capabilities" in data:
        cap_val = data["capabilities"]
        if isinstance(cap_val, list):
            raw_caps = cap_val
            cap_source = "capabilities"
        elif isinstance(cap_val, dict):
            if "uses" in cap_val and isinstance(cap_val["uses"], list):
                raw_caps = cap_val["uses"]
                cap_source = "[capabilities].uses"
            elif "declared" in cap_val and isinstance(cap_val["declared"], list):
                raw_caps = cap_val["declared"]
                cap_source = "[capabilities].declared"
            elif cap_val.get("pure") is True:
                raw_caps = []
                cap_source = "[capabilities].pure"
            else:
                report.error(
                    "E_CAP_SCHEMA",
                    "[capabilities] table must define 'uses = [...]', 'declared = [...]', or 'pure = true'",
                )
                return
        else:
            report.error("E_CAP_SCHEMA", "'capabilities' must be a list of strings or a table")
            return
    elif "uses" in data:
        if isinstance(data["uses"], list):
            raw_caps = data["uses"]
            cap_source = "uses"
        else:
            report.error("E_CAP_SCHEMA", "'uses' must be a list of capability strings")
            return

    if raw_caps is None:
        msg = (
            "missing explicit 'capabilities' / 'uses' declaration "
            "(required to prevent undeclared IO/Net/FFI supply-chain escalation)"
        )
        if warn_missing:
            report.warn("W_CAP_MISSING", msg)
        else:
            report.error("E_CAP_MISSING", msg)
        return

    parsed_caps: list[str] = []
    seen_bases: set[str] = set()
    for item in raw_caps:
        if not isinstance(item, str) or not item.strip():
            report.error("E_CAP_INVALID", f"invalid capability entry {item!r} in {cap_source}")
            continue
        cap = item.strip()
        m_scoped = SCOPED_CAP_RE.match(cap)
        m_bare = BARE_CAP_RE.match(cap)
        if m_scoped:
            full_base, scope = m_scoped.group(1), m_scoped.group(2).strip()
            root = full_base.split(".", 1)[0]
            if not scope:
                report.error(
                    "E_CAP_INVALID",
                    f"empty scope in capability {cap!r} in {cap_source}",
                )
                continue
            if root == "FFI":
                report.ffi_scopes.append(scope)
            elif root not in KNOWN_BASE_CAPS:
                report.warn(
                    "W_CAP_UNKNOWN",
                    f"unknown capability '{full_base}' in {cap_source}",
                )
            parsed_caps.append(cap)
            seen_bases.add(root)
        elif m_bare:
            full_base = m_bare.group(1)
            root = full_base.split(".", 1)[0]
            if root == "FFI":
                report.error(
                    "E_FFI_UNSCOPED",
                    f"unscoped FFI capability '{full_base}' is forbidden; use scoped form FFI(\"<library>\")",
                )
            elif root not in KNOWN_BASE_CAPS:
                report.warn(
                    "W_CAP_UNKNOWN",
                    f"unknown capability '{full_base}' in {cap_source}",
                )
            parsed_caps.append(cap)
            seen_bases.add(root)
        else:
            report.error(
                "E_CAP_INVALID",
                f"malformed capability syntax {cap!r} in {cap_source}; expected e.g. 'IO' or 'FFI(\"sqlite3\")'",
            )

    # Check if manifest mentions privileged capabilities anywhere else without declaring them
    deps_table = data.get("dependencies")
    if isinstance(deps_table, dict) and deps_table:
        for dep_name in deps_table:
            if not isinstance(dep_name, str) or not PKG_NAME_RE.match(dep_name):
                report.error("E_DEP_NAME", f"invalid dependency name {dep_name!r}")

    # Cross-check optional undeclared flags inside [audit] or [capabilities]
    audit_table = data.get("audit")
    if isinstance(audit_table, dict):
        observed = audit_table.get("observed_capabilities")
        if isinstance(observed, list):
            declared_set = set(parsed_caps)
            for obs in observed:
                if not isinstance(obs, str) or not obs.strip():
                    report.error(
                        "E_CAP_INVALID",
                        f"invalid non-string entry {obs!r} in [audit].observed_capabilities",
                    )
                    continue
                if obs.strip() not in declared_set:
                    report.error(
                        "E_CAP_UNDECLARED",
                        f"undeclared capability '{obs}' observed in [audit].observed_capabilities",
                    )

    # Warn on privileged capabilities so reviewers always see them clearly
    priv_present = sorted(c for c in seen_bases if c in PRIVILEGED_CAPS)
    if priv_present:
        report.warn(
            "W_CAP_PRIVILEGED",
            f"declares privileged capability surface: {', '.join(priv_present)}",
        )

    report.capabilities = parsed_caps


def validate_provenance(
    data: dict[str, Any], report: PackageReport, warn_missing: bool
) -> None:
    """Validate formal proof & provenance metadata (proved = true / [provenance])."""
    prov = data.get("provenance")
    proved_top = data.get("proved")

    proved_val: Any = None
    if isinstance(prov, dict) and "proved" in prov:
        proved_val = prov["proved"]
    elif proved_top is not None:
        proved_val = proved_top

    if proved_val is None:
        msg = (
            "missing provenance / formal proof attestation "
            "(expected top-level `proved = true` or `[provenance] proved = true`)"
        )
        if warn_missing:
            report.warn("W_PROV_MISSING", msg)
        else:
            report.error("E_PROV_MISSING", msg)
        return

    if not isinstance(proved_val, bool):
        report.error("E_PROV_TYPE", f"'proved' must be a boolean (got {type(proved_val).__name__})")
        return

    report.proved = proved_val
    if not proved_val:
        msg = "package record has `proved = false`; zero-supply-chain policy requires `proved = true`"
        if warn_missing:
            report.warn("W_PROV_UNPROVED", msg)
        else:
            report.error("E_PROV_UNPROVED", msg)

    if isinstance(prov, dict):
        # Optional structured provenance checks when present
        builder = prov.get("builder")
        if builder is not None and (not isinstance(builder, str) or not builder.strip()):
            report.error("E_PROV_BUILDER", "[provenance].builder must be a non-empty string")
        repro = prov.get("reproducible")
        if repro is not None and not isinstance(repro, bool):
            report.error("E_PROV_REPRO", "[provenance].reproducible must be a boolean")
        source_digest = prov.get("source_sha256")
        if source_digest is not None:
            if not isinstance(source_digest, str) or not SHA256_RE.match(source_digest):
                report.error(
                    "E_PROV_DIGEST",
                    "[provenance].source_sha256 must match sha256:<64 lowercase hex>",
                )
            elif isinstance(data.get("checksum"), str) and source_digest != data["checksum"]:
                report.error(
                    "E_PROV_MISMATCH",
                    f"[provenance].source_sha256 ({source_digest}) does not match top-level checksum ({data['checksum']})",
                )
        prov_git = prov.get("git")
        if prov_git is not None and isinstance(data.get("git"), str) and prov_git != data["git"]:
            report.error(
                "E_PROV_MISMATCH",
                f"[provenance].git ({prov_git!r}) does not match top-level git ({data['git']!r})",
            )
        prov_rev = prov.get("rev")
        if prov_rev is not None and isinstance(data.get("rev"), str) and prov_rev != data["rev"]:
            report.error(
                "E_PROV_MISMATCH",
                f"[provenance].rev ({prov_rev!r}) does not match top-level rev ({data['rev']!r})",
            )


def validate_signature_position(raw_text: str, report: PackageReport) -> None:
    """Ensure [signature] is the final TOML table so no unsigned trailing sections exist."""
    sig_seen = False
    for line in raw_text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("[") and stripped.endswith("]"):
            header = stripped[1:-1].strip()
            if header == "signature":
                sig_seen = True
            elif sig_seen:
                report.error(
                    "E_SIG_NOT_LAST",
                    f"TOML section [{header}] appears after [signature] and is outside signed payload",
                )
                return


def validate_manifest(
    manifest_path: Path,
    registry_root: Path,
    allowed_orgs: set[str],
    allow_any_https: bool,
    warn_missing_provenance: bool,
) -> PackageReport:
    rel = manifest_path.relative_to(registry_root).as_posix()
    parts = manifest_path.relative_to(registry_root / "packages").parts
    expected_name = parts[0] if len(parts) == 2 else ""
    expected_version = manifest_path.stem if len(parts) == 2 else ""

    report = PackageReport(path=rel, name=expected_name, version=expected_version)

    if len(parts) != 2:
        report.error("E_LAYOUT", f"manifest must live at packages/<name>/<version>.toml (got {rel})")
        return report

    if not PKG_NAME_RE.match(expected_name) or expected_name in (".", ".."):
        report.error("E_NAME_DIR", f"invalid package directory name {expected_name!r}")

    if not SEMVER_RE.match(expected_version):
        report.error("E_SEMVER_FILE", f"filename version '{expected_version}' is not valid SemVer 2.0.0")

    try:
        raw_bytes = manifest_path.read_bytes()
    except OSError as exc:
        report.error("E_IO", f"cannot read manifest: {exc}")
        return report

    try:
        raw_text = raw_bytes.decode("utf-8")
        data = tomllib.loads(raw_text)
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        report.error("E_TOML", f"invalid UTF-8/TOML: {exc}")
        return report

    # Schema version
    schema = data.get("schema")
    report.schema = schema
    if schema != 2:
        report.error("E_SCHEMA", f"schema = 2 required for signed records (got {schema!r})")

    # Package name & version match path
    name = data.get("name")
    if name != expected_name:
        report.error("E_NAME_MISMATCH", f"manifest name {name!r} does not match directory '{expected_name}'")

    version = data.get("version")
    if not isinstance(version, str) or not SEMVER_RE.match(version):
        report.error("E_SEMVER", f"manifest version {version!r} is not valid SemVer 2.0.0")
    elif version != expected_version:
        report.error(
            "E_VERSION_MISMATCH",
            f"manifest version '{version}' does not match filename '{expected_version}.toml'",
        )

    # Git URL & commit pin
    git_url = data.get("git")
    report.git = git_url if isinstance(git_url, str) else None
    if not isinstance(git_url, str) or not git_url.strip():
        report.error("E_GIT_MISSING", "missing or empty 'git' field")
    else:
        ok, reason = is_valid_git_url(git_url.strip(), allowed_orgs, allow_any_https)
        if not ok:
            report.error("E_GIT_URL", reason)

    rev = data.get("rev")
    report.rev = rev if isinstance(rev, str) else None
    if not isinstance(rev, str) or not REV_RE.match(rev):
        report.error("E_REV", f"'rev' must be a 40-char lowercase hex commit SHA (got {rev!r})")

    # Entry path
    entry = data.get("entry")
    if not isinstance(entry, str) or not is_valid_relative_entry(entry):
        report.error("E_ENTRY", f"'entry' must be a safe relative path (got {entry!r})")

    # SHA-256 content checksum
    checksum = data.get("checksum")
    report.checksum = checksum if isinstance(checksum, str) else None
    if not isinstance(checksum, str) or not SHA256_RE.match(checksum):
        report.error(
            "E_CHECKSUM",
            f"'checksum' must match sha256:<64 lowercase hex> (got {checksum!r})",
        )

    # Dependencies table
    deps = data.get("dependencies")
    if deps is None:
        report.error("E_DEPS_MISSING", "missing [dependencies] table (may be empty)")
    elif not isinstance(deps, dict):
        report.error("E_DEPS_TYPE", "[dependencies] must be a TOML table")
    else:
        for dep_name, req in deps.items():
            if not PKG_NAME_RE.match(dep_name):
                report.error("E_DEP_NAME", f"invalid dependency name {dep_name!r}")
            if not isinstance(req, str) or not req.strip():
                report.error("E_DEP_REQ", f"dependency '{dep_name}' must specify a non-empty SemVer range")

    # Signature block (ML-DSA-65)
    sig_tbl = data.get("signature")
    if not isinstance(sig_tbl, dict):
        report.error("E_SIG_MISSING", "missing [signature] table (required for schema = 2)")
    else:
        alg = sig_tbl.get("algorithm")
        pk = sig_tbl.get("public_key")
        sig = sig_tbl.get("sig")
        if alg != "ML-DSA-65":
            report.error("E_SIG_ALG", f"[signature].algorithm must be 'ML-DSA-65' (got {alg!r})")
        if not isinstance(pk, str) or len(pk) != MLDSA65_PK_HEX_LEN or not HEX_RE.match(pk):
            actual = len(pk) if isinstance(pk, str) else type(pk).__name__
            report.error(
                "E_SIG_PK",
                f"[signature].public_key must be {MLDSA65_PK_HEX_LEN} lowercase hex chars (got {actual})",
            )
        if not isinstance(sig, str) or len(sig) != MLDSA65_SIG_HEX_LEN or not HEX_RE.match(sig):
            actual = len(sig) if isinstance(sig, str) else type(sig).__name__
            report.error(
                "E_SIG_BYTES",
                f"[signature].sig must be {MLDSA65_SIG_HEX_LEN} lowercase hex chars (got {actual})",
            )

        validate_signature_position(raw_text, report)

    # Check for sibling .yank revocation record
    yank_path = manifest_path.with_suffix(".yank")
    if yank_path.is_file():
        report.yanked = True
        report.warn("W_YANKED", f"sibling revocation record present: {yank_path.name}")

    # Track 2 strict policy checks
    manifest_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    allowlisted_sha256 = LEGACY_PROVENANCE_ALLOWLIST.get(rel)
    is_legacy_allowlisted = allowlisted_sha256 is not None and manifest_sha256 == allowlisted_sha256
    if is_legacy_allowlisted:
        report.warn(
            "W_LEGACY_ALLOWLISTED",
            f"immutable legacy record matched SHA-256 allowlist ({manifest_sha256})",
        )
    effective_warn_missing = warn_missing_provenance or is_legacy_allowlisted
    validate_capabilities(data, report, warn_missing=effective_warn_missing)
    validate_provenance(data, report, warn_missing=effective_warn_missing)

    return report


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Strict zero-dependency validator for benthica/registry manifests."
    )
    parser.add_argument(
        "--registry",
        default=".",
        help="Path to registry root containing packages/<name>/<ver>.toml (default: .)",
    )
    parser.add_argument(
        "--allow-org",
        action="append",
        default=[],
        help="Additional allowed GitHub org (repeatable; default allowlist: benthica)",
    )
    parser.add_argument(
        "--allow-any-https",
        action="store_true",
        help="Allow any HTTPS git remote ending in .git (disables GitHub org allowlist)",
    )
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--warn-missing-provenance",
        action="store_true",
        help="Emit warnings instead of errors for missing capabilities/uses or proved=true metadata (legacy schema-2 transition mode)",
    )
    mode_group.add_argument(
        "--strict",
        action="store_true",
        help="Explicitly enforce strict provenance mode (default): fail if capabilities/uses or proved=true metadata is missing",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output machine-readable JSON report instead of human text",
    )
    return parser.parse_args(argv)



def _is_rich_stdout() -> bool:
    mode = os.environ.get("ISURUS_DISPLAY", "").strip().lower()
    if mode == "rich":
        return True
    if mode == "plain":
        return False
    return sys.stdout.isatty() and os.environ.get("TERM", "") != "dumb"


def _paint(tone: str, text: str, use_color: bool, theme: str) -> str:
    if not use_color:
        return text
    if theme in ("mono", "monochrome"):
        codes = {"muted": "2", "brand": "1", "bold": "1", "error": "1"}
        code = codes.get(tone)
        return f"\x1b[{code}m{text}\x1b[0m" if code else text
    if theme in ("black-ocean", "blackocean", "abyss", "dark"):
        codes = {
            "brand": "1;38;2;103;232;249",
            "accent": "1;38;2;2;132;199",
            "ok": "1;38;2;16;185;129",
            "warn": "1;38;2;245;158;11",
            "error": "1;38;2;239;68;68",
            "muted": "38;2;100;116;139",
            "bold": "1;38;2;226;232;240",
        }
    else:
        codes = {
            "brand": "1;36",
            "accent": "1;34",
            "ok": "1;32",
            "warn": "1;33",
            "error": "1;31",
            "muted": "2",
            "bold": "1;37",
        }
    code = codes.get(tone)
    return f"\x1b[{code}m{text}\x1b[0m" if code else text


def render_rich_audit(registry_root: Path, mode: str, reports: list, error_count: int, warn_count: int) -> str:
    use_color = not bool(os.environ.get("NO_COLOR"))
    theme = os.environ.get("ISURUS_THEME", "ocean").strip().lower()
    use_unicode = not bool(os.environ.get("ISURUS_ASCII"))
    rule = ("─" if use_unicode else "-") * 72
    fill_ch, empty_ch = ("█", "░") if use_unicode else ("#", "-")

    lines = [
        f"{_paint('brand', 'Isurus Registry Audit', use_color, theme)} "
        f"{_paint('muted', f'(mode={mode}, packages={len(reports)})', use_color, theme)}",
        _paint("muted", rule, use_color, theme),
        f"  {_paint('muted', 'STATUS'.ljust(10), use_color, theme)}  "
        f"{_paint('muted', 'PACKAGE'.ljust(28), use_color, theme)}  "
        f"{_paint('muted', 'VERSION'.ljust(10), use_color, theme)}  "
        f"{_paint('muted', 'SCHEMA', use_color, theme)}",
    ]
    passed = 0
    for r in reports:
        errs = sum(1 for f in r.findings if f.severity == "ERROR")
        warns = sum(1 for f in r.findings if f.severity == "WARN")
        if errs:
            badge, tone = "[FAIL]", "error"
        elif warns:
            passed += 1
            badge, tone = "[WARN]", "warn"
        else:
            passed += 1
            badge, tone = "[PASS]", "ok"
        lines.append(
            f"  {_paint(tone, f'{badge:<10}', use_color, theme)}  "
            f"{_paint('bold', f'{r.name:<28}', use_color, theme)}  "
            f"{_paint('accent', f'{r.version:<10}', use_color, theme)}  "
            f"{r.schema}"
        )
        for f in r.findings:
            ftone = "error" if f.severity == "ERROR" else "warn"
            lines.append(
                f"      {_paint(ftone, f'[{f.severity}]', use_color, theme)} {f.code}: {f.message}"
            )
    lines.append(_paint("muted", rule, use_color, theme))
    total = len(reports)
    bar_w = 24
    filled = (passed * bar_w // total) if total else 0
    pct = (passed * 100 // total) if total else 100
    bar = f"{fill_ch * filled}{empty_ch * (bar_w - filled)}"
    sum_tone = "error" if error_count else ("warn" if warn_count else "ok")
    lines.append(
        f"  [{_paint(sum_tone, bar, use_color, theme)}] {passed}/{total} passed ({pct}%)  "
        f"{_paint('muted', f'{error_count} error(s), {warn_count} warning(s)', use_color, theme)}"
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv if argv is not None else sys.argv[1:])
    registry_root = Path(args.registry).resolve()
    packages_dir = registry_root / "packages"
    if not packages_dir.is_dir():
        print(f"ERROR: packages directory not found: {packages_dir}", file=sys.stderr)
        return 2

    allowed_orgs = {"benthica"} | {o.lower() for o in args.allow_org}
    manifests = sorted(packages_dir.rglob("*.toml"))
    if not manifests:
        print(f"ERROR: no package manifests found under {packages_dir}", file=sys.stderr)
        return 2

    reports = [
        validate_manifest(
            manifest_path=p,
            registry_root=registry_root,
            allowed_orgs=allowed_orgs,
            allow_any_https=args.allow_any_https,
            warn_missing_provenance=args.warn_missing_provenance,
        )
        for p in manifests
    ]

    error_count = sum(1 for r in reports for f in r.findings if f.severity == "ERROR")
    warn_count = sum(1 for r in reports for f in r.findings if f.severity == "WARN")

    if args.json:
        payload = {
            "registry": str(registry_root),
            "mode": "transition" if args.warn_missing_provenance else "strict",
            "allowed_orgs": sorted(allowed_orgs),
            "package_count": len(reports),
            "error_count": error_count,
            "warning_count": warn_count,
            "ok": error_count == 0,
            "summary": {
                "clean_count": sum(1 for r in reports if not r.findings),
                "warn_only_count": sum(
                    1
                    for r in reports
                    if r.findings and all(f.severity != "ERROR" for f in r.findings)
                ),
                "failed_count": sum(
                    1 for r in reports if any(f.severity == "ERROR" for f in r.findings)
                ),
                "capabilities_declared_count": sum(
                    1
                    for r in reports
                    if not any(f.code in ("E_CAP_MISSING", "W_CAP_MISSING") for f in r.findings)
                ),
                "proved_count": sum(1 for r in reports if r.proved is True),
                "legacy_allowlisted_count": sum(
                    1 for r in reports if any(f.code == "W_LEGACY_ALLOWLISTED" for f in r.findings)
                ),
                "privileged_count": sum(
                    1 for r in reports if any(f.code == "W_CAP_PRIVILEGED" for f in r.findings)
                ),
                "yanked_count": sum(1 for r in reports if r.yanked),
                "strict_ready": error_count == 0 and not args.warn_missing_provenance,
            },
            "packages": [
                {
                    "path": r.path,
                    "name": r.name,
                    "version": r.version,
                    "schema": r.schema,
                    "git": r.git,
                    "rev": r.rev,
                    "checksum": r.checksum,
                    "capabilities": r.capabilities,
                    "ffi_scopes": r.ffi_scopes,
                    "proved": r.proved,
                    "yanked": r.yanked,
                    "findings": [f.to_dict() for f in r.findings],
                }
                for r in reports
            ],
        }
        print(json.dumps(payload, indent=2))
    else:
        mode = "transition" if args.warn_missing_provenance else "strict"
        if _is_rich_stdout():
            print(render_rich_audit(registry_root, mode, reports, error_count, warn_count))
        else:
            print(f"REGISTRY AUDIT: {registry_root} (mode={mode}, packages={len(reports)})")
            for r in reports:
                errs = sum(1 for f in r.findings if f.severity == "ERROR")
                warns = sum(1 for f in r.findings if f.severity == "WARN")
                status = "FAIL" if errs else ("PASS-WITH-WARNINGS" if warns else "PASS")
                print(f"  [{status}] {r.path} (name={r.name}, version={r.version}, schema={r.schema})")
                for f in r.findings:
                    print(f"    - [{f.severity}] {f.code}: {f.message}")
            print(f"SUMMARY: {len(reports)} package(s), {error_count} error(s), {warn_count} warning(s)")

    return 1 if error_count > 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())
