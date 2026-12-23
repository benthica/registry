# Zero-Supply-Chain-Attack Registry Policy (`benthica/registry`)

**Status:** Track 2 Ecosystem & Tooling Policy (v1.0)
**Scope:** All index records under `packages/<name>/<version>.toml` and revocation records under `packages/<name>/<version>.yank`.

---

## 1. Core Principles

1. **Immutability:** Published `<name>/<version>.toml` records MUST never be modified, renamed, or deleted. Any bug fix, security patch, or metadata upgrade ships as a new SemVer version.
2. **Cryptographic Provenance (Post-Quantum):** Every new record MUST use `schema = 2` (or later) and carry a valid `ML-DSA-65` (FIPS 204) signature over the exact UTF-8 bytes preceding the `[signature]` line.
3. **Exact Source Pinning:** Records never host mutable tarballs or branch names. Every package pins:
   - An HTTPS Git URL from an allowlisted organization (default: `https://github.com/benthica/<repo>.git`; external organizations require explicit maintainer allowlisting via `--allow-org`).
   - A full 40-character lowercase hexadecimal commit SHA (`rev`).
   - A deterministic source-tree digest (`checksum = "sha256:<64 lowercase hex>"`), excluding `.git` and symlinks.
   - A safe relative entry path (`entry`) that cannot escape the package root.
4. **Explicit Capability Surface:** Every package must declare its full capability surface (`capabilities` or `uses`) with zero undeclared `IO`, `FS`, `Net`, or `FFI` access. Unscoped `FFI` is forbidden; foreign calls MUST use scoped syntax `FFI("<library>")` matching `isurus/src/audit.rs`.
5. **Formal Proof Attestation:** Every new release must attest `proved = true` (top-level or inside `[provenance]`), certifying that compiler/verifier contracts and capability checks passed before publication.

---

## 2. Record Schema Extensions

Existing `schema = 2` fields remain required and unchanged:

| Field | Requirement |
| --- | --- |
| `schema` | Integer `2` |
| `name` | Must match directory `<name>` and match `^[A-Za-z0-9_-]+$` |
| `version` | Exact SemVer 2.0.0 matching `<version>.toml` |
| `git` | `https://github.com/benthica/<repo>.git` (or allowlisted org) |
| `rev` | Full 40-char lowercase hex commit SHA |
| `entry` | Safe relative path (no leading `/`, no `\`, no `:`, no `..`) |
| `checksum` | `sha256:<64 lowercase hex>` |
| `[dependencies]` | Map of dependency name -> SemVer range (may be empty; missing table triggers `E_DEPS_MISSING`, non-table triggers `E_DEPS_TYPE`) |
| `[signature]` | `algorithm = "ML-DSA-65"` (any other or missing value triggers `E_SIG_ALG`), `public_key` (3904 hex chars / 1952 bytes), `sig` (6618 hex chars / 3309 bytes) |

### Required Zero-Supply-Chain-Attack Fields (Strict Mode)

```toml
# Option A: top-level declarations (concise)
capabilities = ["Crypto"]          # or [] for a pure package
proved = true

# Option B: structured tables (recommended for audited releases)
[capabilities]
uses = ["FFI(\"sqlite3\")"]        # explicit, scoped; or `pure = true`

[provenance]
proved = true
builder = "github-actions"
reproducible = true
source_sha256 = "sha256:<64 lowercase hex>"
```

All fields above are covered by the `[signature]` ML-DSA-65 signature because they appear before the `[signature]` table header.

---

## 3. Capability & FFI Rules

Aligned with `isurus/src/audit.rs`:

- **Pure packages:** Declare `capabilities = []` or `[capabilities] pure = true`.
- **Privileged capabilities (`IO`, `FS`, `Net`, `FFI`):** Always trigger a review warning (`W_CAP_PRIVILEGED`) in CI output so reviewers inspect the exact surface before merge.
- **Scoped FFI:** Bare `"FFI"` is rejected (`E_FFI_UNSCOPED`). Packages must declare `FFI("<scope>")` (e.g. `FFI("sqlite3")`), matching `render_audit` / `render_audit_json` / `render_sarif` in `isurus/src/audit.rs`.
- **Capability Escalation Gate:** Comparing version `N` to `N+1` with `isurus audit diff` marks any newly added capability or removed `pre`/`post` contract as `RISK` and flips `is_autonomy_safe()` to `false`, forcing human review.

---

## 4. Revocation (Yanking)

Revocation never edits `<version>.toml`. Instead, publish a signed sibling file `packages/<name>/<version>.yank` (as supported in `isurus/src/registry.rs`). Downstream lockfiles referencing a yanked version emit diagnostic `W252_PKG_YANKED` during `isurus audit` / SARIF reporting (`isurus/src/audit.rs`).

---

## 5. CI Enforcement

1. **Immutability gate** (`policy-audit` job): Rejects any PR that modifies (`M`), deletes (`D`), renames (`R`), or changes file type (`T`) of an existing `packages/**/*.toml`.
2. **Zero-dependency validator** (`scripts/verify_registry.py`): Runs in seconds on Python 3.11+ before compiling Rust toolchains.
   - **Transition mode** (`--warn-missing-provenance`): Hard-fails on invalid layout, SemVer, git URL, commit SHA, entry path, checksum, dependencies, and ML-DSA-65 signature formatting; warns on legacy `schema = 2` records (`shoal/0.2.0.toml`, `sonar/0.2.0.toml`) that predate `capabilities` / `proved`.
   - **Strict mode** (default, no flag): Hard-fails if `capabilities`/`uses` or `proved = true` is missing.
3. **Cryptographic & tree verification** (`verify-records` job): Builds `benthica/yant` (`--locked`) and runs `yant registry verify --registry . --require-signature --check-sources`.
