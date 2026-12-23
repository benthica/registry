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
   - **Strict mode** (`--strict`, or default with no flag): Hard-fails if `capabilities`/`uses` or `proved = true` is missing.
3. **Cryptographic & tree verification** (`verify-records` job): Builds `benthica/isurus` (`--locked`) and runs `isurus registry verify --registry . --require-signature --check-sources`. *(Note: `.github/workflows/validate.yml` still contains a legacy `benthica/yant` reference pending workflow migration.)*

---

## 6. Transition Checklist: `--warn-missing-provenance` → `--strict`

Existing published records (`packages/shoal/0.2.0.toml`, `packages/sonar/0.2.0.toml`) are **immutable** and MUST NOT be edited in place (doing so breaks ML-DSA-65 verification over the bytes preceding `[signature]` and fails the PR immutability gate).

### Current Audit Baseline
- `packages/shoal/0.2.0.toml`: `schema = 2`, missing `capabilities`/`uses` and `proved = true` (passes with warnings under `--warn-missing-provenance`, fails under `--strict`). Note: upstream `benthica/shoal` `isurus.toml` declares `allow = ["IO", "Clock", "Crypto.Rng"]` and `deny = ["Net.Http", "Net.Https", "Proc", "FFI", "FS.Write"]`.
- `packages/sonar/0.2.0.toml`: `schema = 2`, missing `capabilities`/`uses` and `proved = true` (passes with warnings under `--warn-missing-provenance`, fails under `--strict`). Note: upstream `benthica/sonar` `isurus.toml` declares `deny = ["Proc", "FS.Write", "Net.Http", "Net.Https", "FFI"]`.
- Note on pinned revisions: the `0.2.0.toml` records reference pre-rebrand commit SHAs (`shoal`: `5001bffcdfe5b23368ef5fb0ee8d89825c649e80`, `sonar`: `0abe273fb13bb2b47940648a7a3ea80202b5324f`), whereas the upstream tags point to `v0.2.0` (`shoal`: `142fdf6efdfeeb080ed68469e89cd0aac3eeb2f2`, `sonar`: `80fcd92fc6ff9b873edb29b60634fab25ab52555`). Re-publishing must happen as new SemVer releases rather than mutating `0.2.0.toml`.

### Step-by-Step Transition Checklist
1. **Cut provenance-complete releases** for `shoal` and `sonar` (e.g., `0.3.0`) in their upstream repositories with explicit capability declarations and passing formal proof/contract checks.
2. **Publish signed records with `isurus publish`** using a real maintainer `ML-DSA-65` signing key (`~/.isr/keys/mldsa65.key`), including:
   - `capabilities = [...]` (or `[capabilities] uses = [...]` / `pure = true`), using scoped `FFI("<library>")` where applicable;
   - `proved = true` (or `[provenance]` with `proved = true`, `builder`, `reproducible`, and `source_sha256`).
3. **Decide policy for legacy `0.2.0.toml` records:**
   - Either add signed `.yank` revocation records (`packages/shoal/0.2.0.yank`, `packages/sonar/0.2.0.yank`) once downstream lockfiles migrate, **or**
   - Allowlist immutable legacy records explicitly in the validator by exact SHA-256 / path if historical `0.2.0` records must remain unyanked while enforcing strict mode on all new releases.
4. **Update CI workflow (`.github/workflows/validate.yml`):**
   - Replace `--warn-missing-provenance` with `--strict` in the `policy-audit` job.
   - Update `verify-records` from `benthica/yant` / `yant` to `benthica/isurus` / `isurus`.
5. **Run full verification before flipping the default gate:**
   - `python3 -m unittest discover -s tests -v`
   - `python3 scripts/verify_registry.py --registry . --strict`
   - `isurus registry verify --registry . --require-signature --check-sources`

