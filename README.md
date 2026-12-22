# Yant Package Registry

The central, Git-backed index for Yant packages. The registry is an index, not
a package store: package sources stay in their own Git repositories and every
published record pins an exact commit and content checksum.

## Index layout

```text
packages/<name>/<version>.toml
```

Examples:

```text
packages/kala/0.2.0.toml
packages/sonar/0.2.0.toml
```

## Record schema

Each record declares `schema = 1` (legacy, unsigned) or `schema = 2` (signed).
New records MUST use `schema = 2`.

| Field | Meaning |
| --- | --- |
| `schema` | Record schema version: `1` (legacy) or `2` (signed) |
| `name` | Package name; must match the directory name and the package's `yant.toml` `[package].name` |
| `version` | Exact SemVer 2.0.0 version; must match `<version>.toml` and the package manifest |
| `git` | Clone URL of the package's Git repository |
| `rev` | Full 40-character lowercase hexadecimal commit SHA |
| `entry` | Entry source file inside the repository tree (for example `lib.yant`) |
| `checksum` | SHA-256 content checksum of the package source tree, in `sha256:<64 lowercase hex>` form |
| `[dependencies]` | Map of dependency alias to SemVer requirement range; alias must equal the dependency package name |
| `[signature]` | ML-DSA-65 signature over the record body (required for schema 2) |

The `checksum` covers the deterministic source tree used by `yant lock` (sorted
relative paths and file bytes, excluding `.git` and any symlinks). Registry
trees must not contain symlinks or entry paths that escape the package root.

A package may expose a library entry (`lib.yant`) that differs from the
executable entry in its `yant.toml`; both are covered by the same checksum.

## Signatures

`[signature]` contains:

```toml
[signature]
algorithm = "ML-DSA-65"
public_key = "<3904 hex characters = 1952 bytes>"
sig = "<6618 hex characters = 3309 bytes>"
```

The signed payload is the exact UTF-8 byte sequence of the record before the
line containing only `[signature]` (including the blank line that precedes it).
Records are immutable, so the signature covers the exact published bytes.

Keys live in `~/.yant/keys/mldsa65.key` by default (override with
`YANT_SIGNING_KEY` or `--key`). Generate one with:

```sh
yant keygen
```

## Publishing

Publishing happens through a pull request against this repository:

```sh
# In a clean checkout of the package repository (root == repository root):
yant publish --registry ../registry --entry lib.yant
# commit the new packages/<name>/<version>.toml and open a pull request
```

`yant publish` refuses to overwrite an existing record, signs the record with
ML-DSA-65, and verifies the signature before writing it. CI validates the
schema, name/version consistency, 40-hex `rev`, the checksum against the pinned
commit, and every signature with:

```sh
yant registry verify --registry . --require-signature --check-sources
```

## Immutability and yanking

- Published records are immutable. Editing an existing `<name>/<version>.toml`
  is never allowed. Ship a new version instead.
- Version withdrawal (yank) is planned as a later, additive mechanism. It will
  mark an existing record as unavailable to new resolution without rewriting
  the immutable record.

## Development and local registries

For offline development, fixtures, and CI, a registry can also be a local
directory containing the same `packages/<name>/<version>.toml` tree. A
dependency may point at a local directory registry explicitly, or tools may be
configured to use one as the active registry via `YANT_REGISTRY`. Resolution,
fetch, and offline `yant fetch`/`yant lock --check` verify every tree against
both the index record checksum and the lockfile checksum before acceptance.

## Packages

- `kala` `0.2.0` — deterministic linear/XOR/edge MLP models, training, and
  ML-DSA-65 checkpoint signing helpers. The record pins `src/main.yant`, which
  imports the library modules (`kala`, `edge_mlp`).
- `sonar` `0.2.0` — PQC-sealed Swimmer dialect: pulse encoding/decoding, the
  acoustic ratchet, and X-Wing/ML-DSA-65 channels. The record pins
  `src/main.yant`, which imports `dialect`, `channel`, and `ratchet`.
