# Changelog

All notable changes to nightlatch are recorded in this file.

## 0.3.0 on 2026-12-03

- The project is renamed to nightlatch throughout, covering the crate, the binary, the environment variables, the keychain service name, and the state and envelope format tags. Stores written under the earlier format tags or keychain service name do not open with this build, and no fallback reads them. This is deliberate, and no compatibility path is kept. The release entries below are written with the current names, and the releases they describe shipped the identifiers that were current when they were cut.
- Isolated the internal Unicode scanner into unpublished workspace crate `crates/codepoint_scan` so bare `cargo install nightlatch` and `cargo install --path .` install the single `nightlatch` binary (`DK-32`).
- Added top-level `nightlatch completions {bash,zsh,fish,powershell}`, `cargo-binstall` metadata, and a checksum-verifying POSIX `install.sh` paired with `SHA256SUMS.txt` release aggregation and Crates.io OIDC trusted publishing (`DK-32`).
- Shipped adaptive light/dark SVGs (`hero.svg`, `architecture.svg`, `safety-stack.svg`, `social-card.svg`), a searchable `mdBook` operator handbook (`book/` + `.github/workflows/docs.yml`), and browseable `docs/README.md` and `examples/README.md` indexes (`DK-32`).

## 0.2.1 on 2026-12-02

- Operator guide at `docs/GUIDE.md`, runnable Rust and Python quickstarters (`examples/quickstart.rs` and `examples/broker_walkthrough.py`), visual SVG hero and architecture diagrams, `CONTRIBUTING.md`, GitHub issue forms, and crate-level rustdoc and README first-run and scope documentation landed under `DK-30` and `DK-31`.
- Hardened `Broker::audit` instant validation, raw operating-system byte handling on passphrase custody, value-file read error classification, named command-line option diagnostics, leading-plus `grant --ttl` parsing, distinct `DerivationError` variants, streaming envelope probing, and the `DK-A38` live keychain scope amendment.
- Extended the README `Status` closing statement through `DK-31`, restated the keychain verification sentence in full, and drained twenty three queued perfection findings across `setup`, `nightlatch`, and `envelope`.
- Moved every living version seat to `0.2.1` under the `CONTRACT.md` version parity patch note.

## 0.2.0 on 2026-11-26

- Non-secret `status` operation (`StoreStatus`, `CredentialSummary`, `GrantSummary`, `GrantStatus`) added across library and command line without modifying sealed stores or exposing credential values, grant tokens, or token hashes under `DK-28`.
- Atomic `rekey` operation added across all four custody route pairs (`keychain` and `passphrase`) with in-memory adoption proof verification, rollback cleanup, `NIGHTLATCH_NEW_PASSPHRASE` support, and symlink-alias keychain preservation under `DK-28`.
- Top-level `-h`, `--help`, `-V`, and `--version` command line flags and standalone child-process secret injection wrapper `examples/redeem_wrapper.py` added under `DK-28`.
- Cross-platform lock identity, macOS and Windows portability CI, auxiliary Linux Secret Service D-Bus session verification, and automated `v0.2.0` release workflows added under `DK-29`.

## 0.1.0 on 2026-11-15

- Scoped capability-token secrets broker over `nightlatch-state/1` with `enroll`, `grant`, `redeem`, `revoke`, `cutoff`, `retire`, and gapless `audit` logging (`DK-1` through `DK-14`).
- At-rest XChaCha20-Poly1305 `nightlatch-envelope/1` encryption under OS keychain custody (`macOS`, `Windows`, `Linux Secret Service`) and Argon2id passphrase fallback, plaintext adoption proofs, credential rotation (`DK-25`), and same-name incarnation replacement (`DK-27`).
