# Nightlatch Operator Handbook

Nightlatch (`v0.3.0`) is an encrypted local capability secrets broker for autonomous agents, shipped as a standalone Rust library and single-binary CLI.

Operators enroll credentials once from files into a `nightlatch-envelope/1` store sealed with `XChaCha20-Poly1305` under OS Keychain or `Argon2id` passphrase custody, mint short-lived scoped capability tokens (`1..86400` seconds), and inject secrets into approved tool subprocesses without exposing raw keys to the agent context, grant receipts, `status` summaries, or `audit` records.

## Install in one command

```sh
cargo install nightlatch
cargo binstall nightlatch
curl -fsSL https://raw.githubusercontent.com/david-engelmann/nightlatch/v0.3.0/install.sh | sh
```

## Quick links

- [Operator Guide](./guide.md) for custody routes, scope design, `redeem_wrapper.py`, rotation, rekey, and run cutoff.
- [Architecture and Guarantees](./architecture.md) for AEAD header authentication, Unix `0600` enforcement, memory zeroization, and route-bound key custody.
- [Wire Formats and CLI Reference](./formats.md) for `nightlatch-envelope/1`, `nightlatch-state/1`, and all CLI subcommands.
- [Shell Completions and Defense-in-Depth Integration](./integration.md) for `nightlatch completions` and composition with `ironpost`, `arvin`, and `mayflybox`.
- [Security Model and Verification](./security.md) for threat boundaries, archive verification, and vulnerability reporting.
