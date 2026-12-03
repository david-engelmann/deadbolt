# nightlatch

![nightlatch overview](docs/assets/hero.svg)

A secrets broker for agents, where a credential is enrolled once and tools redeem scoped, expiring capability tokens so the real key never touches the agent process, with the store encrypted on disk under a key the operating system keychain holds and a passphrase route as the fallback.

Nightlatch is one local binary backed by a Rust library, working over one state file. An operator enrolls a credential once, naming the scopes it may be granted for and taking the value from a file, never from an argument. A tool then asks for a grant against one enrolled scope and receives a capability token, and the state keeps only the hash of that token. Redeem presents the token and returns the real value only while the grant stands live for exactly the scope it names, and every refusal names its reason. The state document (`nightlatch-state/1`) sits inside an encrypted `nightlatch-envelope/1` envelope on disk, sealed under a key the operating system keychain holds, or under a key derived from a passphrase on a machine where no keychain service answers. Ironpost guards the calls, and nightlatch guards the credentials the calls ask for.

[![CI](https://github.com/david-engelmann/nightlatch/actions/workflows/ci.yml/badge.svg)](https://github.com/david-engelmann/nightlatch/actions/workflows/ci.yml) [![Portability](https://github.com/david-engelmann/nightlatch/actions/workflows/portability.yml/badge.svg)](https://github.com/david-engelmann/nightlatch/actions/workflows/portability.yml) [![Crates.io](https://img.shields.io/crates/v/nightlatch.svg)](https://crates.io/crates/nightlatch) [![Docs.rs](https://docs.rs/nightlatch/badge.svg)](https://docs.rs/nightlatch) [![Handbook](https://img.shields.io/badge/handbook-mdBook-10b981.svg)](https://david-engelmann.github.io/nightlatch/) [![Release v0.3.0](https://img.shields.io/github/v/release/david-engelmann/nightlatch)](https://github.com/david-engelmann/nightlatch/releases/tag/v0.3.0) [![Rust 1.91+](https://img.shields.io/badge/rust-1.91%2B-orange.svg)](Cargo.toml) [![License MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

[Install](#install) | [Quickstart](#quickstart) | [Architecture](#architecture) | [Usage](#usage) | [Guides and examples](#guides-and-examples) | [Operator Guide](docs/GUIDE.md) | [Contributing](CONTRIBUTING.md) | [Contract](CONTRACT.md)

```
{"enrolled":"api-key"}
{"expires_at":1794116244,"grant_id":"dac0b16c68979b2bf68b0b283baa7b7e","token":"5aea44dddf7a58eed31a1c0b37b0cf80e9c6ab66179bb4434214fec76784bc1a"}
SYNTHETIC-TEST-VALUE-api-key
```

## Run it

From a fresh clone, the bundled example runs the whole broker cycle inside a temporary directory it removes on exit. It creates a store on the passphrase route with a synthetic passphrase, enrolls one synthetic credential, grants and redeems a token, refuses a scope mismatch, cuts off a run, and rekeys the store. It needs a Rust toolchain and no keychain. On Linux the build also needs `libdbus-1-dev` and `pkg-config`, as [Install](#install) says.

```
git clone https://github.com/david-engelmann/nightlatch.git
cd nightlatch
cargo run -q --example quickstart
```

```
1. enrolled storage-api on passphrase route
2. status verified route=passphrase credentials=1
3. redeemed grant id=97dc5e9a19f93398dcbda181fc960cd2 without printing secret
4. scope mismatch refused cleanly
5. demo-run cut off (grants_ended=1)
6. store rekeyed and 7 audit entries verified
```

Every grant mints a fresh random id, so a run of your own prints a different id in line 3. The rest of the output is the same on every run.

## Scope and boundaries

| nightlatch does | nightlatch does not |
| --- | --- |
| Keep enrolled credentials in one state file, sealed under a keychain key or a passphrase derived key | Run a daemon, a network service, or a file watcher |
| Mint a scoped capability token for one resource and action, live for 1 to 86400 seconds | Decide whether a tool call may run, which is the ironpost question |
| Release the real value only while the grant stands live for exactly the scope presented | Recover a store whose keychain entry or passphrase is lost |
| Revoke one grant, cut off every grant of one run, and rotate, replace, or retire a credential | Ship a Python binding, which stays absent by design |
| Append an audit entry for every change, and for every refusal met after the store opens, with no value, token, or token hash in it | Take a credential value or a passphrase from a command line argument |

## Related repos

Nightlatch depends on none of these. The [Optional composition](#optional-composition) section shows how a host can combine them.

- [ironpost](https://github.com/david-engelmann/ironpost) decides whether a proposed call may run before nightlatch releases a credential to it.
- [arvin](https://github.com/david-engelmann/arvin) keeps an agent run on a staged cutoff and can trigger a nightlatch cutoff for that run.
- [mayflybox](https://github.com/david-engelmann/mayflybox), the mayfly sandbox, runs one command in a disposable directory with a scrubbed environment.
- [hookdoctor](https://github.com/david-engelmann/hookdoctor) reports which hooks in an agent harness fire, stay silent, or fire without effect.

## Docs

- [Operator Handbook](https://david-engelmann.github.io/nightlatch/) ([docs/README.md](docs/README.md) and [docs/GUIDE.md](docs/GUIDE.md)), the operator and credential custody guide.
- [CONTRACT.md](CONTRACT.md), the obligations the broker meets.
- [examples/README.md](examples/README.md), the Rust quickstart, the Python broker walkthrough, and the redeem wrapper.
- [CHANGELOG.md](CHANGELOG.md), [CONTRIBUTING.md](CONTRIBUTING.md), and [SECURITY.md](SECURITY.md).

## Install

Install the `nightlatch` CLI from Crates.io (or with `cargo-binstall` or the checksum-verifying `install.sh` script), download prebuilt Linux, macOS, and Windows binary archives from [the v0.3.0 GitHub Release](https://github.com/david-engelmann/nightlatch/releases/tag/v0.3.0), or build from a clean checkout.

On Linux, building from source also needs the `libdbus-1` development package, `libdbus-1-dev`, and `pkg-config`, the two the workflow installs before its gate.

```
cargo install nightlatch
cargo binstall nightlatch
curl -fsSL https://raw.githubusercontent.com/david-engelmann/nightlatch/v0.3.0/install.sh | sh
```

From a local checkout, install the binary and generate shell completions (`bash`, `zsh`, `fish`, or `powershell`).

```
git clone https://github.com/david-engelmann/nightlatch.git
cd nightlatch
cargo install --path .
nightlatch completions zsh > ~/.zfunc/_nightlatch
```

## Quickstart

The smallest complete run creates a store on the passphrase route, enrolls one credential, grants a token against one scope, and redeems it. The passphrase travels in an environment variable and never in an argument, and the credential value travels in a file and never in an argument. The values below are synthetic test values, and the store they make is thrown away with the directory.

```
export NIGHTLATCH_PASSPHRASE='SYNTHETIC-TEST-VALUE-passphrase'
echo 'SYNTHETIC-TEST-VALUE-api-key' > api-key.txt
nightlatch --state quickstart.json --route passphrase enroll --name api-key --value-file api-key.txt --scope bucket:read
```

```
{"enrolled":"api-key"}
```

The route is named once, on the act that creates the store. Later acts against the standing store name no route, and naming one beside a store that already stands is refused.

```
nightlatch --state quickstart.json grant --credential api-key --scope bucket:read --ttl 300
```

```
{"expires_at":1794116244,"grant_id":"dac0b16c68979b2bf68b0b283baa7b7e","token":"5aea44dddf7a58eed31a1c0b37b0cf80e9c6ab66179bb4434214fec76784bc1a"}
```

The token prints once, in the grant receipt, and the redeem below carries the token from the receipt above it. Every grant mints a fresh token, so a run of your own prints a different one, and its redeem carries the one its grant printed. Nothing else in nightlatch ever prints it, and the state stores only its hash.

```
nightlatch --state quickstart.json redeem --token 5aea44dddf7a58eed31a1c0b37b0cf80e9c6ab66179bb4434214fec76784bc1a --scope bucket:read
```

```
SYNTHETIC-TEST-VALUE-api-key
```

## Architecture

![nightlatch architecture](docs/assets/architecture.svg)

Every broker mutation acquires `<state>.lock`, enforces Unix `0600` owner-only permissions on standing stores, authenticates the `nightlatch-envelope/1` header as `XChaCha20-Poly1305` additional data under a fresh 24-byte random nonce, zeroizes key material on drop, and publishes by atomic rename.

| Layer | Mechanism | Security guarantee |
| --- | --- | --- |
| Key custody (`keychain` or `passphrase`) | OS Keychain (macOS Keychain, Windows Credential Manager, Linux Secret Service) or `Argon2id` (`64 MiB`, `3` iterations, 16-byte salt) | Bound at store creation with atomic migration via `rekey` and zero silent cross-route fallback |
| Sealed envelope (`nightlatch-envelope/1`) | `XChaCha20-Poly1305` AEAD with header bytes bound as `AAD` and Unix mode `0600` enforcement | Detects ciphertext or header tampering and refuses group-accessible or world-accessible files |
| Capability tokens (`grant` and `redeem`) | 32-byte random token printed once, stored only as `SHA-256`, scoped to `resource` and `action` with `1..86400` second TTL | Raw credentials never appear in broker grant receipts, `status` output, or `audit` records, and `redeem_wrapper.py` injects secrets only into approved child processes |
| Lifecycle revocation (`revoke`, `cutoff`, `rotate`, `replace`, `retire`) | Incarnation-stamped credentials and run-tagged grants | Instant per-grant, per-run, or predecessor revocation with distinct refusal reasons |

## Usage

### Enroll and grant

Every command names the state file first. Enrollment names at least one scope, and a grant may ask only for a scope the credential carries. A grant may also carry a run identifier, which is what a later cutoff ends.

```
nightlatch --state usage.json --route passphrase enroll --name api-key --value-file api-key.txt --scope bucket:read --scope bucket:write
nightlatch --state usage.json grant --credential api-key --scope bucket:read --ttl 600 --run demo-run
```

```
{"enrolled":"api-key"}
{"expires_at":1794116546,"grant_id":"d21c69c6d7acc16aae55a7d7d0b57627","token":"136bc0599d2f0bb079863c5640c10530f14185f786441dd04a9e69a0bc255c65"}
```

### Redeem

Redeem presents the token and one scope, and prints the value alone when the grant stands live and unexpired for exactly that scope. Each redeem in this section carries the token from the grant receipt printed above it. A time to live stands from 1 to 86400 seconds, counted from the grant.

```
nightlatch --state usage.json redeem --token 136bc0599d2f0bb079863c5640c10530f14185f786441dd04a9e69a0bc255c65 --scope bucket:read
```

```
SYNTHETIC-TEST-VALUE-api-key
```

### Refusals

A redeem against any other scope than the granted one is refused, and the refusal prints one line on standard error and exits 1. Nothing is redeemed and no value leaves the store.

```
nightlatch --state usage.json redeem --token 136bc0599d2f0bb079863c5640c10530f14185f786441dd04a9e69a0bc255c65 --scope bucket:write
```

```
error: redeem refused, scope mismatch
```

A grant whose time to live has lapsed is refused the same way. This grant stood for one second.

```
nightlatch --state usage.json grant --credential api-key --scope bucket:read --ttl 1
sleep 2
nightlatch --state usage.json redeem --token e7441d25747a4eed42e1610a50d13ae6e6646b874773587391779a46b9ad7460 --scope bucket:read
```

```
{"expires_at":1794115949,"grant_id":"474a1561a3593b94bf6245ce0c4b02b8","token":"e7441d25747a4eed42e1610a50d13ae6e6646b874773587391779a46b9ad7460"}
error: redeem refused, expired
```

### Cutoff

Cutoff ends every live grant that carries one run identifier, in one act. A grant the cutoff ended refuses redemption as revoked, because the grant no longer stands.

```
nightlatch --state usage.json cutoff --run demo-run
nightlatch --state usage.json redeem --token 136bc0599d2f0bb079863c5640c10530f14185f786441dd04a9e69a0bc255c65 --scope bucket:read
```

```
{"grants_ended":1,"run_id":"demo-run"}
error: redeem refused, revoked
```

### Rotation

Rotation replaces a credential with a successor under a new name in one act, and it ends every grant that stands live against the predecessor. The run below stands on the passphrase route, the only route this box can run, because no platform keychain service answers on it, and in continuous integration a live Secret Service answers only for the armed custody round trip on Linux and for no worked example, and the shapes it prints are the shapes both routes print. It runs on its own store named rotation.json, apart from the usage.json sequence the earlier sections share.

```
export NIGHTLATCH_PASSPHRASE='SYNTHETIC-TEST-VALUE-passphrase'
echo 'SYNTHETIC-TEST-VALUE-cache-key-v1' > cache-key-v1.txt
echo 'SYNTHETIC-TEST-VALUE-cache-key-v2' > cache-key-v2.txt
nightlatch --state rotation.json --route passphrase enroll --name cache-key --value-file cache-key-v1.txt --scope bucket:read --scope bucket:write
```

```
{"enrolled":"cache-key"}
```

A grant against the predecessor redeems the first value.

```
nightlatch --state rotation.json grant --credential cache-key --scope bucket:read --ttl 600 --run rotation-demo
```

```
{"expires_at":1794272744,"grant_id":"3871c1c444150157a2b658bd82ffe6a0","token":"5d2dedd46d4a4cc55a570c855631e939146509bea24c5818ef682fdaf56f6b1c"}
```

```
nightlatch --state rotation.json redeem --token 5d2dedd46d4a4cc55a570c855631e939146509bea24c5818ef682fdaf56f6b1c --scope bucket:read
```

```
SYNTHETIC-TEST-VALUE-cache-key-v1
```

The rotation names the successor and its scopes in the act, with no scope carried over from the predecessor.

```
nightlatch --state rotation.json rotate --name cache-key --new-name cache-key-2026 --value-file cache-key-v2.txt --scope bucket:read --scope bucket:write
```

```
{"grants_ended":1,"rotated":"cache-key","successor":"cache-key-2026"}
```

The grant the rotation ended answers revoked, and its token redeems never again.

```
nightlatch --state rotation.json redeem --token 5d2dedd46d4a4cc55a570c855631e939146509bea24c5818ef682fdaf56f6b1c --scope bucket:read
```

```
error: redeem refused, revoked
```

A grant against the successor redeems the second value.

```
nightlatch --state rotation.json grant --credential cache-key-2026 --scope bucket:read --ttl 600
```

```
{"expires_at":1794272809,"grant_id":"d9debb47692800a97ff2a501eac4a403","token":"2c1fe8e4aa4360c433a9feffa1758f94816cd528e61e311331eec1962ccf21eb"}
```

```
nightlatch --state rotation.json redeem --token 2c1fe8e4aa4360c433a9feffa1758f94816cd528e61e311331eec1962ccf21eb --scope bucket:read
```

```
SYNTHETIC-TEST-VALUE-cache-key-v2
```

The audit read over this store shows the rotation as a linked pair, the enroll of the successor and the retire of the predecessor consecutive at one instant.

```
nightlatch --state rotation.json audit
```

```
{"seq":1,"at":1794272130,"kind":"enroll","credential":"cache-key","resource":null,"action":null,"run_id":null,"outcome":"enrolled"}
{"seq":2,"at":1794272144,"kind":"grant","credential":"cache-key","resource":"bucket","action":"read","run_id":"rotation-demo","outcome":"granted"}
{"seq":3,"at":1794272156,"kind":"redeem","credential":"cache-key","resource":"bucket","action":"read","run_id":"rotation-demo","outcome":"redeemed"}
{"seq":4,"at":1794272169,"kind":"enroll","credential":"cache-key-2026","resource":null,"action":null,"run_id":null,"outcome":"enrolled, rotation of cache-key"}
{"seq":5,"at":1794272169,"kind":"retire","credential":"cache-key","resource":null,"action":null,"run_id":null,"outcome":"retired, rotation to cache-key-2026"}
{"seq":6,"at":1794272191,"kind":"redeem","credential":"cache-key","resource":"bucket","action":"read","run_id":"rotation-demo","outcome":"refused, revoked"}
{"seq":7,"at":1794272209,"kind":"grant","credential":"cache-key-2026","resource":"bucket","action":"read","run_id":null,"outcome":"granted"}
{"seq":8,"at":1794272231,"kind":"redeem","credential":"cache-key-2026","resource":"bucket","action":"read","run_id":null,"outcome":"redeemed"}
```

### Revoke, replace, and retire

Revoke ends one grant by its id, replace stands a new value up under the same name, and retire removes a credential altogether. The run below stands on the passphrase route, and the shapes it prints are the shapes both routes print. It runs on its own store named lifecycle.json, apart from the usage.json sequence the earlier sections share.

```
export NIGHTLATCH_PASSPHRASE='SYNTHETIC-TEST-VALUE-passphrase'
echo 'SYNTHETIC-TEST-VALUE-session-key-v1' > session-key-v1.txt
echo 'SYNTHETIC-TEST-VALUE-session-key-v2' > session-key-v2.txt
nightlatch --state lifecycle.json --route passphrase enroll --name session-key --value-file session-key-v1.txt --scope bucket:read
```

```
{"enrolled":"session-key"}
```

A grant against the credential stands live until an act ends it.

```
nightlatch --state lifecycle.json grant --credential session-key --scope bucket:read --ttl 600
```

```
{"expires_at":1794366844,"grant_id":"46b3f06d72c7424294ddfc408764d3fd","token":"2e04a1e72519d375cb748423d30f44b49548d53ae0536a33840ccaa65d915858"}
```

Revoke ends that one grant by its id, and no other grant is touched.

```
nightlatch --state lifecycle.json revoke --grant 46b3f06d72c7424294ddfc408764d3fd
```

```
{"revoked":"46b3f06d72c7424294ddfc408764d3fd"}
```

A second grant stands live against the first value when replace runs.

```
nightlatch --state lifecycle.json grant --credential session-key --scope bucket:read --ttl 600
```

```
{"expires_at":1794367144,"grant_id":"b2eef33b93a0e306f16eb3aa60e7096d","token":"ef649a2f22fd1dc0304dfa6dc75574dd02314d5cfe635483510a26cf2bf4e04f"}
```

Replace names the new value file and the scopes the new incarnation carries in the act, and it ends every grant that stands live against the old value.

```
nightlatch --state lifecycle.json replace --name session-key --value-file session-key-v2.txt --scope bucket:read
```

```
{"grants_ended":1,"incarnation":2,"replaced":"session-key"}
```

The grant the replace ended answers revoked, and its token redeems never again.

```
nightlatch --state lifecycle.json redeem --token ef649a2f22fd1dc0304dfa6dc75574dd02314d5cfe635483510a26cf2bf4e04f --scope bucket:read
```

```
error: redeem refused, revoked
```

A fresh grant against the same name redeems the new value.

```
nightlatch --state lifecycle.json grant --credential session-key --scope bucket:read --ttl 600
nightlatch --state lifecycle.json redeem --token 3f7ec457822f483f37603c49ec43b7f8d52e536e9a064c2f5eae2d54d6a323fe --scope bucket:read
```

```
{"expires_at":1794367444,"grant_id":"03c52adf66fc1334635a86b37f06b414","token":"3f7ec457822f483f37603c49ec43b7f8d52e536e9a064c2f5eae2d54d6a323fe"}
SYNTHETIC-TEST-VALUE-session-key-v2
```

Retire removes the credential, and it ends the grant that stands live against it.

```
nightlatch --state lifecycle.json retire --name session-key
```

```
{"grants_ended":1,"retired":"session-key"}
```

A later grant against the retired name draws the unknown credential refusal, because no credential by that name stands.

```
nightlatch --state lifecycle.json grant --credential session-key --scope bucket:read --ttl 600
```

```
error: grant refused, no credential named session-key stands
```

### Audit

The audit read prints one record per act in order, and the sequence runs gapless from one. Every act stands in the log with its outcome, grants and redemptions and refusals alike, and no record carries a value, a token, or a token hash.

```
nightlatch --state usage.json audit
```

```
{"seq":1,"at":1794115946,"kind":"enroll","credential":"api-key","resource":null,"action":null,"run_id":null,"outcome":"enrolled"}
{"seq":2,"at":1794115946,"kind":"grant","credential":"api-key","resource":"bucket","action":"read","run_id":"demo-run","outcome":"granted"}
{"seq":3,"at":1794115947,"kind":"redeem","credential":"api-key","resource":"bucket","action":"read","run_id":"demo-run","outcome":"redeemed"}
{"seq":4,"at":1794115948,"kind":"redeem","credential":"api-key","resource":"bucket","action":"write","run_id":"demo-run","outcome":"refused, scope mismatch"}
{"seq":5,"at":1794115948,"kind":"grant","credential":"api-key","resource":"bucket","action":"read","run_id":null,"outcome":"granted"}
{"seq":6,"at":1794115952,"kind":"redeem","credential":"api-key","resource":"bucket","action":"read","run_id":null,"outcome":"refused, expired"}
{"seq":7,"at":1794115952,"kind":"cutoff","credential":null,"resource":null,"action":null,"run_id":"demo-run","outcome":"cut off, 1 ended"}
{"seq":8,"at":1794115953,"kind":"redeem","credential":"api-key","resource":"bucket","action":"read","run_id":"demo-run","outcome":"refused, revoked"}
```

### Status, rekey, and the redeem wrapper

The `status` command prints a non-secret JSON summary of the store's custody route, store identifier, enrolled credentials, standing and ended grants, and audit entry count without touching the sealed file on disk or exposing any secret value, token, or token hash. The `rekey` command atomically rotates a store across passphrases or between `keychain` and `passphrase` routes using `NIGHTLATCH_NEW_PASSPHRASE` when targeting `passphrase`, and `examples/redeem_wrapper.py` redeems a grant token and injects the secret into one child command's environment variable while stripping `NIGHTLATCH_TOKEN`, `NIGHTLATCH_PASSPHRASE`, and `NIGHTLATCH_NEW_PASSPHRASE`.

```
nightlatch --state usage.json status
NIGHTLATCH_NEW_PASSPHRASE='SYNTHETIC-TEST-VALUE-next-pass' nightlatch --state usage.json rekey --to-route passphrase
NIGHTLATCH_PASSPHRASE='SYNTHETIC-TEST-VALUE-next-pass' NIGHTLATCH_TOKEN="$TOKEN" python3 examples/redeem_wrapper.py --state usage.json --scope bucket:read --env-var API_KEY -- /bin/sh -c 'test -n "$API_KEY"'
```

### Optional composition

![nightlatch safety stack](docs/assets/safety-stack.svg)

Nightlatch is completely standalone and depends on zero sibling packages. In hosts that combine multiple tools, `ironpost` gates whether a proposed call may run, `nightlatch` mints a short-lived scoped grant tagged with `--run RUN_ID` and injects it into an approved tool process via `examples/redeem_wrapper.py`, `arvin` tracks run health and triggers `nightlatch --state vault.json cutoff --run RUN_ID` on escalation, and `mayflybox` isolates the child command with `--allow-env`.

## Guides and examples

Read [docs/GUIDE.md](docs/GUIDE.md) for the operator and credential custody guide covering keychain versus Argon2id passphrase custody, `XChaCha20-Poly1305` envelope sealing, scope and TTL design, zero-leak secret injection through [examples/redeem_wrapper.py](examples/redeem_wrapper.py), rotation, atomic rekey, and emergency run cutoff, and see [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md) for contributor gates and vulnerability reporting. From a local checkout, browse [examples/README.md](examples/README.md) and run the self-contained Rust and Python quickstarters in [examples/quickstart.rs](examples/quickstart.rs) and [examples/broker_walkthrough.py](examples/broker_walkthrough.py).

```
cargo build --bin nightlatch
cargo run --example quickstart
python3 examples/broker_walkthrough.py
```

## Status

The broker works end to end through the command line and the library against one state file. Enrollment, grant, redeem, revoke, cutoff, retire, rotation, replacement, non-secret status, store rekey, and the audit read all stand landed and tested. The state file holds the nightlatch-state/1 document inside a nightlatch-envelope/1 envelope, sealed with XChaCha20-Poly1305 under a fresh random 24 byte nonce per write, with the header bytes authenticated as written. The unlock key stands in the operating system keychain on macOS, in the Windows credential store, and in Linux Secret Service. Where no keychain service answers, the passphrase route is the fallback, its key derived from a per-session passphrase with Argon2id and never stored. On Unix the state file is owner only, and the broker refuses to operate on it when its mode grants anyone else access, and on Windows its access stands governed by the discretionary access control list inherited from the directory that holds it.

What does not stand proven. The keychain route is verified against a live Secret Service in continuous integration on Linux, and at the custody seam and against platform probes on macOS and Windows, where no live keychain service runs in continuous integration. That residue stands named in the contract as DK-24. A store whose key is lost does not open, and nightlatch offers no recovery for a lost keychain entry or a forgotten passphrase.

What is not built. Nightlatch has no daemon, no network service, and no Python binding, and the binding absence is by design. Nothing watches the state file, and a grant is judged at the instant a redeem presents it, so expiry needs no timer.

The contract lives in CONTRACT.md, where obligations DK-1 to DK-32 state the broker semantics, the limits, the custody, envelope, status, rekey, and release packaging rules, the operator guide, runnable quickstarters, and verified install paths, the visual SVG assets, README and guide architecture sections, contributor documentation, issue templates, and module obligation bounds, and the v0.3.0 version parity, workspace scanner isolation, shell completions, checksum installer, adaptive SVGs, and mdBook operator handbook.

The remote seed was verified on 2026-11-02 against the staged seed and its commit is 08a05b881350c6ca5eb8a42af28d25f194c6d039, a parentless commit holding exactly README.md and LICENSE and .gitignore.

## License

MIT. See [LICENSE](LICENSE).
