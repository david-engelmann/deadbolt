# Design write-up

This page explains what nightlatch does, why a credential broker matters now, how it works, and which numbers were measured by running commands. The crate, the binary, and the on disk formats are named deadbolt on this base, so every command below says deadbolt.

## What it is

Nightlatch is a local secrets broker for agents. An operator enrolls a credential once, naming the scopes it may be granted for and reading the value from a file. A tool asks for a grant against one enrolled scope and receives a capability token that expires. The tool presents the token to redeem the real value, and only while the grant stands live for exactly the scope it names. The agent process can hold the token, and the token is worth nothing outside its scope and its lifetime.

## Why it matters now

An agent that needs an API key usually gets the key itself, in its environment or in a file it can read. Anything the agent prints, logs, or sends can then carry the key out. A broker moves the real value out of the agent's reach. The agent holds a short lived token for one scope, and the value reaches only the child process the operator approved.

## How it works

### Enroll, grant, redeem

The state lives in one file. The state document sits inside an encrypted envelope sealed with XChaCha20-Poly1305 under a key the operating system keychain holds, or under a key derived from a passphrase with Argon2id on a machine with no keychain service. The state keeps only the SHA-256 hash of each token, and the token prints once, in the grant receipt.

### Every refusal names its reason

With a live grant on `bucket:read`, these two redeems were run and both exited 1.

```
deadbolt --state s.json redeem --token <token> --scope bucket:write
deadbolt --state s.json redeem --token 00 --scope bucket:read
```

```
error: redeem refused, scope mismatch
error: redeem refused, unknown token
```

After `deadbolt --state s.json revoke --grant <grant id>`, redeeming the same token answers `error: redeem refused, revoked`, also with exit 1.

### Nothing secret in the record

The audit read prints one JSON line per change and per refusal. In the run above it printed four entries, enroll, grant, and the two refusals, and none of them carries a value, a token, or a token hash. The status command prints the credentials, the scopes, and the grant windows, and no value.

### The redeem wrapper

`examples/redeem_wrapper.py` redeems a token and injects the value into one child command under an environment variable name the operator picks. It strips the token and passphrase variables from the child environment and never prints the value.

## Measured results

These numbers come from one run on one machine, an Apple M3 Max on macOS, Rust 1.100.0 stable, using the passphrase route. They are not a benchmark. The project's CI pins a different toolchain, so test counts on CI can differ in detail.

| What was measured | Command | Result |
| --- | --- | --- |
| The store file mode after enroll | `ls -l s.json` | `-rw-------` |
| Occurrences of the plaintext credential value in the store file | `grep -c 'SYNTHETIC-TEST-VALUE-api-key' s.json` | 0 |
| Time for 50 sequential grant then redeem pairs on the passphrase route, each command deriving the key with Argon2id | `time` around a shell loop of `grant` and `redeem` | 62.56 s total, about 1.25 s per pair |
| Tests passing across the workspace | `cargo test --workspace` | 219 passed, 0 failed |

The per command cost comes mostly from the memory hard key derivation on the passphrase route, which is deliberate, and a store on the keychain route does not pay it. This run did not measure the keychain route.

To reproduce the first two rows, run the Quickstart in the [README](../README.md#quickstart) and then the two commands above in the same directory. The timing loop needs a `DEADBOLT_PASSPHRASE` set, a store with one enrolled credential, and a way to read the token from each grant receipt.

## What it does not do

Nightlatch runs no daemon or network service, cannot recover a store whose keychain entry or passphrase is lost, takes no credential or passphrase from a command line argument, and ships no Python binding. See the scope table in the [README](../README.md#scope-and-boundaries) and [GUIDE.md](GUIDE.md) for custody, rotation, and cutoff.
