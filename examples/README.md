# Nightlatch Examples

Every walkthrough in this directory uses synthetic test credentials inside a temporary directory cleaned up on exit and never prints any secret value or raw capability token.

## 1. Rust library quickstart (`quickstart.rs`)

Creates a sealed `nightlatch-envelope/1` vault on the `Argon2id` passphrase route, enrolls a synthetic credential, inspects non-secret `status`, mints and redeems a run-tagged capability grant, verifies scope-mismatch refusal, cuts off the run, and atomically rekeys the store onto a new passphrase.

```sh
cargo run -q --example quickstart
```

```text
1. enrolled storage-api on passphrase route
2. status verified route=passphrase credentials=1
3. redeemed grant id=97dc5e9a19f93398dcbda181fc960cd2 without printing secret
4. scope mismatch refused cleanly
5. demo-run cut off (grants_ended=1)
6. store rekeyed and 7 audit entries verified
```

## 2. Python CLI broker walkthrough (`broker_walkthrough.py`)

Drives the `nightlatch` CLI end to end, including zero-leak child environment injection through `redeem_wrapper.py`, scope refusal, `cutoff --run`, `rekey`, and `audit` verification.

```sh
cargo build -q --bin nightlatch
python3 examples/broker_walkthrough.py
```

```text
1. enrolled storage-api
2. status route= passphrase credentials= 1
3. minted grant_id= 41d8c2a50f9b1177e0239a4b81cc0912
4. redeem_wrapper verified child secret injection and env scrubbing
5. scope mismatch refused cleanly
6. cutoff ended 1 grant and revoked subsequent redemption
7. rekeyed store and verified 7 non-secret audit records
```

## 3. Zero-leak child secret injector (`redeem_wrapper.py`)

Redeems a `NIGHTLATCH_TOKEN` (or `--token`) against one `--scope`, strips `NIGHTLATCH_TOKEN`, `NIGHTLATCH_PASSPHRASE`, and `NIGHTLATCH_NEW_PASSPHRASE` from the child environment, injects the secret under `--env-var`, and executes the approved child command.

```sh
NIGHTLATCH_PASSPHRASE='SYNTHETIC-TEST-VALUE-passphrase' \
NIGHTLATCH_TOKEN="$GRANT_TOKEN" \
  python3 examples/redeem_wrapper.py \
  --state vault.json \
  --scope artifacts:read \
  --env-var STORAGE_TOKEN \
  -- /bin/sh -c 'test -n "$STORAGE_TOKEN"'
```
