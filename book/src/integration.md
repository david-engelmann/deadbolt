# Shell Completions and Defense-in-Depth Integration

## Installing shell completions

```sh
nightlatch completions bash > ~/.local/share/bash-completion/completions/nightlatch
nightlatch completions zsh > ~/.zfunc/_nightlatch
nightlatch completions fish > ~/.config/fish/completions/nightlatch.fish
nightlatch completions powershell > nightlatch.ps1
```

## Injecting scoped secrets into `mayflybox` after `ironpost` approval

Pair `examples/redeem_wrapper.py` with `mayflybox run --allow-env` so the redeemed secret enters only the single approved sandboxed command while `NIGHTLATCH_*` variables are scrubbed automatically.

```sh
NIGHTLATCH_PASSPHRASE='SYNTHETIC-TEST-VALUE-passphrase' \
NIGHTLATCH_TOKEN="$GRANT_TOKEN" \
  python3 examples/redeem_wrapper.py \
  --state vault.json \
  --scope artifacts:read \
  --env-var STORAGE_TOKEN \
  -- mayflybox run --root /tmp/mayfly-runs --allow-env STORAGE_TOKEN --allow-env PATH -- /usr/bin/env
```
