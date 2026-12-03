# Examples

Run each command from the repository root. The crate and binary are named deadbolt on this base. On Linux the build needs `libdbus-1-dev` and `pkg-config`.

| File | What it shows | Run it |
| --- | --- | --- |
| [quickstart.rs](quickstart.rs) | The whole broker cycle in a temporary directory | `cargo run -q --example quickstart` |
| [broker_walkthrough.py](broker_walkthrough.py) | The same cycle through the command line, with the redeem wrapper | `cargo build --bin deadbolt && python3 examples/broker_walkthrough.py` |
| [redeem_wrapper.py](redeem_wrapper.py) | Redeem a token into one child command, never printing the value | `python3 examples/redeem_wrapper.py --help` |

## Captured output

The Rust quickstart prints these lines. The grant id is fresh on every run, so yours differs.

```
1. enrolled storage-api on passphrase route
2. status verified route=passphrase credentials=1
3. redeemed grant id=97dc5e9a19f93398dcbda181fc960cd2 without printing secret
4. scope mismatch refused cleanly
5. demo-run cut off (grants_ended=1)
6. store rekeyed and 7 audit entries verified
```

The Python walkthrough prints these lines, again with a fresh grant id.

```
1. enrolled storage-api
2. status route= passphrase credentials= 1
3. minted grant_id= 18a8412afede390eb07d16fa0101ec87
4. redeem_wrapper verified child secret injection and env scrubbing
5. scope mismatch refused cleanly
6. cutoff ended 1 grant and revoked subsequent redemption
7. rekeyed store and verified 7 non-secret audit records
```

Both runs use synthetic values in a temporary directory they remove on exit, and neither prints a secret or a token.
