# Security Model and Verification

## Release archive verification

```sh
curl -fsSLO https://github.com/david-engelmann/nightlatch/releases/download/v0.3.0/nightlatch-v0.3.0-x86_64-unknown-linux-gnu.tar.gz
curl -fsSLO https://github.com/david-engelmann/nightlatch/releases/download/v0.3.0/SHA256SUMS.txt
sha256sum -c --ignore-missing SHA256SUMS.txt
```

## Custody and recovery notes

- Passphrases and credential values are never accepted as CLI flags so process tables (`ps`) and shell argument logs cannot capture them.
- Nightlatch intentionally provides zero backdoor recovery if an OS Keychain entry is deleted or a passphrase is forgotten.
- Report suspected vulnerabilities privately through [GitHub Security Advisories](https://github.com/david-engelmann/nightlatch/security/advisories/new).
