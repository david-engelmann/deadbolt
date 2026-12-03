# Architecture and Guarantees

## Envelope encryption and custody seam

Every standing store is sealed inside a `nightlatch-envelope/1` JSON envelope encrypted with `XChaCha20-Poly1305` under a fresh 24-byte OS CSPRNG nonce on every write. The serialized `header` bytes (`payload`, `route`, `store_id`, and optional `kdf` parameters) are bound as AEAD additional authenticated data (`AAD`) so tampering with route or KDF metadata fails authentication immediately.

- **Unix `0600` mode check** refuses to open or mutate any store file whose permissions grant group or world access.
- **Zeroization on drop** wraps store keys, derived keys, passphrases, and plaintext buffers in `Zeroizing<T>` and skips shipping any Python C-extension so secret bytes never linger in an interpreter heap.
- **Route-bound key custody** binds each store at creation to either OS Keychain service `"nightlatch"` or `Argon2id` passphrase derivation via `NIGHTLATCH_PASSPHRASE` and `NIGHTLATCH_NEW_PASSPHRASE`, with atomic migration via `rekey` and zero silent cross-route fallback.
