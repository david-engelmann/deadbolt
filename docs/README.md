# Nightlatch Documentation Index

This directory holds the operator and credential custody guide and adaptive SVG visual diagrams for `nightlatch`.

## Documents and references

- [GUIDE.md](GUIDE.md), the single-page operator and custody guide covering `XChaCha20-Poly1305` envelope sealing, OS Keychain versus `Argon2id` passphrase custody, scoped TTL tokens, zero-leak child injection, rotation, rekey, and emergency run cutoff.
- [Operator Handbook](../book/src/SUMMARY.md), the multi-chapter `mdBook` manual published at [david-engelmann.github.io/nightlatch](https://david-engelmann.github.io/nightlatch/).
- [CONTRACT.md](../CONTRACT.md), the complete obligation specification from `DK-1` through `DK-32`.
- [examples/README.md](../examples/README.md), runnable Rust and Python walkthroughs and the zero-leak `redeem_wrapper.py` helper.

## Visual assets

- [assets/hero.svg](assets/hero.svg), adaptive light and dark overview card (with explicit [assets/hero-dark.svg](assets/hero-dark.svg) and [assets/hero-light.svg](assets/hero-light.svg) variants).
- [assets/architecture.svg](assets/architecture.svg), adaptive custody seam, authenticated envelope, and grant lifecycle diagram.
- [assets/safety-stack.svg](assets/safety-stack.svg), adaptive four-tool composition diagram alongside `arvin`, `ironpost`, and `mayflybox`.
- [assets/social-card.svg](assets/social-card.svg) and [assets/social-card.png](assets/social-card.png), `1280x640` social preview card.
