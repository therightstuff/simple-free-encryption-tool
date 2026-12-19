# Changelog

## [Unreleased]

### Added for 5.1.0

- Encrypt recipient messages with elliptic curves, ML-KEM-768 or experimental hybrid X-Wing draft 10. Sign with Ed25519, ECDSA, ML-DSA-65 or both Ed25519 and ML-DSA-65. See [provider setup](docs/providers.md) for native support and the optional Noble companion.
- Inspect RSA keys, plan mixed delivery, verify migrated records and rewrap AES keys. Existing RSA operations warn below 4096 bits without a new minimum. See [migration](docs/migration/index.md).
- Learn with the [quick start](docs/quick-start.md), [algorithm guides](docs/algorithms/index.md) and the [interactive demo](docs/development.md#run-the-demo-locally). The new recipient and dual signature formats are experimental.

### Changed

- AES now provides authenticated sealed messages with generated AES-256-GCM keys, explicit export controls, and interoperable sealed-message field extraction.
- Classic AES requires explicit CBC encryption IVs, generates full-width IVs and nonces, and retains documented legacy-decryption compatibility.
- Documentation and CI now cover browser interoperability, key handling, classic formats, and private security reporting.
- The browser demo defaults to X-Wing, supports editable keys and nonces, and keeps feedback beside stationary controls. MD5 starts collapsed. Only section visibility is saved in session storage.
- Run the demo with `npm run demo`. Browser checks discover installed Chromium browsers including Brave unless you set `CHROME_BIN`.
- Users can copy individual values and download RSA public and private keys separately as PEM files. The demo processes values locally and keeps them in memory.
