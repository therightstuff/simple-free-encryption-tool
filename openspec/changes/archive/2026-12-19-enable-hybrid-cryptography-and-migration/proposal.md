## Why

People using 5.0.1 need to exchange messages with older clients while they adopt elliptic curves and post-quantum protection. They need to know what each recipient can read and which copies remain exposed during migration.

## What Changes

- Target 5.1.0 as an additive minor release. Keep existing calls, key formats, ciphertexts and signatures usable. Warn on RSA below 3072 bits and advise upgrading 3072 to 4096 or hybrid encryption. Defer blocking.
- Make classical, post-quantum and combined operations lasting peers in the Node and browser APIs. Recommend hybrid encryption for new public-key recipients. Expose shared immutable suite constants while preserving every serialized identifier and existing string input.
- Add local inspection, delivery planning, verified record migration and key rewrapping with explicit legacy support.
- Teach through GitHub Markdown, runnable examples and a local interactive demo. Explain both independent and combined algorithms.

## Capabilities

### New Capabilities

- `recipient-cryptography` covers native providers, optional fallback, key formats, encryption, agreement and signatures.
- `crypto-transition` covers RSA advisories, recipient policies and migration.

### Modified Capabilities

- `developer-guidance` adds progressive learning and migration guides.
- `encryption-demo-interface` adds interactive public-key experiments with editable inputs, stable feedback, links to migration guidance and per-tab section preferences.
- `crypto-verification` adds browser discovery, coverage, provider, format, migration and published example checks.

## Impact

Extend index.js and src/windowSfet.js together, RSA handling, shared source, optional dependency packaging, browser builds, tests, README, docs and dist/index.html. Preserve the AES sealed format, existing package entry points and offline operation. No hosted directory, remote key custody, automatic data rewrite or external service is required.
