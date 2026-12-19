# recipient-cryptography Specification

## Purpose
TBD - created by archiving change enable-hybrid-cryptography-and-migration. Update Purpose after archive.
## Requirements
### Requirement: Native-first clients

Both entry points SHALL expose the same async client operations and per-operation capability reports. The default installation SHALL work without the optional provider.

#### Scenario: Explicit local provider

- **WHEN** native ML-KEM works and Noble is registered
- **THEN** native ML-KEM remains selected and the plugin supplies missing X-Wing

#### Scenario: Unavailable suite

- **WHEN** no provider implements the requested suite
- **THEN** only that operation fails with ERR_UNSUPPORTED_SUITE and no algorithm substitution or download occurs

### Requirement: Purpose-bound keys

The client SHALL generate and import purpose-bound keys, require explicit permission for private export and support X25519 and P-256/P-384 ECDH plus ML-KEM-768 shared secret establishment.

#### Scenario: Portable agreement

- **WHEN** two peers derive with matching context or encapsulate and decapsulate across runtimes
- **THEN** they recover matching secret material

#### Scenario: Key misuse

- **WHEN** a signing key is supplied for agreement or private export was disabled
- **THEN** the invalid operation fails without disclosing secret bytes

### Requirement: Recipient encryption

The client SHALL support X-Wing draft 10, ML-KEM-768, X25519 and P-256/P-384 recipient encryption with fresh encapsulation or ephemeral keys and authenticated versioned AES-256-GCM payloads.

#### Scenario: Repeated sends

- **WHEN** the same recipient receives identical text twice
- **THEN** both distinct records open with the intended key

#### Scenario: Invalid record

- **WHEN** a header, ciphertext or tag changes, a wrong key is supplied or an unknown revision arrives
- **THEN** no plaintext or fallback attempt results

### Requirement: Independent and dual signatures

The client SHALL sign and verify with Ed25519, ECDSA P-256/P-384, ML-DSA-65 and paired Ed25519 plus ML-DSA-65.

#### Scenario: Strict dual verification

- **WHEN** either component is missing, invalid or bound to another key pair
- **THEN** dual verification never succeeds even if a standalone signature verifies

#### Scenario: Interchange

- **WHEN** a valid standalone signature and matching trusted public key cross runtimes
- **THEN** the original message verifies and edited text fails

### Requirement: Stable suite identifiers

The Node package, browser global and clients created from either SHALL expose the same immutable string constants under `suites` for every supported recipient, agreement and signature suite. `suites.XWING_10` SHALL equal the exact string `xwing10`. Provider registration, capability reports, key handling, recipient envelopes and migration SHALL use one shared definition per identifier.

#### Scenario: Use a named suite across runtimes

- **WHEN** a client with X-Wing support generates a key using `suites.XWING_10` and sends a message to the other runtime
- **THEN** the capability report, key record and envelope use the original draft 10 identifier and the other runtime can open the message

#### Scenario: Existing callers and records

- **WHEN** a caller supplies the previously supported string directly or imports an existing record
- **THEN** the same suite is selected without rewriting saved values, including migration minimums

#### Scenario: Attempted reassignment or unavailable provider

- **WHEN** a caller attempts to change the X-Wing constant or the provider is absent
- **THEN** the identifier stays unchanged and a missing provider still blocks hybrid delivery without a classical retry

