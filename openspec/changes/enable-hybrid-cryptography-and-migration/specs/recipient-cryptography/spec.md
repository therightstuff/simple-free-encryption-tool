## ADDED Requirements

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
