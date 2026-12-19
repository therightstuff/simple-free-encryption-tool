# crypto-transition Specification

## Purpose
TBD - created by archiving change enable-hybrid-cryptography-and-migration. Update Purpose after archive.
## Requirements
### Requirement: Advisory RSA policy

The package SHALL inspect actual RSA modulus size and warn on generation, encryption, decryption, signing and verification without changing supported calls, outcomes or key encodings.

#### Scenario: Below preferred sizes

- **WHEN** a supported key measures below 2048, 2048–3071 or 3072–4095 bits
- **THEN** the matching legacy, discouraged or upgrade warning appears once per operation and band without secrets and recommends RSA-4096 or hybrid

#### Scenario: Preferred classical size

- **WHEN** a 4096-bit or larger key is inspected
- **THEN** no size warning appears and inspection still identifies classical exposure

### Requirement: Mixed recipient planning

The planner SHALL report readiness, eligible formats, remaining legacy counts and exposure from trusted capabilities and saved minimums without writing data.

#### Scenario: Mixed population

- **WHEN** a hybrid peer and explicitly allowed RSA-only peer receive the same text
- **THEN** each gets its own readable format and the plan flags classical exposure

#### Scenario: Downgrade

- **WHEN** an established hybrid recipient loses advertised hybrid support or a delivery fails
- **THEN** the route is blocked with a reason and never retried as classical

### Requirement: Verified migration

The toolkit SHALL support non-destructive re-encryption of RSA text, classic AES, sealed and recipient records and rewrapping recoverable AES keys.

#### Scenario: Successful migration

- **WHEN** target recovery matches original data or the recovered key opens the authenticated sample
- **THEN** a verified candidate is returned and the original remains readable

#### Scenario: Unsafe migration

- **WHEN** CBC lacks independent integrity evidence, recovery fails or the key cannot be exported for rewrapping
- **THEN** the operation returns no verified replacement and preserves the source

