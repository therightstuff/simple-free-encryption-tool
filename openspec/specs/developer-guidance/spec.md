# developer-guidance Specification

## Purpose
Define documentation and reporting expectations for package users and maintainers.
## Requirements
### Requirement: Release-matched onboarding

The npm README SHALL explain local Node and browser use, preserve existing badges and images unless removal is explicitly authorized, link the GitHub HTML preview and direct readers to release-matched examples in the quick start.

#### Scenario: New developer

- **WHEN** a reader follows the Node or browser example in the quick start
- **THEN** they can generate a key, seal text and open it with the same key without installing an optional provider

#### Scenario: Learning the concepts

- **WHEN** a reader consults Cryptography 101
- **THEN** they find shared keys, nonce uniqueness, authentication, RSA shared-secret transport, curves, post-quantum and hybrid encryption, signature verification, checksums and migration risks explained in everyday language

#### Scenario: Find runnable examples

- **WHEN** a reader scans the README
- **THEN** the README SHALL keep runnable code in the linked Markdown guides and give each link a distinct purpose

### Requirement: Key handling and interoperability reference

Public guides SHALL cover key persistence, explicit export and import, recovery limits, length visibility, replay and per-key rotation guidance, classic method signatures and field encodings, and sealed-field extraction with an independent decryption example.

#### Scenario: Integration

- **WHEN** a developer needs to match an external cipher
- **THEN** the reference specifies the key, IV, padding, tag and additional-data conventions for their format

#### Scenario: Restart

- **WHEN** a developer plans to store sealed records
- **THEN** the guide explains why they need durable access to the original key and how browser and server storage differ

### Requirement: Reporting and handover

Public documentation SHALL direct private reports to security@industrialcuriosity.com, identify MD5 as legacy, and keep the local repository-transfer handover outside version control and public onboarding.

#### Scenario: Report a vulnerability

- **WHEN** a reader follows the README security link
- **THEN** the policy explains where to report privately using synthetic examples

#### Scenario: Maintainer handover

- **WHEN** a maintainer keeps the transfer guide under the root `.docs/` directory
- **THEN** Git ignores the guide and the public README does not link it

### Requirement: Linked learning path

The README and demo SHALL list guides vertically with a short description of each destination. Markdown links within the current project SHALL be relative. The standalone demo SHALL link to GitHub. Preserve badges and the hosted preview.

#### Scenario: Choosing a learning path

- **WHEN** a visitor opens the README
- **THEN** the overview names supported encryption families, Cryptography 101 incorporates the introduction and explains the available methods, and the quick start contains the runnable examples

#### Scenario: First use

- **WHEN** a beginner follows the quick start in either runtime
- **THEN** they complete a shared AES and a hybrid round trip and learn which values to save and keep secret

#### Scenario: Deeper study

- **WHEN** a user compares algorithms
- **THEN** guides explain AES modes, RSA, curves, ML-KEM, ML-DSA, hybrid protection, signatures and hashes with examples, format details, limitations and primary sources

### Requirement: Transition reference

The guides SHALL document provider installation, warning bands, strength comparisons, key trust, rollover, coexistence and recovery.

#### Scenario: Older readers

- **WHEN** an operator follows the migration example
- **THEN** they can preserve an old reader, verify a new record and roll back writers while retaining upgraded readers

#### Scenario: Copy a suite selection from a guide

- **WHEN** a reader uses a runnable suite example in Node or the browser
- **THEN** the example SHALL select suites through the exported constants, including computed recipient map keys, while format descriptions retain the exact serialized strings

### Requirement: Local demo command

The development guide SHALL document how to start, stop and rebuild the local demo and select a browser for verification.

#### Scenario: Run the standalone demo locally

- **WHEN** a developer with installed dependencies runs `npm run demo`
- **THEN** the server SHALL serve only the checked-in dist directory at http://127.0.0.1:8000/ without requiring another install or a build

