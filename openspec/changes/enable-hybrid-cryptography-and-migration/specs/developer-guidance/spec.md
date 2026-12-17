## ADDED Requirements

### Requirement: Linked learning path

The README and demo SHALL link directly to the same public GitHub Markdown quick start, brief introduction, algorithm guides and migration material. Preserve current badges, examples, preview and existing guide anchors.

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
