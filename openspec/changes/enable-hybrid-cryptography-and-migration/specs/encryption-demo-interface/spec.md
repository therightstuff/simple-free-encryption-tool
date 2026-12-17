## ADDED Requirements

### Requirement: Local learning tools

The demo SHALL preserve initial AES-GCM and existing tools, add 3072 and recommend 4096 as the initial RSA selection, and show contextual guides, provider status and local key inspection.

#### Scenario: Learning by comparison

- **WHEN** a visitor uses curve, PQ and hybrid tools
- **THEN** they can perform agreement or encryption and signing as applicable, compare encoded sizes and local timings and see provider limitations

#### Scenario: Missing capability

- **WHEN** a provider is absent
- **THEN** the affected control explains setup and other tools remain usable

### Requirement: Disposable migration exercise

The demo SHALL support keyboard-accessible mixed-recipient planning and verified migration using disposable local data without persistence or transmission.

#### Scenario: Migration walkthrough

- **WHEN** a visitor migrates a sample with an older recipient
- **THEN** the demo shows original recovery, verified replacement, remaining exposure and reset controls
