# crypto-verification Specification

## Purpose
Define known-answer and cross-runtime verification for the cryptographic interfaces.
## Requirements
### Requirement: Independent known answers

The AES-GCM tests SHALL verify the published OpenSSL AES-256-GCM empty and single-block zero plaintext fixtures using exact ciphertext and tag bytes in both directions.

#### Scenario: Known answer changes

- **WHEN** encryption produces a different tag or decryption mishandles an expected fixture
- **THEN** the corresponding test fails

### Requirement: Cross-runtime checks

Pull-request CI SHALL build the bundle and run a real Chromium-based browser against the Node package for sealed messages, classic CBC and classic GCM.

#### Scenario: Interoperability

- **WHEN** the check runs against the rebuilt browser bundle
- **THEN** each runtime decrypts output from the other and the browser's extracted sealed fields match the stored payload

#### Scenario: Node library interoperability

- **WHEN** tests supply extracted fields to native Node crypto with the documented additional data
- **THEN** authenticated decryption succeeds for empty and nonempty text

### Requirement: Release interoperability

CI SHALL retain existing checks and exercise new formats, providers and migration across Node and a real browser in both directions.

#### Scenario: Provider independence

- **WHEN** the suite runs
- **THEN** published vectors, cross-provider key imports, positive and negative operations and legacy fixtures are checked including missing native support

#### Scenario: Published onboarding

- **WHEN** the packed release and rebuilt browser files are tested
- **THEN** documented examples work with declared dependencies, guide links resolve and default loading works without optional peers

#### Scenario: Detect identifier drift

- **WHEN** a shared suite constant changes its serialized spelling, including the draft 10 X-Wing value
- **THEN** an independent compatibility assertion SHALL fail even if all current producers and consumers agree on the changed value

### Requirement: Local verification and browser discovery

The verification command SHALL run lint, unit coverage, browser builds, packed release checks and real browser interoperability. It SHALL exercise mixed-reader migration independently of the demo UI.

#### Scenario: Measure coverage

- **WHEN** unit tests finish
- **THEN** the report SHALL include statement, branch, function and line coverage for the configured modules, with regression tests for error and fallback paths

#### Scenario: Discover a browser

- **WHEN** CHROME_BIN is unset and the browser check starts
- **THEN** it SHALL try Chrome, Brave, Edge, Chromium, Vivaldi, Arc on macOS and existing Playwright Chromium in order, continuing past unavailable or unlaunchable candidates and reporting the selected executable and version

#### Scenario: Respect explicit selection

- **WHEN** CHROME_BIN names an executable
- **THEN** the check SHALL use only that executable and report failure if it cannot launch

#### Scenario: No browser launches

- **WHEN** automatic discovery exhausts its candidates
- **THEN** the command SHALL fail with setup guidance and SHALL NOT skip interoperability checks silently

