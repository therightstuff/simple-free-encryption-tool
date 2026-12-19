## ADDED Requirements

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
