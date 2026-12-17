## ADDED Requirements

### Requirement: Release interoperability

CI SHALL retain existing checks and exercise new formats, providers and migration across Node and a real browser in both directions.

#### Scenario: Provider independence

- **WHEN** the suite runs
- **THEN** published vectors, cross-provider key imports, positive and negative operations and legacy fixtures are checked including missing native support

#### Scenario: Published onboarding

- **WHEN** the packed release and rebuilt browser files are tested
- **THEN** documented examples work with declared dependencies, guide links resolve and default loading works without optional peers
