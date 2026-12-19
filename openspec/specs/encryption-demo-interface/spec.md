# encryption-demo-interface Specification

## Purpose

Define how users perform local cryptographic operations, identify invalid inputs, and receive feedback in the browser demo.
## Requirements
### Requirement: Modern responsive tool presentation
The browser demo SHALL present public-key operations, AES, SHA-256 and legacy MD5 as visually distinct, responsive tool sections with a consistent modern form layout at narrow and wide viewport sizes.

#### Scenario: Visitor views the page
- **WHEN** a visitor opens the demo
- **THEN** the page SHALL show a clear explanation that cryptographic processing happens in the browser and SHALL present the available tools without requiring horizontal scrolling at a narrow viewport

#### Scenario: Identify the publisher

- **WHEN** the demo loads at narrow or wide widths, including offline
- **THEN** the header SHALL show the Industrial Curiosity logo to the left of the small lowercase text “industrial curiosity” immediately below “Simple Free Encryption Tool”
- **AND** the logo and name SHALL form one keyboard-accessible link to https://industrialcuriosity.com/ with no external image request

#### Scenario: Visitor scans the available tools
- **WHEN** a visitor opens the demo with no saved preferences
- **THEN** public-key tools, AES and SHA-256 SHALL be expanded, legacy MD5 and nested sizes and timings SHALL be collapsed, and each summary SHALL identify its capability

#### Scenario: Restore independent section choices

- **WHEN** the visitor expands or collapses sections with the pointer or keyboard and refreshes the same tab
- **THEN** each section SHALL restore its own most recent state from sessionStorage, including the nested panel even when its parent is closed

#### Scenario: Preferences are unavailable

- **WHEN** a stored value is malformed or browser storage cannot be read or written
- **THEN** the demo SHALL use defaults for missing or invalid preferences and remain interactive without requiring storage

### Requirement: Accessible interactive controls
The browser demo SHALL give each interactive control an accessible name, visible keyboard focus treatment, and a concise mouseover title, and SHALL retain semantic labels for every input.

#### Scenario: Keyboard user operates a tool
- **WHEN** a keyboard user tabs through a tool section
- **THEN** every action and value control SHALL be reachable with a visible focus indication and identifiable without relying on iconography or colour alone

#### Scenario: Visitor uses a value-export control
- **WHEN** a visitor views a copy or download button
- **THEN** its icon SHALL use a complete view box and fit within its button with visible padding on every supported viewport

### Requirement: Safe primary AES experience
The browser demo SHALL retain GCM as the selected AES mode on initial load and SHALL explain the selected mode's parameter storage requirement beside the AES controls.

#### Scenario: Visitor opens the AES tool
- **WHEN** a visitor views the initially expanded AES section
- **THEN** GCM SHALL be selected and the page SHALL explain that the generated nonce must be saved with the ciphertext

### Requirement: Guided local action flows
The browser demo SHALL place each transformation action between or immediately beside the fields it reads and writes, and SHALL keep feedback in the same tool section as the action.

#### Scenario: Visitor uses a text transformation
- **WHEN** a visitor views AES encryption, AES decryption, public-key encryption, public-key decryption, signing, or verification controls
- **THEN** the relevant action controls SHALL visually connect their source and result fields

#### Scenario: Visitor receives AES text feedback
- **WHEN** a visitor encrypts text
- **THEN** the AES status message SHALL appear above the unencrypted-text field
- **WHEN** a visitor decrypts text
- **THEN** the AES status message SHALL appear above the encrypted-text field

#### Scenario: Visitor generates RSA keys
- **WHEN** a visitor starts or completes RSA key generation
- **THEN** its status message SHALL appear alongside the key-generation controls

#### Scenario: Another action happens during an asynchronous operation
- **WHEN** an asynchronous action completes after the visitor starts a different action
- **THEN** the completed action's feedback SHALL remain at the original action's feedback region

#### Scenario: Visitor needs AES-GCM inputs
- **WHEN** a visitor views the AES-GCM flow
- **THEN** the page SHALL explain that the key is needed for both encryption and decryption and that the generated nonce must be saved with ciphertext and supplied to decrypt it later

#### Scenario: Feedback changes without moving controls

- **WHEN** pending, success or wrapped error feedback appears, changes or clears on narrow and wide screens
- **THEN** buttons and fields SHALL remain stationary and the colored feedback SHALL fit its content
- **AND** side-by-side transformations SHALL center the button pair vertically against the text inputs independently of labels and feedback

### Requirement: Field-specific failure feedback
The browser demo SHALL show an actionable status message in the tool section that initiated an action and SHALL visually mark every known missing or invalid field that prevented the requested action.

#### Scenario: Visitor decrypts without a key
- **WHEN** a visitor requests AES decryption without a valid 32-character key
- **THEN** the AES section SHALL report the missing key beside its controls and SHALL mark the key field invalid until the visitor changes it

#### Scenario: Visitor completes a replacement AES action
- **WHEN** a visitor successfully encrypts or decrypts after a failed AES action
- **THEN** the AES section SHALL clear invalid styling from every AES text field whose prior error is superseded by that successful transformation

#### Scenario: Visitor starts encryption after failed decryption
- **WHEN** a visitor begins AES encryption after an AES decryption failure
- **THEN** the AES section SHALL clear the superseded decryption feedback and invalid styling before reporting the encryption result, whether encryption succeeds or fails

#### Scenario: Visitor cannot encrypt a selected file
- **WHEN** local file encryption cannot complete
- **THEN** the AES section SHALL explain that the selected file was not changed and give a specific recovery action without exposing the file contents

### Requirement: Single-flight key generation
The browser demo SHALL prevent overlapping RSA key-generation requests.

#### Scenario: Visitor generates an RSA key pair
- **WHEN** RSA key generation is in progress
- **THEN** the generate control and key-size selector SHALL be disabled, subsequent invocations SHALL be ignored, and both controls SHALL be restored when generation finishes or fails

### Requirement: Local-only working state
The browser demo SHALL keep entered, generated and derived cryptographic values, messages and results only in the live document unless the user explicitly copies a value or downloads a file or key.

#### Scenario: Visitor refreshes the demo
- **WHEN** a visitor enters or generates values and then refreshes, closes, or navigates away from the page
- **THEN** the demo SHALL not restore those values from cookies, localStorage, sessionStorage, IndexedDB, or another browser persistence mechanism

#### Scenario: The demo initializer is invoked after the page is ready
- **WHEN** the live document already contains entered values and the demo initializer runs again
- **THEN** the initializer SHALL leave the existing document and values intact without duplicating the demo

#### Scenario: Visitor performs a crypto action
- **WHEN** a visitor hashes, encrypts, decrypts, signs, verifies, or generates a key
- **THEN** the demo SHALL process the value locally and SHALL not transmit it over the network

#### Scenario: Only presentation preferences survive

- **WHEN** the visitor changes section visibility and performs operations
- **THEN** only section identifiers and their boolean visibility preferences SHALL be written to sessionStorage
- **AND** reload SHALL clear working values, including keys, nonces, messages, signatures, files and history

### Requirement: Local learning tools

The demo SHALL preserve initial AES-GCM and existing tools, add 3072 and recommend 4096 as the initial RSA selection, and show contextual guides, provider status and local key inspection.

#### Scenario: Learning by comparison

- **WHEN** a visitor uses curve, PQ and hybrid tools
- **THEN** they can perform agreement or encryption and signing as applicable, compare encoded sizes and local timings and see provider limitations

#### Scenario: Missing capability

- **WHEN** a provider is absent
- **THEN** the affected control explains setup and other tools remain usable

#### Scenario: Match the selected suite to its provider

- **WHEN** a visitor selects a suite
- **THEN** the demo SHALL derive suite values and availability checks from the public constants and explain missing provider support

### Requirement: Editable public-key experiments

The demo SHALL show public-key tools before AES, default to hybrid X-Wing, and group options by family and relative strength. It SHALL support keyboard operation and keep disposable inputs and results local without persistence or transmission.

#### Scenario: Try a key system

- **WHEN** a visitor chooses an algorithm
- **THEN** they can generate or paste keys, provide a message and inspect the actual output, then independently decrypt a pasted record or verify a signature as applicable

#### Scenario: Try a different nonce

- **WHEN** a visitor edits the AES-GCM nonce of an encrypted public-key record
- **THEN** decryption fails and the visitor can restore the original nonce from the unchanged record and decrypt again

#### Scenario: Select a key system

- **WHEN** the visitor switches systems
- **THEN** the demo retains the message, clears incompatible keys and results, and exposes only applicable operations, with provider, experimental status and strength guidance distinguishing classical bit estimates from post-quantum categories
- **AND** RSA offers 4096, 3072 and 2048 in descending order, with size advice and public key inspection

#### Scenario: Inspect and reuse values

- **WHEN** a visitor generates a pair or supplies existing keys
- **THEN** the demo displays editable PEM for RSA and JSON for other systems and supports explicit copy and separate recipient key downloads
- **AND** the demo warns that private downloads are unencrypted and does not automatically export data outside the page

#### Scenario: Understand agreement

- **WHEN** the visitor selects curve agreement
- **THEN** the demo explains how each side derives the same AES key without sending it, shows both key pairs and the salt, and lets the visitor encrypt and decrypt separately

#### Scenario: Understand a result

- **WHEN** a visitor runs an operation
- **THEN** the demo displays its actual result, allows changing the input and trying again, and provides reset and optional measurements for encryption and signing
- **AND** migration guidance links to worked examples without a separate status-only migration panel

