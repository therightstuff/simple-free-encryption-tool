## 1. Compatibility and warnings

- [x] 1.1 Capture disposable 5.0.1 fixtures for RSA OAEP, signatures, sealed messages and classic AES with and without historical IVs. Assert both callback and Promise behavior.
- [x] 1.2 Add RSA inspection and rate-limited advisories in src/security.rsa.js. Test each operation, malformed PEM, threshold boundaries, redaction and unchanged results including synchronous calls.

## 2. Providers and keys

- [x] 2.1 Add matching client factories and capability reports in index.js and src/windowSfet.js. Test native preference, unavailable suites and no retry on invalid inputs.
- [x] 2.2 Add native Web Crypto and isolated Node adapters, including experimental ML operations. Exercise missing methods and key conversion failures.
- [x] 2.3 Lock the optional Noble peer and development dependency. Package the explicit Node adapter and build the separate offline browser companion from source. Check default bundles exclude plugin code.
- [x] 2.4 Implement purpose-bound key handles, portable records and private export controls. Test import and export across providers, length checks and invalid curves.
- [x] 2.5 Implement curve agreement, ML-KEM and X-Wing adapter operations. Assert published curve, NIST and draft 10 vectors, including malformed inputs and all-zero agreements.
- [x] 2.6 Define and expose immutable suite constants, including `suites.XWING_10`. Use them throughout the client, adapters, key validation, message handling and migration. Sweep related program strings in the changed surface and justify any necessary literal exceptions.

## 3. Messages and authentication

- [x] 3.1 Implement strict versioned recipient and wrapped-key codecs and HKDF with AES-GCM. Test empty, Unicode and large messages, fresh output, wrong keys, malformed encodings, tag failures and format confusion.
- [x] 3.2 Implement Ed25519, both ECDSA suites and ML-DSA-65. Test reference signatures, encoding and edited input.
- [x] 3.3 Add dual signing and mandatory paired verification. Test swapped keys, removed halves and invalid individual signatures.
- [x] 3.4 Review domain separation, key binding, downgrade resistance and error disclosure against design.md. Document limitations and block production recommendations on unresolved findings.

## 4. Transition tooling

- [x] 4.1 Implement dry-run planning, trusted minimums, explicit legacy routes, OAEP size checks and remaining exposure summaries. Test duplicate IDs, lost capabilities and mixed clients.
- [x] 4.2 Implement separate compatible deliveries and verified re-encryption with independent CBC integrity checks. Prove an old client reads its delivery and source bytes survive failure.
- [x] 4.3 Implement AES key rewrapping with authenticated sample checks. Exercise wrong keys, unsupported encodings, inaccessible keys, recipient-side verification and rollback.

## 5. Guides and local playground

- [x] 5.1 Review the entire README and existing docs/usage.md and docs/keys-and-messages.md. Preserve badges, preview, security links and anchors. Keep the README concise with described links and place runnable examples in the linked guides.
- [x] 5.2 Incorporate the introduction into README Cryptography 101. Cover installation, offline browser setup, AES and hybrid messages, key backup and recovery in docs/quick-start.md.
- [x] 5.3 Publish Markdown guides under docs/algorithms/ covering AES, RSA, curves, PQ, hybrid, signatures and hashing. Include diagrams, worked examples, standards, wire formats and strength comparisons.
- [x] 5.4 Write docs/providers.md and docs/migration/ guides for selection, plugin setup, warnings, mixed recipients, key rotation, historical signatures, storage sizing and rollback.
- [x] 5.5 List guides with descriptions, using relative README links and direct GitHub links in dist/index.html. Add contextual help beside controls. Add RSA size guidance and local inspection.
- [x] 5.6 Add accessible local agreement, recipient and signature experiments with provider, timing and byte comparisons. Preserve GCM startup and existing feedback.
- [x] 5.7 Show editable keys and records, let users change and restore nonces, and verify mixed-reader migration directly in browser tests. Test narrow screens, keyboard use, unsupported operations and absence of secret persistence or transmission.
- [x] 5.8 Use the shared suite constants in demo options, availability checks, migration examples and all runnable guides. Label families and relative strength. Preserve literal wire-format documentation.
- [x] 5.9 Add the linked Industrial Curiosity attribution below the demo heading and verify its offline logo, wording and responsive placement.

## 6. Release verification

- [x] 6.1 Extend scripts/browser-interop.mjs with bidirectional operations, key interchange and legacy fixtures. Force optional-provider coverage independently of native PQ availability. Preserve sequential shared browser state.
- [x] 6.2 Verify clean packed installs with and without the optional peer, run Markdown examples by package name and against rebuilt browser scripts, and check all guide targets and anchors.
- [x] 6.3 Record default and companion sizes, review locked dependencies and advisories, update release notes and docs/development.md for the 5.1.0 target.
- [x] 6.4 Rebuild both bundles and run npm run verify after the constant migration on the pinned Node version using automatic discovery unless CHROME_BIN explicitly selects the browser. Resolve failures and rerun affected checks. Confirm CI exercises the new checks without weakening existing assertions.
- [x] 6.5 Update test inputs and browser scripts to consume the named values. Independently pin wire spellings and check immutability, existing string calls, cross-runtime records and blocked downgrade when the provider is unavailable.
- [x] 6.6 Document and test browser discovery and explicit selection. Verify the loopback demo command and cover the configured source modules across statements, branches, functions and lines.
- [x] 6.7 Verify compact inline feedback, centered actions and stable controls at phone and desktop widths.
- [x] 6.8 Collapse MD5 initially, remember each section independently in sessionStorage and verify refresh, privacy, malformed values and unavailable storage.

## Verification record before the constant requirement

- Local `npm run verify` passed on Node 25.9.0 and headless Brave (Chromium 158). All 135 tests in 11 suites passed. The existing pull-request workflow invokes the expanded command.
- Checked published draft 10, ACVP and RFC vectors, packed examples with and without the optional peer, browser fallback, 5.0.1 fixtures, keyboard actions and narrow layout. Browser builds measured 282,856 bytes for windowSfet.js and 269,924 bytes for noble.js.
- The implementation review checked distinct text and key prefixes, authenticated headers, agreement context, ordered dual public keys, mandatory dual verification, generic opening failures and explicit legacy policy. Node's HKDF context limit requires one RFC 5869 expand block via native HMAC for longer headers. The independent envelope test reproduces derivation and decryption through node:crypto.
- The recipient and dual formats remain experimental. This review did not establish independent security assurance. The production npm audit returned zero findings. The full audit reported 18 moderate findings in the Jest development tree through glob and minimatch.

## Verification after introducing suite constants

- `npm run verify` passed on Node 25.9.0 and headless Brave. All 137 tests in 11 suites passed, along with lint, published vectors, packed installation checks, runnable guides and real browser interoperability. Rebuilt windowSfet.js measures 289,711 bytes and noble.js measures 271,238 bytes.
- The public suite table and its binding resist reassignment. Tests independently pin all ten strings and the X-Wing envelope prefix, exercise pre-constant inputs and confirm a persisted hybrid minimum blocks classical fallback without the provider. The authored production spelling of `xwing10` occurs only in src/suites.js. Compatibility assertions and descriptive wire documentation intentionally retain the literal.

## Verification after demo and tooling updates

- `npm run verify` passed on Node 25.9.0 with automatic Brave discovery. All 165 tests in 14 suites passed with 100% statement, branch, function and line coverage on the configured modules. Both browser bundles, packed release checks, published vectors and browser interoperability passed.
- The loopback server served the demo and its five assets and returned 404 for the project package manifest. Browser checks cover editable public-key workflows, nonce edits and recovery, mixed readers, compact feedback and stable layout at five viewport widths.
- Keyboard and pointer tests cover all five disclosure states, including a closed parent with an open nested panel, reload before toggle delivery, malformed preferences, denied reads and failed writes. Refresh clears working values. Only section visibility is saved.
- The publisher logo matches the supplied PNG. Brave loaded the local image and verified the attribution text, destination, size and placement at five viewport widths from 320 to 1280 pixels.
