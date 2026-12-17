## 1. Compatibility and warnings

- [x] 1.1 Capture disposable 5.0.1 fixtures for RSA OAEP, signatures, sealed messages and classic AES with and without historical IVs. Assert both callback and Promise behavior.
- [x] 1.2 Add RSA inspection and rate-limited advisories in src/security.rsa.js. Test each operation, malformed PEM, threshold boundaries, redaction and unchanged results including synchronous calls.

## 2. Providers and keys

- [x] 2.1 Add matching client factories and capability reports in index.js and src/windowSfet.js. Test native preference, unavailable suites and no retry on invalid inputs.
- [x] 2.2 Add native Web Crypto and isolated Node adapters, including experimental ML operations. Exercise missing methods and key conversion failures.
- [x] 2.3 Lock the optional Noble peer and development dependency. Package the explicit Node adapter and build the separate offline browser companion from source. Check default bundles exclude plugin code.
- [x] 2.4 Implement purpose-bound key handles, portable records and private export controls. Test import and export across providers, length checks and invalid curves.
- [x] 2.5 Implement curve agreement, ML-KEM and X-Wing adapter operations. Assert published curve, NIST and draft 10 vectors, including malformed inputs and all-zero agreements.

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

- [x] 5.1 Review the entire README and existing docs/usage.md and docs/keys-and-messages.md. Preserve badges, preview, security links, examples and anchors. Add a compact navigation section and keep getting started within two short paragraphs plus snippets. Obtain approval before any substantial README restructuring.
- [x] 5.2 Write docs/quick-start.md and docs/introduction.md covering installation, offline browser setup, first AES and hybrid messages, key backup and recovery.
- [x] 5.3 Publish Markdown guides under docs/algorithms/ covering AES, RSA, curves, PQ, hybrid, signatures and hashing. Include diagrams, worked examples, standards, wire formats and strength comparisons.
- [x] 5.4 Write docs/providers.md and docs/migration/ guides for selection, plugin setup, warnings, mixed recipients, key rotation, historical signatures, storage sizing and rollback.
- [x] 5.5 Add direct GitHub guide links to README and dist/index.html and contextual help beside controls. Add RSA size guidance and local inspection.
- [x] 5.6 Add accessible local agreement, recipient and signature experiments with provider, timing and byte comparisons. Preserve GCM startup and existing feedback.
- [x] 5.7 Add disposable migration walkthrough and reset. Test narrow screens, keyboard use, unsupported operations and absence of secret persistence or transmission.

## 6. Release verification

- [x] 6.1 Extend scripts/browser-interop.mjs with bidirectional operations, key interchange and legacy fixtures. Force optional-provider coverage independently of native PQ availability. Preserve sequential shared browser state.
- [x] 6.2 Verify clean packed installs with and without the optional peer, run Markdown examples by package name and against rebuilt browser scripts, and check all guide targets and anchors.
- [x] 6.3 Record default and companion sizes, review locked dependencies and advisories, update release notes and docs/development.md for the 5.1.0 target.
- [x] 6.4 Run npm run verify on the pinned Node version with CHROME_BIN configured. Resolve failures and rerun affected checks. Confirm CI exercises the new checks without weakening existing assertions.

## Verification record

- Local `npm run verify` passed on Node 25.9.0 and headless Brave (Chromium 158). All 135 tests in 11 suites passed. The existing pull-request workflow invokes the expanded command.
- Checked published draft 10, ACVP and RFC vectors, packed examples with and without the optional peer, browser fallback, 5.0.1 fixtures, keyboard actions and narrow layout. Browser builds measured 282,856 bytes for windowSfet.js and 269,924 bytes for noble.js.
- The implementation review checked distinct text and key prefixes, authenticated headers, agreement context, ordered dual public keys, mandatory dual verification, generic opening failures and explicit legacy policy. Node's HKDF context limit requires one RFC 5869 expand block via native HMAC for longer headers. The independent envelope test reproduces derivation and decryption through node:crypto.
- The recipient and dual formats remain experimental. This review did not establish independent security assurance. The production npm audit returned zero findings. The full audit reported 18 moderate findings in the Jest development tree through glob and minimatch.
