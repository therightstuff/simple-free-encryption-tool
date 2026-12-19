## Context

The 5.0.1 CommonJS entry and browser global export five matching namespaces. RSA uses node-rsa for generation and synchronous signing and Web Crypto OAEP with SHA-256 for encryption. The demo offers 2048 and 4096, initially 2048. The library checks multiples of eight. The dependency can already warn or refuse some sizes. AES seal authenticates the sfet1 header. None of those encodings can advertise new recipient capabilities.

## Goals / Non-Goals

Keep established calls and saved data working while adding hybrid as a permanent first-class option. Teach through working examples, local tools and inspectable security decisions. Exclude account management, network negotiation, automatic storage mutation, certificate validation, FIPS validation claims and irreversible key retirement. Leave enforcement for a later release.

## Decisions

### Runtime and provider selection

Use async shared Web Crypto first, including experimental methods. Use a Node-only adapter for equivalent native operations unavailable through subtle, with node:crypto encapsulate/decapsulate and sign/verify where key conversion is lossless. Keep Node imports outside the browser dependency graph. Retain synchronous RSA semantics. No global engine increase.

Expose capabilities() and createClient({providers}) on both surfaces. Return operation, suite, availability, selected provider and experimental status, never key material. Cache working operation probes per client. Native wins per complete operation including required key formats. Only absence permits selecting an explicitly registered local provider. Unsupported suites return ERR_UNSUPPORTED_SUITE with setup guidance. Reject duplicate providers, malformed keys, failed authentication and incompatible versions without retry or network access. Treat plugins as trusted code with access to secrets.

Use an optional peer @noble/post-quantum pinned to 0.8.0 and a locked development copy. Ship a separate CommonJS adapter loaded by explicit dynamic import of ESM subpaths and a self-contained esbuild browser companion registering a factory on window.sfetNoble. Explicitly include the adapter in npm files. Keep ordinary require and windowSfet.js independent of Noble. Document npm install of the exact peer and loading both local browser scripts before creating a client. Load the companion in the standalone demo. No CDN. Expose X-Wing and fallback ML-KEM and ML-DSA via the adapter. Native ECC is required for standalone curves. Unsupported older runtimes retain their existing tools.

### Evidence and dependency choice

- Local Node 25.9.0 and Brave Chromium 158.0.8127.108 completed X25519 agreement, Ed25519 and ML-DSA-65 signing and verification, and ML-KEM-768 encapsulation and recovery. Neither recognized X-Wing by name. Node also round-tripped raw-public and raw-seed for both ML algorithms. [Node Web Crypto](https://nodejs.org/download/release/v24.7.0/docs/api/webcrypto.html) records experimental PQ support. Do not infer general browser support from one build.
- The [Noble package](https://registry.npmjs.org/@noble/post-quantum/0.8.0) lists Node >=20.19 and direct curves and hashes dependencies at 2.5.0. Its published README identifies ml_kem768_x25519, a self-audit at 0.6.1 and no guaranteed constant-time execution. [Project security notes](https://github.com/paulmillr/noble-post-quantum#security) do not establish an independent review of the chosen release. Prefer a complete provider implementation over maintaining our own combiner. This costs a separate download and JS handling of hybrid secrets. Keep provider code out of the default bundle and measure both sizes in CI.
- [HPKE-JS](https://github.com/dajiaji/hpke-js) supplies an alternative HPKE ecosystem. The inspected @hpke/hybridkem-x-wing 0.7.1 uses mlkem and @hpke/common. Its project reports test vectors and lacks a formal audit claim for this path. It would require another provider for ML-DSA. Avoid supporting two overlapping plugin stacks in this minor.
- Pin [X-Wing draft 10](https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-10) as documented by the inspected package. [Draft 11](https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-11) exists. Claim no draft 11 compatibility. Require draft 10 vectors before shipping. Assign a distinct suite to any incompatible revision and retain readers. Follow [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) and [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) for the standalone primitives.

### Named protocol values

Define one frozen suite table in a dependency-free source module shared by the Node client, browser entry and optional provider. Expose it as `sfet.suites` and `client.suites`. Use `suites.XWING_10` for the draft 10 identifier. Keep the serialized string `xwing10` unchanged. Keep the provider’s internal suite-to-adapter map distinct from the public string table. Use computed keys for registries, size tables and recipient maps. Derive selection and validation from the same identifiers.

Use named constants or existing enums for strings with program meaning, even at a single use. Check sibling suites, format tags, purposes, operation names, statuses and error codes across this change. Keep definitions with their owners. Avoid a catch-all string registry. An inline exception needs a concrete reason, such as independently pinning an external wire value in a compatibility fixture. If the implementation cost makes the choice uncertain, present the tradeoff to the user before deciding. The shared suite identifiers are already settled.

### Public operations and storage

Use client.keys.generate, importKey and exportKey, client.agreement.derive, client.recipient.encrypt/decrypt and client.signatures.sign/verify. Expose the default client beside the existing exports. Require explicit key purpose and suite. Recommend `suites.XWING_10` for new recipients. Keep classical x25519, p256, p384 and standalone mlkem768 selectable. Expose ML-KEM encapsulate/decapsulate for teaching shared secrets. Derive agreement keys via HKDF-SHA256 with explicit caller salt and context into nonextractable AES-256-GCM keys. Reject invalid points, curve mismatches and all-zero agreements.

Use opaque handles with explicit private export opt-in. Document that JS handles cannot ensure hardware isolation or zeroization. Store portable records as version 1 JSON containing suite, purpose, visibility and ordered canonical unpadded base64url components. Curves use SPKI public and PKCS8 private DER. ML uses raw public and private seeds (1184/64 bytes for KEM, 1952/32 for DSA). X-Wing uses draft public and seed (1216/32 bytes). Dual keys carry Ed then ML. Validate lengths, role, encodings and algorithms before use. Preserve RSA PEM separately. Distribute public keys through authenticated channels. Back up private exports in protected storage before retaining messages.

### Versioned recipient envelopes

Define a package format, without claiming HPKE interoperability. Use sfetr1.suite.enc.nonce.body with literal ASCII dots, the suite identifiers above and canonical unpadded base64url binary fields. enc holds a fresh ephemeral SPKI for ECDH, a 1088-byte ML encapsulation or a 1120-byte X-Wing encapsulation. Use the full ECDH shared secret (32 or 48 bytes) or KEM secret. Require fresh randomness for each send. Let H be the ASCII prefix through nonce inclusive. Derive 32 bytes with HKDF-SHA256, the random 12-byte nonce as salt and H as info. Encrypt UTF-8 text or internal key bytes with AES-256-GCM, nonce as IV, H as AAD and appended 16-byte tag. For internal key wrapping use the separate prefix sfetw1 throughout. Reject malformed UTF-8 and unpaired surrogates for text. Fail closed on unknown or mixed formats, wrong keys or bad tags. Return a single open failure for cryptographic errors. No sender authentication or replay protection is implied.

### Signatures

Support ed25519, ecdsa256 with SHA-256, ecdsa384 with SHA-384, mldsa65 and dual1. Use raw Ed and ML signatures and fixed-width P1363 ECDSA. Sign the exact UTF-8 message for standalone operations. For dual1 sign a domain-separated input consisting of ASCII sfet-dual1, a zero byte, both ordered public components each preceded by a four-byte unsigned big-endian length, then UTF-8 message. Store sfets1.dual1.edSig.mlSig using canonical base64url. Require both checks against trusted paired public keys. Reject missing or substituted halves. This is a package policy with two signatures. An old verifier requires a separate standalone signature on the original message. Preserve historical verification and never infer original authorship by re-signing.

### Warnings and transition tooling

Read actual RSA modulus bits from imported keys and generated results. Keep validation and callback timing, Promise and synchronous error conventions. rsa.inspectKey returns bits, status, quantumResistant false and recommendations. Emit console.warn once per operation and band per client with stable codes RSA_LEGACY (<2048), RSA_DISCOURAGED (2048–3071), RSA_UPGRADE (3072–4095). Advise 4096 or hybrid at 3072. At 4096+ omit size alerts. These are project preferences. Keep dependency warnings separate. Do not log keys, messages or identifiers.

migration.plan takes caller-authenticated recipient IDs, supported formats, trusted public keys, prior minimum policies and explicit legacy permission. Return per-ID selected format, readiness, reasons, counts and weakest exposure. Reject ambiguous duplicates and missing trust data. Prefer `suites.XWING_10`. Permit a named alternative only with explicit policy, never below a saved minimum. The application stores pins and checks updates. No probing by failed decryption.

For old clients reproduce their exact rsa.encrypt output for short text or wrap their existing encoded AES secret using their original convention. Check OAEP byte limit ceil(bits/8) minus 66. Existing AES readers require their original key distribution and record format. Never send them a new envelope. Produce separate deliveries. Flag any shared plaintext or key accessible by a classical route as classically exposed.

migration.reEncrypt opens an explicitly identified RSA, sealed, classic GCM, CBC or recipient record in memory, seals for the target and reopens with the target private or symmetric key to compare original bytes. Require independent trusted integrity evidence for CBC. migration.rewrap validates a supplied wrapped AES key against an authenticated sample, wraps the same bytes for the new recipient and verifies recovery. Reject inaccessible keys and mismatched encodings. Return a new verified candidate only. When the sender lacks the target private key, use recipient delivery and a separate recipient-side verification step before application cutover. Never request a remote private key.

### Demo and verification

Serve the checked-in dist directory on loopback through the existing esbuild development dependency. Use the same standalone page for offline use and browser verification. Bundle the publisher’s [site icon](https://industrialcuriosity.com/images/site_icon.png) locally and link the header attribution to the publisher’s homepage. Give visitors one public-key selector with hybrid first, then post-quantum, classical curves by strength and size-selectable RSA. Keep practical migration steps in the guides and exercise mixed readers directly in browser tests. Generate extractable disposable demo keys for inspection. Apply nonce edits to a temporary record on decryption and keep the original intact.

Keep action buttons centered on the input row. Reserve a separate feedback area and size the colored message to its contents. Store only a boolean open state per stable details ID in sessionStorage. Restore valid choices before showing the sections. Keep the markup defaults for absent or invalid values and retain normal in-page toggling if storage fails. Never serialize form values, measurements or cryptographic data.

Use CHROME_BIN as an explicit selection. Otherwise try installed Chromium browsers in order, including Brave, before Playwright's existing Chromium. Report the executable and version and fail visibly if no real browser starts.

## Risks / Trade-offs

Draft changes, provider regressions and JS timing exposure require exact version locks, vectors, documented limitations and a review of the package envelope and dual signature before production recommendation. A failed vector blocks release. Browser capability gaps disable only affected operations. Retained classical copies and previously intercepted wrappers remain exposed. Rewrapping alone cannot restore secrecy after key compromise. Rotate the data key and re-encrypt where necessary.

## Migration Plan

Ship readers and inspect storage limits first. Register trusted keys and test recovery on disposable records. Enable hybrid writers per ready recipient, retain explicit legacy routes and track counts. Save verified candidates alongside originals, atomically switch application references after recovery checks and preserve rollback copies under retention policy. Roll back writers while retaining new readers. Retire old routes only after the application confirms readers, backups and signature history remain usable. No automatic deletion.
