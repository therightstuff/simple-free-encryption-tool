# simple-free-encryption-tool

![](https://img.shields.io/badge/Coverage-100%25-83A603.svg?color=black&prefix=$coverage$)
[![Known Vulnerabilities](https://snyk.io/test/github/therightstuff/simple-free-encryption-tool/badge.svg)](https://snyk.io/test/github/therightstuff/simple-free-encryption-tool)

Encrypt text in Node.js and open it in a browser, or send a private message to someone whose public key you trust. Simple Free Encryption Tool supports shared-key encryption with AES, public-key encryption with RSA and elliptic curves, post-quantum encryption with ML-KEM, and hybrid encryption with X-Wing. You can also sign messages, verify signatures and calculate checksums.

The package helps you learn how these methods work and move an application to newer keys one recipient at a time. Cryptography runs locally. The new recipient and dual-signature formats are experimental. X-Wing requires the optional Noble provider.

## Guides

- [Quick start](docs/quick-start.md) — Install the package and run the Node.js or browser examples. Start with AES alone, then try hybrid encryption.
- [Cryptography 101](#cryptography-101) — Follow a private note from sender to reader and learn what each method protects.
- [Choosing an algorithm](docs/algorithms/index.md) — Match a task to an algorithm, compare key strengths and explore the individual algorithm guides.
- [Provider setup](docs/providers.md) — Check what your runtime supports, add Noble when needed and transfer keys between clients.
- [Keys and messages](docs/keys-and-messages.md) — Keep messages readable after a restart and inspect the fields inside a sealed AES message.
- [Migration guide](docs/migration/index.md) — Identify older keys, keep existing readers working and verify replacements before switching over.
- [Existing applications](docs/usage.md) — Upgrade from 4.0.5, read older AES records and match another application's encryption settings.
- [Interactive demo](dist/index.html) — Choose a key system, generate or paste keys, then encrypt, decrypt, sign or verify locally. You can also [try the hosted preview](https://htmlpreview.github.io/?https://github.com/therightstuff/simple-free-encryption-tool/blob/master/dist/index.html) with disposable data.

## Cryptography 101

Imagine sending “Meet at noon” to a colleague through a service that stores messages. You want the service to carry the note without reading it. Your colleague also wants to know whether anyone changed the note and who sent it. Those are three separate questions.

### How can we keep the note private and detect changes?

If you already share a secret key, **AES-256-GCM** turns the readable note (*plaintext*) into encrypted data (*ciphertext*). Your colleague uses the same key to read it. This is symmetric encryption. The number 256 is the key length in bits.

GCM adds an authentication tag. The reader checks the tag before revealing the note. A wrong key or a changed message fails that check. Each encryption under the same key needs a fresh value called a *nonce*. Reusing one can expose messages and allow forgeries.

The package’s sealed message includes the nonce, ciphertext and tag. Save the whole string and protect the key separately. For applications that manage their own fields, the package also provides classic AES-GCM and AES-CBC. **CBC alone cannot detect tampering.**

### What if we have never shared a key?

Your colleague creates a key pair and keeps the private key. You need a trusted way to confirm that the public key belongs to your colleague. If someone substitutes their own key, you could encrypt the note for them instead.

The methods below differ in how they establish a shared secret. The recipient encryption tools use that secret to derive an AES key for the note. With the older RSA API, your application handles that second step.

- **RSA-OAEP** encrypts a short secret chosen by the sender. Its input limit makes it useful for transporting a random key in existing applications.
- **Elliptic curve key agreement** lets each person combine their private key with the other person’s public key to derive the same secret. The package supports X25519 and ECDH on P-256 and P-384.
- **ML-KEM-768** is a post-quantum key encapsulation mechanism. It generates a secret for the sender and a record the recipient can use to recover that secret with their private key.
- **X-Wing** combines classical X25519 and post-quantum ML-KEM-768 into one shared secret. The recipient uses both components to open a single hybrid message.

### Why change what already works?

Someone can save encrypted traffic today and try to read it years later. A sufficiently capable quantum computer could break the RSA or elliptic curve keys protecting those messages. That matters most for information that must stay private for a long time.

The package discourages RSA below 3072 bits and advises moving from 3072 to 4096 bits or hybrid encryption. These warnings leave existing operations available. Larger RSA keys still provide classical protection. RSA size thresholds do not apply to AES, curves or post-quantum algorithms.

During a transition you can send different formats to different readers. If you send the same note through RSA and X-Wing, anyone who later opens the RSA copy learns the note. Replacing your stored copy cannot recall one someone else already saved.

### How does my colleague know I sent it?

Anyone with your colleague’s public key can encrypt a note for them. Anyone holding a shared AES key can create a valid authentication tag. For proof of origin, sign the message with a separate private signing key. Your colleague verifies it with a trusted copy of your public signing key.

The package supports **RSA**, **Ed25519**, **ECDSA** on P-256 and P-384, and post-quantum **ML-DSA-65** signatures. A **dual signature** requires both Ed25519 and ML-DSA-65 checks to pass. Signing leaves the message readable unless you also encrypt it.

Even a valid signed message can be sent twice. For a one-time instruction, include a unique identifier in the signed message and reject repeats.

### When is a checksum enough?

Use **SHA-256** to compare a file or message with a fingerprint you obtained from a trusted source. If someone can replace both the message and its checksum, the checksum gives you no proof of origin. **MD5** is available only for matching legacy checksums.

## Development and security

- [Development setup](docs/development.md) — Build the browser files and run the full Node.js and browser verification suite.
- [Security policy](SECURITY.md) — Report a potential vulnerability privately at **security@industrialcuriosity.com**.

[Support the project](https://www.industrialcuriosity.com/p/donate.html)
