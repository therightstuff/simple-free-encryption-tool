# Choose a cryptographic operation

| What you need | Start with | What to keep |
| --- | --- | --- |
| Encrypt text with an existing shared key | [AES-256-GCM](aes.md) | The sealed string and separate secret key |
| Match an older public-key reader | [RSA-OAEP](rsa.md) | Ciphertext and the recipient’s private key |
| Derive a shared secret using classical keys | [Elliptic curves](curves.md) | Agreement inputs, private keys and protocol context |
| Study post-quantum key establishment | [ML-KEM](post-quantum.md) | Encapsulation and recipient private key |
| Explore protection using both families | [Hybrid X-Wing](hybrid.md) | Recipient envelope and hybrid private key |
| Verify who signed a message | [Signatures](signatures.md) | Exact signed bytes, signature and trusted verification key |
| Compare text to a trusted digest | [Checksums](hashing.md) | Expected digest from a trusted source |

Use the [quick start](../quick-start.md) to set up `sfet` and `client`. Each example here runs inside its async `main` function. Replace the message examples and keep the client setup. Check [provider limitations](../providers.md) before adopting experimental formats.

## Why 256 can be enough when 2048 is discouraged

A bit count describes different objects in different systems. AES-256 has a 256-bit secret key. RSA-2048 has a 2048-bit public modulus. P-256 names an elliptic curve. The effort to recover each secret depends on the best known attack against that system.

| Approximate classical security in bits | Comparable parameter examples |
| --- | --- |
| 112 | RSA-2048 |
| 128 | RSA-3072, P-256 |
| 192 | P-384 |
| 256 | AES-256 |

These are estimates for the primitives, assuming sound implementations and key generation. See [NIST SP 800-57 Part 1, section 5.6](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final). The package recommends moving beyond RSA-3072. RSA-4096 remains vulnerable to future quantum attacks. The number 768 in ML-KEM-768 identifies a parameter set. Applying an RSA size rule to these other algorithms would be misleading.

## Try public-key encryption in the demo

1. [Start the local demo](../development.md#run-the-demo-locally) and open **Public-key encryption and signatures**. Use disposable keys and messages.
2. Start with **Hybrid · X-Wing** (the default) or choose an encryption option such as **X25519** or **ML-KEM-768**. Select **Generate key pair** or paste a public key exported by this package. RSA uses PEM. The other systems use JSON.
3. Enter a message and select **Encrypt**. The encrypted record includes the AES-GCM nonce shown below it. Encrypt the same message again to see the nonce change. RSA encrypts short messages directly and has no separate nonce field.
4. Clear the message. Change one character of the displayed nonce and select **Decrypt**. Authentication fails. Select **Restore nonce from encrypted text** and decrypt again to recover your message. To open a saved record, choose the same system and paste the matching private key and complete encrypted text.
5. For signatures, choose a signing algorithm. Sign with the private key, then verify with the public key. Change the message and verify again.

The selector puts hybrid options first, then post-quantum and classical options. The labels describe the individual components. [NIST category 3](https://csrc.nist.gov/pubs/fips/203/final) and [classical security bits](https://www.rfc-editor.org/rfc/rfc9481.html#table-1) use different scales. Combining two components does not add their bit strengths. RSA has a separate size selector.

Switching systems keeps your message and clears the keys and results. **Encoded sizes and timings** retains measurements until you clear the panel or refresh. Local timings depend on the browser and provider.

Before upgrading stored data, check the [migration guide](../migration/index.md). Format compatibility matters even when two records use AES internally.
