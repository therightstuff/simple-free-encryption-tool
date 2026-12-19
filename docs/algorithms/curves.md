# Agree on a key with elliptic curves

Alice and Bob want the same AES key without sending it. Each has a private number and a related public point on a curve. Combining a private value with the other person’s public value gives each side the same shared secret. This is elliptic curve Diffie–Hellman (ECDH).

```text
Alice private + Bob public → shared secret ← Bob private + Alice public
                                  ↓
                     HKDF with salt and context
                                  ↓
                            AES-GCM key
```

In the [local demo](../development.md#run-the-demo-locally), select **X25519 agreement** under **Public-key encryption and signatures** and generate both pairs. **Encrypt** uses the sender’s private key and recipient’s public key. **Decrypt** uses the recipient’s private key and sender’s public key. Both sides derive the same AES key using the displayed salt and the context `sfet-demo/agreement/v1`. Save the salt with the encrypted text, which already includes the nonce.

Use this example inside the [quick start](../quick-start.md) function.

```js
const alice = await client.keys.generate(client.suites.X25519);
const bob = await client.keys.generate(client.suites.X25519);
const salt = crypto.getRandomValues(new Uint8Array(32));
const context = 'travel-notes/v1/alice-to-bob';
const sender = await client.agreement.derive(alice.privateKey, bob.publicKey, salt, context);
const reader = await client.agreement.derive(bob.privateKey, alice.publicKey, salt, context);
const note = await sfet.aes.seal(sender, 'Train at six');
console.log(await sfet.aes.open(reader, note)); // Train at six
```

Both sides must agree on the curve, salt and exact context. The salt can travel with the record. The context identifies the protocol and direction. HKDF-SHA256 turns the agreement output into a nonextractable AES-256-GCM key. Keep the original keys and inputs if you must derive it again.

Verify both public keys before use. If someone substitutes keys during exchange, they can agree independently with each side and read relayed traffic. This demonstration assumes trusted keys and does not implement a complete secure session protocol.

Use `client.suites.P256` or `client.suites.P384` on both sides for integrations using those NIST curves. For sending a single message with an ephemeral sender key, use the [recipient format](hybrid.md). These curves are classical. X25519 performs agreement while Ed25519 uses separate [signing keys](signatures.md).

See [RFC 7748](https://www.rfc-editor.org/rfc/rfc7748) for X25519 and [NIST SP 800-56A](https://csrc.nist.gov/pubs/sp/800/56/a/r3/final) for elliptic curve key establishment.
