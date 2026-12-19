# Establish a secret with ML-KEM

Suppose a recipient is offline. They published a trusted ML-KEM key yesterday. You can now generate a random shared secret and a public encapsulation. Later, the recipient uses the private key to recover the same secret from that encapsulation.

```text
verified public key → encapsulate → shared secret + encapsulation
private key + encapsulation → decapsulate → shared secret
```

Try this inside the [quick start](../quick-start.md) function. The comparison below is a local demonstration with disposable data.

```js
const pair = await client.keys.generate(client.suites.ML_KEM_768);
const { ciphertext, sharedKey } = await client.kem.encapsulate(pair.publicKey);
const recovered = await client.kem.decapsulate(pair.privateKey, ciphertext);
console.log(ciphertext.length, sharedKey.length);
console.log(sharedKey.every((byte, index) => recovered[index] === byte));
```

Expect `1088 32` and `true`. The 1088-byte encapsulation can travel openly. The 32-byte secret must stay private. The sender cannot choose a note for this operation. For text, call `client.recipient.encrypt(pair.publicKey, 'Meet at noon')` and await its result. The [recipient format](hybrid.md) includes the encapsulation and protected text.

Decapsulation can produce a different secret when presented with a damaged encapsulation. A returned secret alone proves nothing about successful delivery. Require authenticated decryption before using the payload.

ML-KEM-768 uses a mathematical problem involving noisy equations over lattices. [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) defines the parameter sets and algorithms. Resistance to known quantum attacks offers no guarantee against future discoveries or implementation flaws. To check a sender’s identity, use [ML-DSA or dual signatures](signatures.md).
