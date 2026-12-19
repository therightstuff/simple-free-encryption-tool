# AES with a shared key

A note-taking app can keep an AES key separately from its encrypted database. When it reads a record, it needs both the original key and all the public fields from that encryption.

```js
const key = await sfet.aes.generateKey();
const first = await sfet.aes.seal(key, 'Meet at noon');
const second = await sfet.aes.seal(key, 'Meet at noon');
console.log(first !== second, await sfet.aes.open(key, first));
```

Expect `true Meet at noon`. Both calls use AES-256-GCM. Each generates a fresh 12-byte nonce. The authentication tag covers the ciphertext and the format identifier. If the reader rejects the record, preserve it and check the key and transfer. Never release unverified text.

```text
sfet1. + Base64(12-byte nonce | encrypted UTF-8 | 16-byte tag)
```

GCM detects changes but still reveals the message length. Save the complete string and track unique message identifiers separately to prevent replay. See [key storage, usage limits and independent decryption](../keys-and-messages.md).

## Older formats

Classic GCM keeps the nonce separately and uses different authenticated data. Classic CBC chains 16-byte blocks and requires an unpredictable starting value called the IV. Its padding allows a final short block. Successful padding alone cannot prove integrity. For older CBC records, verify against independent trusted evidence before [migration](../migration/index.md). See [classic API encodings](../usage.md#classic-aes-methods).

The underlying modes are specified in [NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final) and [NIST SP 800-38A](https://csrc.nist.gov/pubs/sp/800/38/a/final).
