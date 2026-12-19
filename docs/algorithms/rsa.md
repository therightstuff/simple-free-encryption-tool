# RSA for existing readers

An older client might expect a short secret encrypted with its RSA public key. Obtain that key through an authenticated channel and inspect it before sending. This example simulates both parties on one device. Generating a large key can take time.

```js
const pair = await sfet.rsa.generateKeys(4096);
console.log(sfet.rsa.inspectKey(pair.public).bits);
const secret = await sfet.utils.randomstring.generate(32);
const encrypted = await sfet.rsa.encrypt(pair.public, secret);
console.log(await sfet.rsa.decrypt(pair.private, encrypted) === secret);
```

Expect `4096` and `true`. Keep the private PEM secret. The public key uses SPKI and the private key uses PKCS#8. Encryption uses randomized OAEP padding with SHA-256. Save the Base64 ciphertext intact.

## Why the input must be short

OAEP needs room to encode the message and random padding. For a 4096-bit modulus, start with 512 bytes and subtract twice the SHA-256 digest length plus two bytes. That leaves **446 bytes**. Count UTF-8 bytes with `new TextEncoder().encode(text).length`. For longer messages, use [AES](aes.md) and protect its key separately. See [RFC 8017, section 7.1](https://www.rfc-editor.org/rfc/rfc8017).

The package discourages RSA below 3072 bits and advises upgrading 3072 to 4096 or hybrid encryption. These are warnings. Larger RSA keys still offer classical protection only. [Plan mixed delivery](../migration/index.md) before retiring keys. For proof of origin use [signing](signatures.md) with separate keys.
