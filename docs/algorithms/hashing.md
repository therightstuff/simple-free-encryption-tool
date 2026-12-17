# Compare text with SHA-256

A hash maps input bytes to a fixed-size fingerprint called a digest. A digest has no decryption key. Someone who can guess likely inputs can hash each guess and compare it, so avoid using hashes to conceal short secrets.

```js
const first = await sfet.sha256.hash('Meet at noon');
const second = sfet.sha256.hashSync('Meet at noon.');
console.log(first.length, first === second); // 64 false
```

The asynchronous and synchronous calls both return lowercase hexadecimal SHA-256 of UTF-8 text. The period changes the digest. For a download check, compare to an expected digest obtained independently. An attacker who can replace both the download and its digest can simply compute a new matching digest.

For sender verification, use a [signature](signatures.md). Use `sfet.md5.hash` or `sfet.md5.hashSync` only to match historical checksums. Different messages can deliberately be made to share an MD5 digest. See [RFC 6151](https://www.rfc-editor.org/rfc/rfc6151) for the security limitations and [FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final) for SHA-256.
