# Verify a signature

A signature binds bytes to a signing key. The verifier needs the exact original message and a trusted public key for the signer. A valid signature by itself gives no confidentiality or guarantee of freshness.

Try a dual signature inside the [quick start](../quick-start.md) function. This needs Ed25519 and ML-DSA-65 support.

```js
const signer = await client.keys.generate(client.suites.DUAL_1);
const signature = await client.signatures.sign(signer.privateKey, 'Approved');
console.log(await client.signatures.verify(signer.publicKey, 'Approved', signature));
console.log(await client.signatures.verify(signer.publicKey, 'approved', signature));
```

Expect `true` then `false`. Even an edit to capitalization changes the signed bytes. Agree on UTF-8 text, line endings and any structured data serialization before signing. Include a transaction identifier when replay matters.

## Select a suite

| Suite | Operation | Signature before Base64url encoding |
| --- | --- | --- |
| `ed25519` | Ed25519 | 64 bytes |
| `ecdsa256` | ECDSA P-256 with SHA-256 | 64 bytes, fixed-width r followed by s |
| `ecdsa384` | ECDSA P-384 with SHA-384 | 96 bytes, fixed-width r followed by s |
| `mldsa65` | Post-quantum ML-DSA-65 | 3309 bytes |
| `dual1` | Ed25519 and ML-DSA-65 | Both components, separately encoded |

Standalone suites sign the original UTF-8 bytes. ECDSA uses P1363 encoding here. A system expecting ASN.1 DER needs a conversion. The new API returns strings in unpadded Base64url. For previous RSA integrations keep the [synchronous RSA signature API](../usage.md#sign-a-message) and its original Base64 encoding.

## Why two checks?

A transition might require both a classical proof and a post-quantum proof for the same message and key pair. The package’s experimental dual format requires both checks. It binds the keys into the signed input to prevent substituting one component.

```text
sfets1.dual1.<Ed25519 signature>.<ML-DSA-65 signature>
```

Both signatures cover ASCII `sfet-dual1`, one zero byte, the Ed25519 SPKI and raw ML-DSA public key each preceded by a four-byte unsigned big-endian length, then the UTF-8 message. Reject a missing or invalid half. An older reader needs a separate standalone signature over the original text. Keep historical signatures and trusted verification keys.

See [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032), [FIPS 186-5](https://csrc.nist.gov/pubs/fips/186-5/final) and [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) for the individual algorithms.
