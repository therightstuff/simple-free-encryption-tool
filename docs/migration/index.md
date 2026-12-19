# Upgrade one recipient at a time

An older app can keep using RSA while a newer one reads hybrid messages. First ship software that can read both formats. Then change the writer for one recipient at a time. Keep your original keys and records until you have tested recovery from a backup.

## Inspect an RSA key

Call `client.rsa.inspectKey(pem)` with a public or private PEM string. It returns the actual modulus size in `bits`, a status, a warning code, recommendations and `quantumResistant: false`. Prefer the public PEM for inventory. A key's size tells you nothing about who owns it.

| RSA bits | Package warning | Action |
| --- | --- | --- |
| Below 2048 | `RSA_LEGACY` | Prioritize replacement. Check for older copies and shared secrets. |
| 2048 through 3071 | `RSA_DISCOURAGED` | Schedule a transition and test every reader. |
| 3072 through 4095 | `RSA_UPGRADE` | Upgrade to 4096 or hybrid X-Wing. |
| 4096 and above | None | This remains classical. Plan for post-quantum protection. |

These are package preferences. Each client warns once per operation and band for generation, encryption, decryption, signing and verification. Dependency or runtime restrictions and warnings still apply. No package warning changes the output or blocks the operation. Do not apply RSA bit counts to AES, elliptic curves or post-quantum keys.

## Send a trial message to two readers

Use a [client with the optional provider](../providers.md) in an async function. This disposable simulation keeps all keys on one device. In a deployment, authenticate recipient IDs and capabilities, verify public keys independently and store minimum requirements in trusted application state. Keep private keys on their owners' devices.

```js
const old = await client.rsa.generateKeys(2048); // simulate an existing reader
const next = await client.keys.generate(client.suites.XWING_10);
const recipients = [
    { id: 'old', keys: { [client.migration.formats.RSA]: old.public }, allow: client.migration.formats.RSA },
    { id: 'next', keys: { [client.suites.XWING_10]: next.publicKey }, minimum: client.suites.XWING_10 }
];
const report = await client.migration.plan(recipients);
if (report.blockedCount) throw new Error('Check recipient keys and policies');
const result = await client.migration.deliver(recipients, 'Trial message');
const [first, second] = result.deliveries;
const a = await client.rsa.decrypt(old.private, first.record);
const b = await client.recipient.decrypt(next.privateKey, second.record);
if (a !== 'Trial message' || b !== a) throw new Error('Recovery failed');
const verified = await client.migration.verifyDelivery(second, next.privateKey, 'Trial message');
if (!verified) throw new Error('Keep the previous route');
```

Each route lists its ID, eligible formats, selected format, readiness and reason. The planner prefers `xwing10`. The `allow` field permits one named alternative, such as `rsa`, `x25519`, `p256`, `p384` or `mlkem768`. A saved minimum pins the selected format or permits an upgrade to hybrid. A missing hybrid provider, invalid advertised hybrid key or lost pinned capability must be resolved explicitly. Never retry failed delivery with a weaker algorithm.

The example reports one classical route in `legacyCount` and an overall `exposure` of `classical`. Anyone able to recover the classical copy can learn the same plaintext. This also applies when both readers receive the same AES secret through different wrappers. If protection against future quantum attacks is essential, withhold that data from legacy recipients.

Send only the corresponding record to each reader. RSA-OAEP with SHA-256 accepts at most the modulus size rounded up to bytes minus 66 bytes, or 190 bytes for RSA-2048. Count UTF-8 bytes. For longer messages retain your existing AES format and distribute the same encoded secret the older app expects. Check storage and transport limits with real serialized records before enabling hybrid writers.

## Move stored messages

Run this step where both recovery keys are available. If the target is remote, deliver a trial message as above and have the recipient verify it against a trusted expected value. Require an authenticated acknowledgement before switching writers. Never request their private key.

```js
const candidate = await client.migration.reEncrypt({
    format: client.migration.formats.RSA, key: old.private, record: first.record
}, next);
const recovered = await client.recipient.decrypt(next.privateKey, candidate.record);
if (!candidate.verified || recovered !== a) throw new Error('Keep original');
```

The source always needs a `record`. Pick the exact original format from `client.migration.formats`. For classic AES, use `client.migration.formats.GCM` or `client.migration.formats.CBC`.

| Format | Key | Other fields |
| --- | --- | --- |
| `rsa` | Private PEM | RSA-OAEP SHA-256 text only |
| `recipient` | Private handle | Include the full envelope |
| `sealed` | AES-256-GCM CryptoKey | Include the full sfet1 string |
| `gcm` | Original key string | Set `parameter` to the saved nonce |
| `cbc` | Original key string | Set `parameter` to the saved IV. Omit it only for historical fixed-IV records. Supply `trustedDigest`. |

CBC cannot detect tampering. Supply the lowercase SHA-256 hex digest of the **original UTF-8 plaintext** from an independently trusted source. Computing it from the current record proves nothing. Without such evidence, keep the record out of automatic migration. Run this operation offline on trusted storage, never as a public decryption endpoint.

The target is a new recipient pair or `{ sealedKey }` with a new AES-256-GCM key that can encrypt and decrypt. Recovery must match before you receive a verified candidate. Errors leave the source untouched.

## Move an AES key without replacing the data

If RSA protected the same AES-256 key used for a saved `sfet1` message, supply that message as an authenticated sample. The operation checks the sample with both the original and recovered key.

```js
// A disposable example of the original app's Base64 key convention.
const bytes = crypto.getRandomValues(new Uint8Array(32));
const aesKey = await crypto.subtle.importKey('raw', bytes, 'AES-GCM', false, ['encrypt']);
const sealedSample = await client.aes.seal(aesKey, 'Sample');
const wrappedSecret = await client.rsa.encrypt(old.public, btoa(String.fromCharCode(...bytes)));
const replacement = await client.migration.rewrap({
    format: client.migration.formats.RSA,
    key: old.private,
    record: wrappedSecret,
    encoding: client.migration.encodings.BASE64
}, next, sealedSample);
if (!replacement.verified) throw new Error('Keep original wrapper');
```

Use `client.migration.encodings.BASE64` (`base64`) for canonical padded Base64 of 32 key bytes or `client.migration.encodings.UTF8` (`utf8`) for literal text encoding to exactly 32 bytes. To move an existing hybrid wrapper use `{ format: client.migration.formats.RECIPIENT, key: privateHandle, record }`. To wrap an extractable AES key use `{ format: client.migration.formats.SEALED, key: aesKey }`. A nonextractable key can still decrypt data for re-encryption if its usage permits. Recover the new key bytes with `client.recipient.unwrap(next.privateKey, replacement.record)` and import them into Web Crypto as a nonextractable AES-GCM decryption key.

Rewrapping cannot protect earlier copies of the key. After suspected exposure, generate a new AES key and re-encrypt the data. Migration cannot make already intercepted ciphertext disappear.

## Cut over and recover

1. Save verified candidates alongside originals. Protect private backups and verify each format after a restart.
2. Switch references atomically. Keep older readers on their supported formats and monitor blocked and classical route counts.
3. If an update fails, roll back writers and retain upgraded readers for newly saved data. Keep original key IDs and format metadata with backup records.
4. Retire older routes only when no users or retained backups require them. Keep trusted historical verification keys, signed bytes and original signatures. A new signature records a new action and cannot establish who signed in the past.

For older CBC and IV conventions, see [upgrading from 4.0.5](../usage.md#upgrading-from-405).
