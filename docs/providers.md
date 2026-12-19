# Which implementation runs my operation?

A provider is local code that implements a cryptographic algorithm. A client checks what works on this device. Two clients can exchange records even when one uses native cryptography and the other uses an optional provider for the same suite.

## Start with native support

Installing `simple-free-encryption-tool` alone gives you the default client. In an async function, run `console.table(await sfet.capabilities())` after loading the package as `sfet`. In the browser use `window.sfet`. Look for the desired suite and operation, its availability, provider name and experimental flag.

Both `sfet.suites` and `client.suites` expose the same frozen set of identifiers. For example, `sfet.suites.XWING_10` has the wire value `xwing10`. Its presence identifies the format. Check availability separately.

| Purpose | Properties on `client.suites` |
| --- | --- |
| Agreement and recipient encryption | `X25519`, `P256`, `P384` |
| Post-quantum and hybrid recipient encryption | `ML_KEM_768`, `XWING_10` |
| Classical signatures | `ED25519`, `ECDSA_256`, `ECDSA_384` |
| Post-quantum and dual signatures | `ML_DSA_65`, `DUAL_1` |

The client probes the new suites with disposable keys and caches the results. It prefers Web Crypto, then the Node-specific adapter where available, then registered plugins in order. A dual signature can involve two providers. Existing RSA operations retain their original implementations. [Node Web Crypto](https://nodejs.org/download/release/v24.7.0/docs/api/webcrypto.html) includes experimental ML-KEM and ML-DSA from Node 24.7. Browser support varies by operation and runtime.

## Add the optional provider

For the X-Wing draft 10 suite, install the matching peer in the Node application folder. The adapter also adds ML-KEM-768 and ML-DSA-65 where native support is missing.

```sh
npm install simple-free-encryption-tool @noble/post-quantum@0.8.0
```

After installation, create a separate client inside an async function.

```js
const sfet = require('simple-free-encryption-tool');
const noble = require('simple-free-encryption-tool/src/noble');
const client = sfet.createClient({ providers: [await noble()] });
console.table((await client.capabilities()).filter(row => row.suite === client.suites.XWING_10));
```

Look for available encryption and decryption rows with provider `Noble`. The selected release requires Node 20.19 or newer. In browsers load the local `js/windowSfet.js` followed by `js/noble.js`, then call `window.sfet.createClient({ providers: [await window.sfetNoble()] })`. See the [complete examples](quick-start.md).

If a suite is unavailable, check the script paths, peer version, secure browser context and the client you used. Registering a provider on one client leaves the default client unchanged. Treat `ERR_UNSUPPORTED_SUITE` as a setup problem. Never retry an invalid signature or failed decryption by switching algorithms. Calls do not fetch missing providers.

## Keep a key across restarts

Public key records are exportable. Keep handles with their creating client. To transfer a key, export its record and import it into the receiving client. For a private backup, explicitly enable export when generating the key. Only do this where protected storage is available.

```js
const pair = await client.keys.generate(client.suites.XWING_10, { extractable: true });
const shareable = client.keys.exportKey(pair.publicKey);
const backup = client.keys.exportKey(pair.privateKey);
const recipient = await client.keys.importKey(shareable);
const restored = await client.keys.importKey(backup);
const record = await client.recipient.encrypt(recipient, 'Recovery test');
console.log(await client.recipient.decrypt(restored, record)); // Recovery test
```

This example keeps the backup in memory. In a deployment, protect the whole private record in an access-controlled secret store, keep a key ID with each message and test recovery after a restart. Authenticate public records independently before use. Losing all copies of the private key can make data unrecoverable.

Version 1 JSON records carry `suite`, `purpose`, `visibility` and ordered `components` encoded as unpadded Base64url. Preserve all fields. Encoding provides no secrecy.

| Suite | Public component | Private component |
| --- | --- | --- |
| Elliptic curves | SPKI DER | PKCS#8 DER |
| `mlkem768` | 1184 bytes | 64-byte seed |
| `mldsa65` | 1952 bytes | 32-byte seed |
| `xwing10` | 1216 bytes | 32-byte seed |
| `dual1` | Ed25519 followed by ML-DSA-65 | Both corresponding private components and a separate publicComponents array |

## Limitations

Plugins run in your process and handle secret material. Pin versions, review dependencies and serve trusted files. [Noble’s security notes](https://github.com/paulmillr/noble-post-quantum#security) describe JavaScript timing limitations. Its self-review of an earlier version gives no independent audit assurance for 0.8.0. Nonexportable handles restrict API access. They cannot guarantee hardware protection or memory erasure in JavaScript. This package makes no FIPS validation claim.
