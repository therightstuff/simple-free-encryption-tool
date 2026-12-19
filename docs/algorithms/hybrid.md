# Protect one message with two key mechanisms

Hybrid protection addresses uncertainty about future attacks. The X-Wing recipient has one public record containing classical X25519 and post-quantum ML-KEM-768 material. A sender combines both contributions into a single secret. There is no independent classical route for opening that record.

```text
X25519 contribution ─┐
                      ├─ X-Wing → HKDF → AES-256-GCM → encrypted note
ML-KEM contribution ─┘
```

Use the [optional provider](../providers.md) and a trusted recipient key. This demonstration runs both roles locally.

```js
const pair = await client.keys.generate(client.suites.XWING_10);
const message = await client.recipient.encrypt(pair.publicKey, 'Bring a map');
console.log(message.startsWith(`sfetr1.${client.suites.XWING_10}.`));
console.log(await client.recipient.decrypt(pair.privateKey, message));
```

Expect `true` and `Bring a map`. Sending an additional copy through RSA changes the risk. If someone recovers that copy, they learn the message regardless of the hybrid envelope. See [coexistence and migration](../migration/index.md).

## Recipient record layout

The package uses `sfetr1.suite.enc.nonce.body` for text and a distinct `sfetw1` prefix for wrapped key bytes. A text record for X-Wing draft 10 begins with `sfetr1.xwing10.`. The final three fields use canonical unpadded Base64url. Keep the whole record, including every dot.

| Suite | Decoded enc field |
| --- | --- |
| `xwing10` | 1120-byte X-Wing encapsulation |
| `mlkem768` | 1088-byte ML-KEM encapsulation |
| `x25519`, `p256`, `p384` | Fresh ephemeral public key in SPKI DER |

The exact ASCII prefix through the nonce field forms the header. HKDF-SHA256 uses the shared secret, the 12-byte nonce as salt and that header as context to derive 32 bytes. AES-256-GCM uses the nonce as IV and authenticates the header as additional data. The body contains encrypted bytes followed by a 16-byte tag. Text uses UTF-8. Reject unknown revisions and failed authentication. Never strip fields to make an older reader accept them.

The package fixes `xwing10` to [X-Wing draft 10](https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-10). Other revisions need separate interoperability evidence. [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869) specifies HKDF. The outer record is an experimental package format. It provides neither sender identity nor replay prevention. Protect stored private keys because later compromise may expose recorded messages.
