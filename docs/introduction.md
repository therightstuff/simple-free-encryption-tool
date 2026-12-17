# What happens when you encrypt a note?

Imagine sending “Meet at noon” to a colleague through a service that stores messages. You want the service to carry the note without reading it, and you want your colleague to notice if someone changes it.

## If you already share a secret

AES turns the readable note, called plaintext, into ciphertext using a secret key. With AES-GCM you also get an authentication tag. Your colleague’s app checks the tag with the shared key before revealing the text. Someone who has that key can also create a valid note.

```text
Sender                 Stored record                  Reader
secret key + note  →   nonce + ciphertext + tag   →   same secret key → note
```

A nonce gives each encryption a different starting value. Reusing one with the same key can reveal information and enable forgeries. The package creates a fresh nonce and saves it with the other fields in `aes.seal`. Keep the entire string. Protect the key separately. [Try shared encryption](quick-start.md).

## If you have never exchanged a secret

Your colleague creates a key pair and keeps the private part. You obtain their public key through a trusted channel. Verify its identity first. If an attacker can substitute their own public key, you could send the note directly to them.

In older applications, RSA encrypts a short random secret for the recipient. An elliptic curve can instead let the two parties derive a secret. A post-quantum key encapsulation mechanism, or KEM, generates a secret and a short record from which the recipient can recover it. Hybrid X-Wing combines a curve and a post-quantum mechanism. The package derives an AES key to encrypt the actual note. [Compare algorithms](algorithms/index.md).

## If your colleague needs proof of origin

Anyone with your colleague’s public key can send them a note. A signature lets them check that someone controlling your private signing key signed the exact message. Give them your public verification key through a trusted channel. Signing alone leaves the content readable.

Even an authentic note can be sent twice. If the note authorizes a payment, include a unique transaction identifier in the signed data and reject an identifier you have already processed. [Try signatures](algorithms/signatures.md).

## Why transition now?

An observer can store an encrypted note today and try to open it years later. A sufficiently capable quantum computer could break the RSA or elliptic curve keys protecting it. Long-lived secrets are especially sensitive to this risk.

Updating software tomorrow cannot recall a recorded copy. Protecting another copy of the same note with hybrid encryption still leaves the older copy exposed. [Plan a transition](migration/index.md) based on how long each message must stay secret.
