# Encrypt your first two messages

Try a local note with a shared AES key and a second note for a recipient who keeps a private key. Use disposable data. The hybrid example uses an experimental format and an optional provider.

## Run in Node.js

In an empty application folder, use the repository’s development runtime, Node.js 25.9.0, or a compatible runtime with Web Crypto. Install the package and its X-Wing provider together.

```sh
npm install simple-free-encryption-tool @noble/post-quantum@0.8.0
```

After npm installs both packages, save this as `example.cjs`.

```js
const sfet = require('simple-free-encryption-tool');
const noble = require('simple-free-encryption-tool/src/noble');

async function main() {
    const client = sfet.createClient({ providers: [await noble()] });
    const key = await sfet.aes.generateKey();
    const sealed = await sfet.aes.seal(key, 'Meet at noon');
    console.log(await sfet.aes.open(key, sealed));

    const pair = await client.keys.generate('xwing10');
    const record = await client.recipient.encrypt(pair.publicKey, 'Bring a map');
    console.log(await client.recipient.decrypt(pair.privateKey, record));
}

main().catch(error => {
    console.error(error);
    process.exitCode = 1;
});
```

Run `node example.cjs`. You should see `Meet at noon` and `Bring a map`. Node may also print experimental API warnings. For an unavailable algorithm, check [provider setup](providers.md).

## Run in a browser

Copy [windowSfet.js](../dist/js/windowSfet.js) and [noble.js](../dist/js/noble.js) from the same release into a local `js` directory. Use the raw files. Save this as `index.html` beside that directory. Serve the folder over localhost or HTTPS. Both scripts run locally without a CDN.

```html
<!doctype html>
<title>Read two notes</title>
<pre id="result"></pre>
<script src="./js/windowSfet.js"></script>
<script src="./js/noble.js"></script>
<script type="module">
  const sfet = window.sfet;
  const client = sfet.createClient({ providers: [await window.sfetNoble()] });
  const key = await sfet.aes.generateKey();
  const sealed = await sfet.aes.seal(key, 'Meet at noon');
  const pair = await client.keys.generate('xwing10');
  const record = await client.recipient.encrypt(pair.publicKey, 'Bring a map');
  document.getElementById('result').textContent = [
    await sfet.aes.open(key, sealed),
    await client.recipient.decrypt(pair.privateKey, record)
  ].join('\n');
</script>
```

Open the page and check for the same two lines. If it stays blank, check that both local scripts loaded and the page has a secure context. The [interactive sample](../dist/index.html) adds comparisons and a migration exercise.

## Before saving real records

Both examples discard their keys on exit or reload. Save the full encrypted string and a key identifier. Keep the [AES key](keys-and-messages.md) or the [recipient’s private key](providers.md#keep-a-key-across-restarts) separately in protected storage and test recovery before relying on it. A newly generated key cannot open an old message.

Only share the public key after verifying its owner. Anyone can encrypt to it. If the recipient needs to know who sent the message, read about [signatures](algorithms/signatures.md). For older apps, [migrate one recipient at a time](migration/index.md).
