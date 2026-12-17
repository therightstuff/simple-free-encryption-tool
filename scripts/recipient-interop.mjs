import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import sfet from '../index.js';
import legacy from '../test/fixtures/5.0.1.json' with { type: 'json' };
import noble from '../src/noble.js';

async function exchange(page, client, suite) {
    const pair = await client.keys.generate(suite, { extractable: true });
    const signing = pair.publicKey.purpose === 'signature';
    const record = signing
        ? await client.signatures.sign(pair.privateKey, 'out')
        : await client.recipient.encrypt(pair.publicKey, 'out');
    const result = await page.evaluate(
        async ({ signing, record, pub, priv }) => {
            const c = window.testClient;
            const a = await c.keys.importKey(pub);
            const b = await c.keys.importKey(priv);
            if (signing)
                return {
                    ok: await c.signatures.verify(a, 'out', record),
                    reply: await c.signatures.sign(b, 'back')
                };
            return {
                ok: (await c.recipient.decrypt(b, record)) === 'out',
                reply: await c.recipient.encrypt(a, 'back')
            };
        },
        {
            signing,
            record,
            pub: client.keys.exportKey(pair.publicKey),
            priv: client.keys.exportKey(pair.privateKey)
        }
    );
    assert.equal(result.ok, true, suite);
    if (signing) assert.equal(await client.signatures.verify(pair.publicKey, 'back', result.reply), true, suite);
    else assert.equal(await client.recipient.decrypt(pair.privateKey, result.reply), 'back', suite);
}

export async function checkRecipients(page) {
    const original = await page.evaluate(async (f) => {
        const { rsa, aes } = window.sfet;
        const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(f.key), 'AES-GCM', false, [
            'decrypt'
        ]);
        return Promise.all([
            rsa.verify(f.keys.public, f.text, f.signature),
            rsa.decrypt(f.keys.private, f.rsa),
            aes.open(key, f.sealed),
            aes.cbc.decrypt(f.key, f.cbc, f.iv),
            aes.cbc.decrypt(f.key, f.fixed),
            aes.gcm.decrypt(f.key, f.gcm, f.nonce)
        ]);
    }, legacy);
    assert.deepEqual(original, [true, ...Array(5).fill(legacy.text)]);
    const client = sfet.createClient({ providers: [await noble()] });
    const suites = [
        'mlkem768',
        'mldsa65',
        'dual1',
        'xwing10',
        'x25519',
        'ed25519',
        'p256',
        'p384',
        'ecdsa256',
        'ecdsa384'
    ];
    await page.evaluate(async () => {
        window.testClient = window.sfet.createClient({ providers: [await window.sfetNoble()] });
    });
    await Promise.all(suites.map((suite) => exchange(page, client, suite)));
    const fallback = await page.evaluate(async () => {
        const original = crypto.subtle.generateKey.bind(crypto.subtle);
        crypto.subtle.generateKey = (alg, ...args) => {
            if (alg.name.startsWith('ML-')) throw new Error('Forced missing native PQ');
            return original(alg, ...args);
        };
        window.testClient = window.sfet.createClient({ providers: [await window.sfetNoble()] });
        return window.testClient.capabilities();
    });
    assert.equal(fallback.find((c) => c.suite === 'mlkem768').provider, 'Noble');
    await Promise.all(suites.slice(0, 3).map((suite) => exchange(page, client, suite)));
    const guide = await readFile(new URL('../docs/quick-start.md', import.meta.url), 'utf8');
    const html = guide.split('```html')[1].split('```')[0];
    await page.route('http://localhost/example', (route) =>
        route.fulfill({ contentType: 'text/html', body: html })
    );
    await page.goto('http://localhost/example');
    await page.waitForFunction(() => document.getElementById('result').textContent.includes('Bring a map'));
    assert.match(await page.locator('#result').textContent(), /Meet at noon/);
    await page.goto('http://localhost/');
    console.log('Recipient and signature interchange, forced fallback and browser quick start passed');
}
