import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import sfet from '../index.js';
import roles from '../src/key-roles.js';
import legacy from '../test/fixtures/5.0.1.json' with { type: 'json' };
import noble from '../src/noble.js';

async function exchange(page, client, suite) {
    const pair = await client.keys.generate(suite, { extractable: true });
    const signing = pair.publicKey.purpose === roles.purpose.SIGNATURE;
    const record = signing
        ? await client.signatures.sign(pair.privateKey, 'out')
        : await client.recipient.encrypt(pair.publicKey, 'out');
    const pub = client.keys.exportKey(pair.publicKey);
    const priv = client.keys.exportKey(pair.privateKey);
    assert.equal(pub.suite, suite);
    assert.equal(priv.suite, suite);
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
        { signing, record, pub, priv }
    );
    assert.equal(result.ok, true, suite);
    if (suite === client.suites.XWING_10) {
        // These literal prefixes pin the original envelopes even if both runtimes change together.
        assert.match(record, /^sfetr1[.]xwing10[.]/);
        assert.match(result.reply, /^sfetr1[.]xwing10[.]/);
    }
    if (signing) assert.equal(await client.signatures.verify(pair.publicKey, 'back', result.reply), true, suite);
    else assert.equal(await client.recipient.decrypt(pair.privateKey, result.reply), 'back', suite);
}

async function checkHybridPolicy(page) {
    const report = await page.evaluate(async () => {
        const { sfet, testClient } = window;
        const { suites } = sfet;
        const { publicKey } = await testClient.keys.generate(suites.XWING_10);
        const alternative = await sfet.keys.generate(suites.X25519);
        const recipients = [
            {
                id: 'reader',
                // Simulate a minimum persisted before the constants were introduced.
                minimum: 'xwing10',
                allow: suites.X25519,
                keys: { [suites.XWING_10]: publicKey, [suites.X25519]: alternative.publicKey }
            }
        ];
        const enabled = await testClient.migration.plan(recipients);
        const disabled = await sfet.migration.plan(recipients);
        const blocked = await sfet.migration.deliver(recipients, 'no downgrade').then(
            () => false,
            (error) => error.message === 'Blocked recipient'
        );
        const capability = (await testClient.capabilities()).find((row) => row.suite === suites.XWING_10);
        return {
            enabled: enabled.routes[0],
            disabled: disabled.routes[0],
            blocked,
            capability,
            surfaces: [sfet, testClient].map((client) => ({
                frozen: Object.isFrozen(client.suites),
                changed: Reflect.set(client.suites, 'XWING_10', suites.X25519),
                replaced: Reflect.set(client, 'suites', {}),
                identifiers: client.suites
            }))
        };
    });
    for (const surface of report.surfaces) {
        assert.equal(surface.frozen, true);
        assert.equal(surface.changed, false);
        assert.equal(surface.replaced, false);
        assert.deepEqual(surface.identifiers, sfet.suites);
    }
    assert.equal(report.capability.available, true);
    assert.equal(report.enabled.format, sfet.suites.XWING_10);
    assert.ok(report.disabled.eligible.includes(sfet.suites.X25519));
    assert.equal(report.disabled.ready, false);
    assert.equal(report.disabled.format, null);
    assert.equal(report.blocked, true);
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
    assert.deepEqual(original, [true, ...new Array(5).fill(legacy.text)]);
    const client = sfet.createClient({ providers: [await noble()] });
    const { suites } = client;
    const exchanges = [
        suites.ML_KEM_768,
        suites.ML_DSA_65,
        suites.DUAL_1,
        suites.XWING_10,
        suites.X25519,
        suites.ED25519,
        suites.P256,
        suites.P384,
        suites.ECDSA_256,
        suites.ECDSA_384
    ];
    await page.evaluate(async () => {
        window.testClient = window.sfet.createClient({ providers: [await window.sfetNoble()] });
    });
    await checkHybridPolicy(page);
    await Promise.all(exchanges.map((suite) => exchange(page, client, suite)));
    const fallback = await page.evaluate(async () => {
        const original = crypto.subtle.generateKey.bind(crypto.subtle);
        crypto.subtle.generateKey = (alg, ...args) => {
            if (alg.name.startsWith('ML-')) throw new Error('Forced missing native PQ');
            return original(alg, ...args);
        };
        window.testClient = window.sfet.createClient({ providers: [await window.sfetNoble()] });
        return window.testClient.capabilities();
    });
    assert.equal(fallback.find((c) => c.suite === suites.ML_KEM_768).provider, 'Noble');
    await Promise.all(exchanges.slice(0, 3).map((suite) => exchange(page, client, suite)));
    const guide = await readFile(new URL('../docs/quick-start.md', import.meta.url), 'utf8');
    const [basic, hybrid] = guide.split('```html').slice(1).map(block => block.split('```')[0]);
    const basicUrl = 'http://localhost/basic';
    const hybridUrl = 'http://localhost/hybrid';
    await page.route(basicUrl, route => route.fulfill({ contentType: 'text/html', body: basic }));
    await page.route(hybridUrl, route => route.fulfill({ contentType: 'text/html', body: hybrid }));
    await page.goto(basicUrl);
    await page.waitForFunction(() => document.getElementById('result').textContent.includes('Meet at noon'));
    assert.match(await page.locator('#result').textContent(), /Encrypted: sfet1\..*\nDecrypted: Meet at noon/);
    await page.goto(hybridUrl);
    await page.waitForFunction(() => document.getElementById('result').textContent.includes('Bring a map'));
    assert.match(await page.locator('#result').textContent(), /Meet at noon/);
    await page.goto('http://localhost/');
    console.log('Recipient and signature interchange, forced fallback and browser quick start passed');
}
