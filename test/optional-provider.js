const sfet = require('../index');
const { suites } = sfet;
const { algorithms, keyFormats } = require('../src/native-crypto');
const operations = require('../src/operations');
const noble = require('../src/noble');

test('a hybrid-only route opens with the optional provider and reports hybrid exposure', async () => {
    const client = sfet.createClient({ providers: [await noble()] });
    const { publicKey, privateKey } = await client.keys.generate(suites.XWING_10);
    const recipients = [{ id: 'reader', keys: { [suites.XWING_10]: publicKey } }];
    const result = await client.migration.deliver(recipients, 'local note');

    expect(result.exposure).toBe('hybrid');
    expect(result.legacyCount).toBe(0);
    expect(await client.recipient.decrypt(privateKey, result.deliveries[0].record)).toBe('local note');
});

test('the optional ML-DSA adapter signs and verifies the same bytes as native Web Crypto', async () => {
    const provider = (await noble()).suites[suites.ML_DSA_65];
    const { publicKey, privateKey } = provider.generate();
    const message = new TextEncoder().encode('approved');
    const signature = provider.sign(privateKey, message);
    const key = await crypto.subtle.importKey(keyFormats.PUBLIC, publicKey, algorithms.ML_DSA_65, false, [operations.VERIFY]);

    expect(await crypto.subtle.verify(algorithms.ML_DSA_65, key, signature, message)).toBe(true);
    expect(provider.verify(publicKey, message, signature)).toBe(true);
    expect(provider.verify(publicKey, message.subarray(1), signature)).toBe(false);
});
