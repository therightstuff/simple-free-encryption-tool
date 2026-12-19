const client = require('../index');
const { suites } = client;
const { formats, encodings } = client.migration;
const { createPublicKey, createHash } = require('node:crypto');
const { createRsa } = require('../src/security.rsa');
const aes = require('../src/security.aes');
const fixture = require('./fixtures/5.0.1.json');

const { keys, key, text, sealed, wrapped } = fixture;
const legacy = { id: 'old', keys: { [formats.RSA]: keys.public }, allow: formats.RSA };
const source = { format: formats.RSA, record: fixture.rsa, key: keys.private };
const wrappedSource = { ...source, record: wrapped, encoding: encodings.UTF8 };
const digest = createHash('sha256').update(text).digest('hex');

let warn;
beforeEach(() => {
    warn = jest.spyOn(console, 'warn').mockImplementation(() => {});
});
afterEach(() => warn.mockRestore());

describe('RSA advisories', () => {
    const rsa = createRsa();

    test.each([[2047, 'RSA_LEGACY'], [2048, 'RSA_DISCOURAGED'], [3071, 'RSA_DISCOURAGED'],
        [3072, 'RSA_UPGRADE'], [4095, 'RSA_UPGRADE'], [4096, null]])('reads %i modulus bits', (bits, code) => {
        // Synthetic modulus for size inspection only.
        const bytes = Buffer.alloc(Math.ceil(bits / 8), 255);
        bytes[0] >>= 8 * bytes.length - bits;
        const publicKey = createPublicKey({
            key: { kty: 'RSA', n: bytes.toString('base64url'), e: 'AQAB' }, format: 'jwk'
        }).export({ format: 'pem', type: 'spki' });
        expect(rsa.inspectKey(publicKey)).toMatchObject({ bits, code, quantumResistant: false });
    });

    test('rejects invalid PEM without issuing an advisory', () => {
        expect(() => rsa.inspectKey('broken')).toThrow();
        expect(warn).not.toHaveBeenCalled();
    });

    test('warns once per operation while preserving callbacks, sync results and 5.0.1 data', async () => {
        const callback = jest.fn();
        const generated = await rsa.generateKeys(2048, callback);
        expect(callback).toHaveBeenCalledWith(null, generated);
        expect(rsa.verify(keys.public, text, fixture.signature)).toBe(true);
        expect(rsa.verify(keys.public, text, rsa.sign(keys.private, text))).toBe(true);
        expect(await rsa.decrypt(keys.private, fixture.rsa)).toBe(text);
        const record = await rsa.encrypt(keys.public, text);
        expect(await rsa.decrypt(keys.private, record)).toBe(text);
        expect(warn.mock.calls).toEqual(['generateKeys', 'verify', 'sign', 'decrypt', 'encrypt']
            .map(op => ['RSA_DISCOURAGED', op, 2048, 'bit RSA. Upgrade to RSA-4096 or hybrid X-Wing.']));
    });
});

describe('authenticated migration into sealed AES', () => {
    const migration = require('../src/migration')({ aes, rsa: createRsa() });

    test('restores original bytes including initial BOMs and historical CBC values', async () => {
        const rsa = createRsa();
        const bom = '\uFEFF' + text;
        const record = await rsa.encrypt(keys.public, bom);
        const sealedKey = await aes.generateKey();
        const updated = await migration.reEncrypt({ ...source, record }, { sealedKey });
        expect(await aes.open(sealedKey, updated.record)).toBe(bom);
        const cbc = { format: formats.CBC, key, record: fixture.fixed, trustedDigest: digest };
        const result = await migration.reEncrypt(cbc, { sealedKey });
        expect(await aes.open(sealedKey, result.record)).toBe(text);
        expect(await aes.cbc.decrypt(key, fixture.fixed)).toBe(text);
    });

    test('never guesses a record type or substitutes an ambiguous target', async () => {
        const sealedKey = await aes.generateKey();
        await expect(migration.reEncrypt({ ...source, format: 'guess' }, { sealedKey })).rejects.toThrow('Unknown');
        await expect(migration.reEncrypt(source, { sealedKey, publicKey: keys.public })).rejects.toThrow('Ambiguous');
    });
});

describe('verified transition', () => {
    let migration, pair, modern, sealedKey;

    beforeAll(async () => {
        migration = client.migration;
        pair = await client.keys.generate(suites.X25519);
        modern = { id: 'new', keys: { [suites.X25519]: pair.publicKey }, allow: suites.X25519 };
        sealedKey = await crypto.subtle.importKey('raw', new TextEncoder().encode(key), 'AES-GCM', false, ['decrypt']);
    });

    test('separate deliveries open with their own readers', async () => {
        const report = await migration.deliver([modern, legacy], text);
        expect(report).toMatchObject({ exposure: 'classical', legacyCount: 2, blockedCount: 0 });
        const [a, b] = report.deliveries;
        expect(await client.recipient.decrypt(pair.privateKey, a.record)).toBe(text);
        expect(await client.rsa.decrypt(keys.private, b.record)).toBe(text);
        expect(await migration.verifyDelivery(a, pair.privateKey, text)).toBe(true);
        expect(await migration.verifyDelivery(b, keys.private, 'other')).toBe(false);
        await expect(migration.verifyDelivery({ ...a, format: suites.XWING_10 }, pair.privateKey, text)).rejects.toThrow('Unexpected');
    });

    test('untrusted, ambiguous or pinned routes fail closed', async () => {
        await expect(migration.plan([legacy, legacy])).rejects.toThrow('Unique');
        const pinned = { ...legacy, minimum: suites.XWING_10 };
        expect((await migration.plan([pinned])).blockedCount).toBe(1);
        await expect(migration.deliver([pinned], text)).rejects.toThrow('Blocked');
        await expect(migration.deliver([{ ...legacy, allow: undefined }], text)).rejects.toThrow('Blocked');
        await expect(migration.deliver([{ ...legacy, keys: { ...legacy.keys, [suites.XWING_10]: pair.publicKey } }], text)).rejects.toThrow('Blocked');
        await expect(migration.deliver([legacy], '🌿'.repeat(48))).rejects.toThrow('byte limit');
        await expect(migration.deliver([legacy], '\uFEFFtest')).rejects.toThrow('byte order mark');
    });

    test('5.0.1 reads persist after migration', async () => {
        const sources = [source, { format: formats.SEALED, record: sealed, key: sealedKey },
            { format: formats.CBC, key, record: fixture.fixed, trustedDigest: digest },
            { format: formats.CBC, key, record: fixture.cbc, parameter: fixture.iv, trustedDigest: digest },
            { format: formats.GCM, key, record: fixture.gcm, parameter: fixture.nonce }];
        const records = await Promise.all(sources.map(item => migration.reEncrypt(Object.freeze(item), pair)));
        expect(await Promise.all(records.map(item => client.recipient.decrypt(pair.privateKey, item.record))))
            .toEqual(sources.map(() => text));
        expect(await aes.open(sealedKey, sealed)).toBe(text);
        const target = await aes.generateKey();
        const result = await migration.reEncrypt({ format: formats.RECIPIENT, key: pair.privateKey, record: records[0].record }, { sealedKey: target });
        expect(result.verified).toBe(true);
        expect(await aes.open(target, result.record)).toBe(text);
    });

    test('failed integrity or recovery checks never issue verified candidates', async () => {
        const cbc = { format: formats.CBC, key, record: fixture.fixed };
        await expect(migration.reEncrypt(cbc, pair)).rejects.toThrow('digest');
        await expect(migration.reEncrypt({ ...cbc, trustedDigest: '0'.repeat(64) }, pair)).rejects.toThrow('Integrity');
        const wrong = await client.keys.generate(suites.X25519);
        await expect(migration.reEncrypt(source, { ...pair, privateKey: wrong.privateKey })).rejects.toThrow();
    });

    test('rewrapping requires matching key encoding, access and an authentic sample', async () => {
        const out = await migration.rewrap(wrappedSource, pair, sealed);
        expect(out.verified).toBe(true);
        expect(Array.from(await client.recipient.unwrap(pair.privateKey, out.record))).toEqual(Array.from(new TextEncoder().encode(key)));
        await expect(migration.rewrap({ ...wrappedSource, encoding: encodings.BASE64 }, pair, sealed)).rejects.toThrow();
        await expect(migration.rewrap({ format: formats.SEALED, key: sealedKey }, pair, sealed)).rejects.toThrow();
        await expect(migration.rewrap(wrappedSource, pair, sealed.slice(0, -4))).rejects.toThrow();
    });
});

describe('migration safeguards', () => {
    const { migration } = client;

    test('malformed public keys and unknown minimums block otherwise eligible routes', async () => {
        const malformed = keys.public.replace(/\n[^-]+\n/, '\nAA==\n');
        const report = await migration.plan([
            { ...legacy, keys: { [formats.RSA]: malformed } },
            { ...legacy, id: 'unsupported', minimum: 'unknown' }
        ]);
        expect(report.blockedCount).toBe(2);
        expect(report.routes[0].eligible).toEqual([]);
        expect(report.routes[1].reason).toBe('Unknown minimum');
        expect(report.routes[1].eligible).toEqual([formats.RSA]);
    });

    test('ML-KEM-only delivery reports post-quantum exposure and preserves text', async () => {
        const suite = suites.ML_KEM_768;
        const pair = await client.keys.generate(suite);
        const routes = [{ id: 'reader', keys: { [suite]: pair.publicKey }, allow: suite }];
        const result = await migration.deliver(routes, text);
        expect(result.exposure).toBe('post-quantum');
        expect(await migration.verifyDelivery(result.deliveries[0], pair.privateKey, text)).toBe(true);
    });

    test('invalid Unicode cannot be silently replaced during delivery', async () => {
        await expect(migration.deliver([legacy], '\uD800')).rejects.toThrow('Valid text required');
    });

    test('GCM migration requires the original nonce', async () => {
        const sealedKey = await aes.generateKey();
        const input = { format: formats.GCM, key, record: fixture.gcm };
        await expect(migration.reEncrypt(input, { sealedKey })).rejects.toThrow(aes.gcm.INVALID_NONCE_ERROR);
    });

    test('a different recovery result prevents a verified replacement', async () => {
        const target = await client.keys.generate(suites.X25519);
        // Model a reader returning the wrong record despite successful decryption.
        const reader = jest.spyOn(client.recipient, 'decrypt').mockResolvedValueOnce('different');
        try {
            await expect(migration.reEncrypt(source, target)).rejects.toThrow('Recovery mismatch');
        } finally {
            reader.mockRestore();
        }
    });

    test('rewraps canonical Base64 and then a recipient wrapper without changing the AES key', async () => {
        const encoded = Buffer.from(key).toString('base64');
        const record = await client.rsa.encrypt(keys.public, encoded);
        const rsaSource = { ...wrappedSource, record, encoding: encodings.BASE64 };
        const first = await client.keys.generate(suites.X25519);
        const second = await client.keys.generate(suites.P256);
        const wrappedKey = await migration.rewrap(rsaSource, first, sealed);
        const input = { format: formats.RECIPIENT, key: first.privateKey, record: wrappedKey.record };
        const replacement = await migration.rewrap(input, second, sealed);
        expect(replacement.verified).toBe(true);
        const raw = await client.recipient.unwrap(second.privateKey, replacement.record);
        expect(Buffer.from(raw).toString('base64')).toBe(encoded);
        await expect(client.recipient.unwrap(first.privateKey, replacement.record)).rejects.toThrow();
    });

    test('rejects a noncanonical Base64 wrapper even when it decodes to the correct AES key', async () => {
        const target = await client.keys.generate(suites.X25519);
        const unpadded = Buffer.from(key).toString('base64').replaceAll('=', '');
        const record = await client.rsa.encrypt(keys.public, unpadded);
        const input = { ...wrappedSource, record, encoding: encodings.BASE64 };
        await expect(migration.rewrap(input, target, sealed)).rejects.toThrow('Key encoding mismatch');
    });

    test('rejects an unknown wrapper and a non-AES source key', async () => {
        const target = await client.keys.generate(suites.X25519);
        await expect(migration.rewrap({ format: 'unknown' }, target, sealed)).rejects.toThrow('Unknown key format');
        const invalid = { format: formats.SEALED, key: target.privateKey };
        await expect(migration.rewrap(invalid, target, sealed)).rejects.toThrow('AES-GCM key required');
    });
});
