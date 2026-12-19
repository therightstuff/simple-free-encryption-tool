const sfet = require('../index');
const { suites } = sfet;
const browser = require('../src/client')();
const { createHmac, createDecipheriv } = require('node:crypto');

const message = '\uFEFF📚'.repeat(3000);

test('the public suite names remain immutable and match stored identifiers', () => {
    // Keep the wire contract independent so a coordinated rename cannot make old records unreadable.
    const persisted = {
        XWING_10: 'xwing10',
        ML_KEM_768: 'mlkem768',
        ML_DSA_65: 'mldsa65',
        X25519: 'x25519',
        ED25519: 'ed25519',
        P256: 'p256',
        P384: 'p384',
        ECDSA_256: 'ecdsa256',
        ECDSA_384: 'ecdsa384',
        DUAL_1: 'dual1'
    };
    for (const client of [sfet, sfet.createClient(), browser]) {
        expect(Object.isFrozen(client.suites)).toBe(true);
        expect(Reflect.set(client.suites, 'XWING_10', suites.X25519)).toBe(false);
        expect(Reflect.set(client, 'suites', {})).toBe(false);
        expect(client.suites).toEqual(persisted);
    }
});

test('previous string callers and stored key records still interoperate', async () => {
    // Simulate a pre-constants application using the original API and a persisted suite field.
    const pair = await sfet.keys.generate('x25519');
    const saved = { ...sfet.keys.exportKey(pair.publicKey), suite: 'x25519' };
    const reader = await browser.keys.importKey(saved);
    expect(reader.suite).toBe(suites.X25519);
    const record = await browser.recipient.encrypt(reader, 'original');
    expect(record.startsWith('sfetr1.x25519.')).toBe(true);
    expect(await sfet.recipient.decrypt(pair.privateKey, record)).toBe('original');
});

test.each([suites.P256, suites.P384, suites.X25519, suites.ML_KEM_768])(
    '%s independent sends, strict open and key transfer',
    async (suite) => {
        const pair = await sfet.keys.generate(suite, { extractable: true });
        const other = await sfet.keys.generate(suite);
        const backup = sfet.keys.exportKey(pair.privateKey);
        const restored = await browser.keys.importKey(backup);
        expect(() => browser.keys.exportKey(restored)).toThrow('disabled');
        const peer = await browser.keys.importKey(sfet.keys.exportKey(pair.publicKey));
        const encrypted = await browser.recipient.encrypt(peer, message);
        expect(await browser.recipient.decrypt(restored, encrypted)).toBe(message);
        expect(await sfet.recipient.encrypt(pair.publicKey, message)).not.toBe(encrypted);
        const empty = await sfet.recipient.encrypt(pair.publicKey, '');
        expect(await sfet.recipient.decrypt(pair.privateKey, empty)).toBe('');
        await expect(sfet.recipient.decrypt(other.privateKey, encrypted)).rejects.toThrow('Cannot open');
        const fields = encrypted.split('.');
        await Promise.all(
            fields.map(async (_, i) => {
                const changed = fields.slice();
                changed[i] = (changed[i].startsWith('A') ? 'B' : 'A') + changed[i].slice(1);
                await expect(sfet.recipient.decrypt(pair.privateKey, changed.join('.'))).rejects.toThrow(
                    'Cannot open'
                );
            })
        );
        await expect(sfet.recipient.decrypt(pair.privateKey, encrypted + '=')).rejects.toThrow();
        await expect(sfet.recipient.encrypt(pair.publicKey, '\ud800')).rejects.toThrow();
        await expect(sfet.keys.importKey({ ...backup, version: 2 })).rejects.toThrow();
        await expect(sfet.keys.importKey({ ...backup, components: ['AA'] })).rejects.toThrow();
        const wrapped = await sfet.recipient.wrap(pair.publicKey, new Uint8Array(32));
        await expect(sfet.recipient.decrypt(pair.privateKey, wrapped)).rejects.toThrow();
        await expect(
            sfet.recipient.unwrap(pair.privateKey, wrapped.replace('sfetw1', 'sfetr1'))
        ).rejects.toThrow();
    }
);

test('independent ML-KEM envelope opening with full HKDF context', async () => {
    const { publicKey, privateKey } = await sfet.keys.generate(suites.ML_KEM_768);
    const record = await sfet.recipient.encrypt(publicKey, 'note');
    const fields = record.split('.');
    const [enc, iv, body] = fields.slice(2).map((s) => Buffer.from(s, 'base64url'));
    const header = Buffer.from(fields.slice(0, 4).join('.'));
    const secret = await sfet.kem.decapsulate(privateKey, enc);
    const prk = createHmac('sha256', iv).update(secret).digest();
    const key = createHmac('sha256', prk).update(header).update(Buffer.of(1)).digest();
    const decipher = createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAAD(header);
    decipher.setAuthTag(body.subarray(-16));
    expect(Buffer.concat([decipher.update(body.subarray(0, -16)), decipher.final()]).toString()).toBe('note');
    const result = await sfet.kem.encapsulate(publicKey);
    expect(await sfet.kem.decapsulate(privateKey, result.ciphertext)).toEqual(result.sharedKey);
    await expect(sfet.kem.decapsulate(privateKey, enc.subarray(1))).rejects.toThrow();
});

test.each([suites.ED25519, suites.ECDSA_256, suites.ECDSA_384, suites.ML_DSA_65, suites.DUAL_1])(
    '%s detached signatures and purpose checks',
    async (suite) => {
        const { privateKey, publicKey } = await sfet.keys.generate(suite, { extractable: true });
        const key = await sfet.keys.importKey(sfet.keys.exportKey(privateKey));
        const sig = await sfet.signatures.sign(key, 'signed');
        expect(await sfet.signatures.verify(publicKey, 'signed', sig)).toBe(true);
        expect(await sfet.signatures.verify(publicKey, 'edited', sig)).toBe(false);
        expect(await sfet.signatures.verify(publicKey, 'signed', sig + '=')).toBe(false);
        await expect(sfet.recipient.encrypt(publicKey, 'oops')).rejects.toThrow();
        await expect(sfet.signatures.sign(publicKey, 'oops')).rejects.toThrow();
    }
);

test('dual input binds both keys, roles and signature components', async () => {
    const a = await sfet.keys.generate(suites.DUAL_1, { extractable: true });
    const b = await sfet.keys.generate(suites.DUAL_1);
    const sig = await sfet.signatures.sign(a.privateKey, 'test');
    const alternate = await sfet.signatures.sign(b.privateKey, 'test');
    const wrong = sfet.keys.exportKey(a.privateKey);
    wrong.publicComponents[0] = sfet.keys.exportKey(b.publicKey).components[0];
    await expect(sfet.keys.importKey(wrong)).rejects.toThrow('Mismatched');
    const fields = sig.split('.');
    const other = alternate.split('.');
    const mixed = await sfet.keys.importKey({
        ...sfet.keys.exportKey(a.publicKey),
        components: wrong.publicComponents
    });
    expect(await sfet.signatures.verify(mixed, 'test', [...other.slice(0, 3), fields[3]].join('.'))).toBe(false);
    expect(await sfet.signatures.verify(a.publicKey, 'test', fields.slice(0, 3).join('.'))).toBe(false);
    expect(await sfet.signatures.verify(a.publicKey, 'test', fields[3])).toBe(false);
});

test('curve agreement needs matching keys and explicit context', async () => {
    const a = await sfet.keys.generate(suites.P256);
    const b = await sfet.keys.generate(suites.P256);
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const derive = (x, y) => sfet.agreement.derive(x.privateKey, y.publicKey, salt, 'room');
    const key = await derive(a, b);
    expect(key.extractable).toBe(false);
    expect(await sfet.aes.open(await derive(b, a), await sfet.aes.seal(key, 'yes'))).toBe('yes');
    await expect(derive(a, await sfet.keys.generate(suites.P384))).rejects.toThrow();
    await expect(sfet.agreement.derive(a.privateKey, b.publicKey)).rejects.toThrow();
    await expect(sfet.kem.encapsulate(a.publicKey)).rejects.toThrow();
});

test('provider selection is cached and rejects duplicates and unknown suites', async () => {
    const plugin = { name: 'backup', suites: { [suites.P256]: { generate: jest.fn() } } };
    const c = sfet.createClient({ providers: [plugin] });
    expect(() => sfet.createClient({ providers: [plugin, plugin] })).toThrow();
    await expect(c.keys.generate('missing')).rejects.toThrow('Unknown');
    await expect(c.keys.generate(suites.XWING_10)).rejects.toMatchObject({ code: 'ERR_UNSUPPORTED_SUITE' });
    expect((await c.capabilities()).find((r) => r.suite === suites.P256).provider).toBe('Web Crypto');
    expect(plugin.suites[suites.P256].generate).not.toHaveBeenCalled();
});

test('Node fallback works when native subtle lacks ML key generation', async () => {
    const original = crypto.subtle.generateKey.bind(crypto.subtle);
    const mock = jest.spyOn(crypto.subtle, 'generateKey').mockImplementation((alg, ...args) => {
        if (alg.name.startsWith('ML-')) throw new Error('No ML');
        return original(alg, ...args);
    });
    try {
        const c = sfet.createClient();
        const report = await c.capabilities();
        for (const suite of [suites.ML_KEM_768, suites.ML_DSA_65]) {
            expect(report.find((r) => r.suite === suite).provider).toBe('node:crypto');
        }
    } finally {
        mock.mockRestore();
    }
});

test('invalid agreement and encapsulation keys cannot be advertised as ready', async () => {
    const curve = await sfet.keys.generate(suites.X25519);
    const record = sfet.keys.exportKey(curve.publicKey);
    const der = Buffer.from(record.components[0], 'base64url');
    der.fill(0, der.length - 32);
    record.components[0] = der.toString('base64url');
    await expect(sfet.keys.importKey(record)).rejects.toThrow();
    const kem = await sfet.keys.generate(suites.ML_KEM_768);
    const bad = sfet.keys.exportKey(kem.publicKey);
    bad.components[0] = Buffer.alloc(1184, 255).toString('base64url');
    await expect(sfet.keys.importKey(bad)).rejects.toThrow();
});

test('import rejects missing components and ambiguous Base64url spellings', async () => {
    const pair = await sfet.keys.generate(suites.DUAL_1, { extractable: true });
    const record = sfet.keys.exportKey(pair.privateKey);
    await expect(sfet.keys.importKey({ ...record, components: [] })).rejects.toThrow('Invalid components');
    await expect(sfet.keys.importKey({ ...record, publicComponents: [] })).rejects.toThrow('Invalid public components');
    const [ed, ml] = record.components;
    await expect(sfet.keys.importKey({ ...record, components: ['', ml] })).rejects.toThrow('Expected encoded bytes');
    const noncanonical = ed + ' ';
    await expect(sfet.keys.importKey({ ...record, components: [noncanonical, ml] })).rejects.toThrow('Noncanonical encoding');
    expect(await sfet.signatures.verify(pair.publicKey, 'note', null)).toBe(false);
});

test('recipient rejects invalid key lengths and incompatible KEM handles', async () => {
    const { publicKey, privateKey } = await sfet.keys.generate(suites.X25519);
    await expect(sfet.recipient.wrap(publicKey, new Uint8Array(31))).rejects.toThrow('Expected AES-256 bytes');
    await expect(sfet.kem.decapsulate(privateKey, new Uint8Array(1088))).rejects.toThrow('ML-KEM required');
});

test('malformed envelope lengths fail before key agreement', async () => {
    const { publicKey, privateKey } = await sfet.keys.generate(suites.X25519);
    const valid = await sfet.recipient.wrap(publicKey, new Uint8Array(32));
    const fields = valid.split('.');
    const short = Buffer.alloc(11).toString('base64url');
    const malformed = [
        fields.with(3, short),
        fields.with(4, short),
        fields.with(4, Buffer.alloc(47).toString('base64url'))
    ];
    const derive = jest.spyOn(crypto.subtle, 'deriveBits');
    try {
        await Promise.all(malformed.map(parts =>
            expect(sfet.recipient.unwrap(privateKey, parts.join('.'))).rejects.toThrow('Cannot open recipient record')
        ));
        expect(derive).not.toHaveBeenCalled();
    } finally {
        derive.mockRestore();
    }
});
