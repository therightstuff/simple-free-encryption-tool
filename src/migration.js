const { algorithms, keyFormats } = require('./native-crypto');
const { suites } = require('./suites');
const operations = require('./operations');
const { visibility: keyVisibility } = require('./key-roles');
const formats = Object.freeze({ RSA: 'rsa', SEALED: 'sealed', RECIPIENT: 'recipient', CBC: 'cbc', GCM: 'gcm' });
const encodings = Object.freeze({ UTF8: 'utf8', BASE64: 'base64' });
const exposures = Object.freeze({
    NONE: 'none',
    CLASSICAL: 'classical',
    POST_QUANTUM: 'post-quantum',
    HYBRID: 'hybrid'
});
const encoder = new TextEncoder();
const recipientSuites = [suites.XWING_10, suites.ML_KEM_768, suites.X25519, suites.P256, suites.P384];
const supportedFormats = new Set([...recipientSuites, formats.RSA]);
const publicKeyStart = '-----BEGIN PUBLIC KEY-----';
const publicKeyEnd = '-----END PUBLIC KEY-----';
const classical = new Set([suites.X25519, suites.P256, suites.P384, formats.RSA]);

function snapshot(recipients) {
    const seen = new Set();
    return recipients.map(({ id, keys, minimum, allow }) => {
        if (typeof id !== 'string' || !id.trim() || seen.has(id)) throw new Error('Unique recipient IDs required');
        seen.add(id);
        return { id, keys: { ...keys }, minimum, allow };
    });
}

async function acceptsRsa(pem) {
    if (typeof pem !== 'string' || !pem.startsWith(publicKeyStart)) return false;
    try {
        const body = pem.replace(publicKeyStart, '').replace(publicKeyEnd, '');
        await crypto.subtle.importKey(
            keyFormats.SPKI,
            Uint8Array.from(atob(body), (c) => c.codePointAt(0)),
            { name: algorithms.RSA_OAEP, hash: algorithms.SHA_256 },
            false,
            [operations.ENCRYPT]
        );
        return true;
    } catch {
        return false;
    }
}

async function routeFor(client, supported, { id, keys, minimum, allow }) {
    const eligible = recipientSuites.filter((format) => {
        const key = keys[format];
        return (
            supported.has(format) &&
            client.keys.isKey(key) &&
            key.suite === format &&
            key.visibility === keyVisibility.PUBLIC
        );
    });
    if (await acceptsRsa(keys[formats.RSA])) eligible.push(formats.RSA);
    const blocked = (reason) => ({ id, eligible, format: null, ready: false, reason });
    if (minimum !== undefined && !supportedFormats.has(minimum)) return blocked('Unknown minimum');
    // A configured hybrid route must never silently fall back on provider or key failure.
    if (Object.hasOwn(keys, suites.XWING_10) && !eligible.includes(suites.XWING_10))
        return blocked('Hybrid route unavailable');
    const format = eligible.includes(suites.XWING_10) ? suites.XWING_10 : allow;
    if (!eligible.includes(format)) return blocked('Missing trusted key, permission or provider');
    if (minimum && minimum !== format && format !== suites.XWING_10) return blocked('Pinned format unavailable');
    return { id, eligible, format, ready: true, reason: 'Trusted route available' };
}

function summarize(routes) {
    const legacyCount = routes.filter((r) => classical.has(r.format)).length;
    const blockedCount = routes.filter((r) => !r.ready).length;
    let exposure = exposures.NONE;
    if (legacyCount) exposure = exposures.CLASSICAL;
    else if (routes.some((r) => r.format === suites.ML_KEM_768)) exposure = exposures.POST_QUANTUM;
    else if (routes.some((r) => r.ready)) exposure = exposures.HYBRID;
    return { routes, legacyCount, blockedCount, exposure };
}

async function readClassic(client, { format, key, record, parameter }) {
    const mode = client.aes[format];
    mode.validateKey(key);
    const cbc = format === formats.CBC;
    const iv = parameter ?? (cbc ? mode.NULL_IV : undefined);
    if (cbc) mode.validateIv(iv);
    else mode.validateNonce(iv);
    const legacyLength = cbc ? 16 : 12;
    const bytes =
        iv.length === legacyLength
            ? encoder.encode(iv)
            : Uint8Array.from(iv.match(/../g), (part) => Number.parseInt(part, 16));
    const aesKey = await crypto.subtle.importKey(keyFormats.RAW, encoder.encode(key), mode.algorithm, false, [
        operations.DECRYPT
    ]);
    const ciphertext = Uint8Array.from(atob(record), (c) => c.codePointAt(0));
    // Classic text APIs strip a leading BOM. Preserve all authenticated bytes during migration.
    const plain = await crypto.subtle.decrypt({ name: mode.algorithm, iv: bytes }, aesKey, ciphertext);
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(plain);
}

async function read(client, { format, key, record, parameter, trustedDigest }) {
    if (format === formats.RECIPIENT) return client.recipient.decrypt(key, record);
    if (format === formats.SEALED) return client.aes.open(key, record);
    if (format === formats.RSA) return client.rsa.decryptExact(key, record);
    if (format === formats.GCM) return readClassic(client, { format, key, record, parameter });
    if (format !== formats.CBC) throw new Error('Unknown source format');
    if (!/^[0-9a-f]{64}$/.test(trustedDigest)) throw new Error('Trusted plaintext digest required');
    const text = await readClassic(client, { format, key, record, parameter });
    const hash = new Uint8Array(await crypto.subtle.digest(algorithms.SHA_256, encoder.encode(text)));
    const digest = Array.from(hash, (b) => b.toString(16).padStart(2, '0')).join('');
    if (digest !== trustedDigest) throw new Error('Integrity check failed');
    return text;
}

async function recover(client, { format, key, record, encoding }) {
    if (format === formats.RECIPIENT) return client.recipient.unwrap(key, record);
    if (format === formats.SEALED) {
        if (key?.algorithm?.name !== algorithms.AES_GCM) throw new Error('AES-GCM key required');
        return new Uint8Array(await crypto.subtle.exportKey(keyFormats.RAW, key));
    }
    if (format !== formats.RSA) throw new Error('Unknown key format');
    const text = await client.rsa.decryptExact(key, record);
    if (encoding === encodings.UTF8) return encoder.encode(text);
    if (encoding !== encodings.BASE64 || btoa(atob(text)) !== text) throw new Error('Key encoding mismatch');
    return Uint8Array.from(atob(text), (c) => c.codePointAt(0));
}

async function checkSample(client, bytes, sample) {
    if (bytes.length !== 32) throw new Error('Expected 256-bit key');
    const key = await crypto.subtle.importKey(keyFormats.RAW, bytes, algorithms.AES_GCM, false, [
        operations.DECRYPT
    ]);
    await client.aes.open(key, sample);
}

module.exports = function migration(client) {
    async function plan(recipients) {
        const entries = snapshot(recipients);
        const capabilities = await client.capabilities();
        const supported = new Set(
            capabilities.filter((c) => c.available && c.operation === operations.ENCRYPT).map((c) => c.suite)
        );
        return summarize(await Promise.all(entries.map((entry) => routeFor(client, supported, entry))));
    }

    async function deliver(recipients, text) {
        if (typeof text !== 'string' || /[\uD800-\uDFFF]/u.test(text)) throw new Error('Valid text required');
        const entries = snapshot(recipients);
        const report = await plan(entries);
        if (report.blockedCount) throw new Error('Blocked recipient');
        const deliveries = await Promise.all(
            report.routes.map(async ({ id, format }, i) => {
                const key = entries[i].keys[format];
                if (format === formats.RSA) {
                    if (text.startsWith('\uFEFF'))
                        throw new Error('Legacy RSA readers strip the initial byte order mark');
                    const limit = Math.ceil(client.rsa.inspectKey(key).bits / 8) - 66;
                    if (encoder.encode(text).length > limit) throw new Error('RSA-OAEP byte limit exceeded');
                    return { id, format, record: await client.rsa.encrypt(key, text) };
                }
                return { id, format, record: await client.recipient.encrypt(key, text) };
            })
        );
        return { ...report, deliveries };
    }

    async function verifyDelivery({ record, format }, privateKey, expected) {
        if (format === formats.RSA) return (await client.rsa.decrypt(privateKey, record)) === expected;
        if (privateKey?.suite !== format) throw new Error('Unexpected delivery format');
        return (await client.recipient.decrypt(privateKey, record)) === expected;
    }

    async function reEncrypt(source, { publicKey, privateKey, sealedKey }) {
        if (sealedKey && (publicKey || privateKey)) throw new Error('Ambiguous migration target');
        const text = await read(client, source);
        const record = sealedKey
            ? await client.aes.seal(sealedKey, text)
            : await client.recipient.encrypt(publicKey, text);
        const check = sealedKey
            ? await client.aes.open(sealedKey, record)
            : await client.recipient.decrypt(privateKey, record);
        if (check !== text) throw new Error('Recovery mismatch');
        return { record, verified: true };
    }

    async function rewrap(source, { publicKey, privateKey }, sample) {
        const bytes = await recover(client, source);
        await checkSample(client, bytes, sample);
        const record = await client.recipient.wrap(publicKey, bytes);
        await checkSample(client, await client.recipient.unwrap(privateKey, record), sample);
        return { record, verified: true };
    }
    return { formats, encodings, plan, deliver, verifyDelivery, reEncrypt, rewrap };
};
