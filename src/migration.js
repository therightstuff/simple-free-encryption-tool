const encoder = new TextEncoder();
const formats = ['xwing10', 'mlkem768', 'x25519', 'p256', 'p384', 'rsa'];
const classical = new Set(formats.slice(2));

function snapshot(recipients) {
    const seen = new Set();
    return recipients.map(({ id, keys, minimum, allow }) => {
        if (typeof id !== 'string' || !id.trim() || seen.has(id)) throw new Error('Unique recipient IDs required');
        seen.add(id);
        return { id, keys: { ...keys }, minimum, allow };
    });
}

async function acceptsRsa(pem) {
    if (typeof pem !== 'string' || !pem.startsWith('-----BEGIN PUBLIC KEY-----')) return false;
    try {
        const body = pem.replace('-----BEGIN PUBLIC KEY-----', '').replace('-----END PUBLIC KEY-----', '');
        await crypto.subtle.importKey(
            'spki',
            Uint8Array.from(atob(body), (c) => c.codePointAt(0)),
            { name: 'RSA-OAEP', hash: 'SHA-256' },
            false,
            ['encrypt']
        );
        return true;
    } catch {
        return false;
    }
}

async function routeFor(client, supported, { id, keys, minimum, allow }) {
    const eligible = formats.slice(0, -1).filter((format) => {
        const key = keys[format];
        return (
            supported.has(format) && client.keys.isKey(key) && key.suite === format && key.visibility === 'public'
        );
    });
    if (await acceptsRsa(keys.rsa)) eligible.push('rsa');
    const blocked = (reason) => ({ id, eligible, format: null, ready: false, reason });
    if (minimum !== undefined && !formats.includes(minimum)) return blocked('Unknown minimum');
    // A configured hybrid route must never silently fall back on provider or key failure.
    if (Object.hasOwn(keys, 'xwing10') && !eligible.includes('xwing10'))
        return blocked('Hybrid route unavailable');
    const format = eligible.includes('xwing10') ? 'xwing10' : allow;
    if (!eligible.includes(format)) return blocked('Missing trusted key, permission or provider');
    if (minimum && minimum !== format && format !== 'xwing10') return blocked('Pinned format unavailable');
    return { id, eligible, format, ready: true, reason: 'Trusted route available' };
}

function summarize(routes) {
    const legacyCount = routes.filter((r) => classical.has(r.format)).length;
    const blockedCount = routes.filter((r) => !r.ready).length;
    let exposure = 'none';
    if (legacyCount) exposure = 'classical';
    else if (routes.some((r) => r.format === 'mlkem768')) exposure = 'post-quantum';
    else if (routes.some((r) => r.ready)) exposure = 'hybrid';
    return { routes, legacyCount, blockedCount, exposure };
}

async function readClassic(client, { format, key, record, parameter }) {
    const mode = client.aes[format];
    mode.validateKey(key);
    const cbc = format === 'cbc';
    const iv = parameter ?? (cbc ? mode.NULL_IV : undefined);
    if (cbc) mode.validateIv(iv);
    else mode.validateNonce(iv);
    const legacyLength = cbc ? 16 : 12;
    const bytes =
        iv.length === legacyLength
            ? encoder.encode(iv)
            : Uint8Array.from(iv.match(/../g), (part) => Number.parseInt(part, 16));
    const aesKey = await crypto.subtle.importKey('raw', encoder.encode(key), mode.algorithm, false, ['decrypt']);
    const ciphertext = Uint8Array.from(atob(record), (c) => c.codePointAt(0));
    // Classic text APIs strip a leading BOM. Preserve all authenticated bytes during migration.
    const plain = await crypto.subtle.decrypt({ name: mode.algorithm, iv: bytes }, aesKey, ciphertext);
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(plain);
}

async function read(client, { format, key, record, parameter, trustedDigest }) {
    if (format === 'recipient') return client.recipient.decrypt(key, record);
    if (format === 'sealed') return client.aes.open(key, record);
    if (format === 'rsa') return client.rsa.decryptExact(key, record);
    if (format === 'gcm') return readClassic(client, { format, key, record, parameter });
    if (format !== 'cbc') throw new Error('Unknown source format');
    if (!/^[0-9a-f]{64}$/.test(trustedDigest)) throw new Error('Trusted plaintext digest required');
    const text = await readClassic(client, { format, key, record, parameter });
    const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', encoder.encode(text)));
    const digest = Array.from(hash, (b) => b.toString(16).padStart(2, '0')).join('');
    if (digest !== trustedDigest) throw new Error('Integrity check failed');
    return text;
}

async function recover(client, { format, key, record, encoding }) {
    if (format === 'recipient') return client.recipient.unwrap(key, record);
    if (format === 'sealed') {
        if (key?.algorithm?.name !== 'AES-GCM') throw new Error('AES-GCM key required');
        return new Uint8Array(await crypto.subtle.exportKey('raw', key));
    }
    if (format !== 'rsa') throw new Error('Unknown key format');
    const text = await client.rsa.decryptExact(key, record);
    if (encoding === 'utf8') return encoder.encode(text);
    if (encoding !== 'base64' || btoa(atob(text)) !== text) throw new Error('Key encoding mismatch');
    return Uint8Array.from(atob(text), (c) => c.codePointAt(0));
}

async function checkSample(client, bytes, sample) {
    if (bytes.length !== 32) throw new Error('Expected 256-bit key');
    const key = await crypto.subtle.importKey('raw', bytes, 'AES-GCM', false, ['decrypt']);
    await client.aes.open(key, sample);
}

module.exports = function migration(client) {
    async function plan(recipients) {
        const entries = snapshot(recipients);
        const capabilities = await client.capabilities();
        const supported = new Set(
            capabilities.filter((c) => c.available && c.operation === 'encrypt').map((c) => c.suite)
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
                if (format === 'rsa') {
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
        if (format === 'rsa') return (await client.rsa.decrypt(privateKey, record)) === expected;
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
    return { plan, deliver, verifyDelivery, reEncrypt, rewrap };
};
