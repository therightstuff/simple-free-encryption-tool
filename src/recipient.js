const { agreement } = require('./web-provider');
const { text, encode, decode, concat } = require('./bytes');

async function mac(key, bytes) {
    const hmac = await crypto.subtle.importKey('raw', key, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    return crypto.subtle.sign('HMAC', hmac, bytes);
}

async function deriveKey(bytes, salt, info) {
    // Node caps HKDF info at 1024 bytes. RFC 5869 §2.2–3 with L=HashLen
    // needs exactly one expand block, retaining the entire authenticated header.
    if (info.length > 1024) {
        const prk = await mac(salt, bytes);
        const raw = await mac(prk, concat(info, Uint8Array.of(1)));
        return crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
    }
    const base = await crypto.subtle.importKey('raw', bytes, 'HKDF', false, ['deriveKey']);
    return crypto.subtle.deriveKey(
        { name: 'HKDF', hash: 'SHA-256', salt, info },
        base,
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt', 'decrypt']
    );
}

async function encapsulate(api, suite, pub) {
    if (!agreement.has(suite)) return api.encapsulate(pub);
    const pair = await api.generate();
    return { ciphertext: pair.publicKey, sharedKey: await api.derive(pair.privateKey, pub) };
}

function checkCiphertext(suite, bytes) {
    const sizes = { xwing10: 1120, mlkem768: 1088 };
    if (sizes[suite] && bytes.length !== sizes[suite]) throw new Error('Invalid encapsulation');
}

module.exports = function recipient(read, resolve) {
    async function apiFor(key) {
        return (await resolve(key.suite))[0].api;
    }
    async function seal(prefix, key, bytes) {
        const {
            parts: [pub]
        } = read(key, 'public', 'recipient');
        const { ciphertext, sharedKey } = await encapsulate(await apiFor(key), key.suite, pub);
        const iv = crypto.getRandomValues(new Uint8Array(12));
        const header = [prefix, key.suite, encode(ciphertext), encode(iv)].join('.');
        const additionalData = text(header);
        const secret = await deriveKey(sharedKey, iv, additionalData);
        const body = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData }, secret, bytes);
        return header + '.' + encode(new Uint8Array(body));
    }
    async function open(prefix, key, record) {
        const {
            parts: [priv]
        } = read(key, 'private', 'recipient');
        const api = await apiFor(key);
        try {
            const fields = record.split('.');
            if (fields.length !== 5 || fields[0] !== prefix || fields[1] !== key.suite)
                throw new Error('Invalid header');
            const [enc, iv, body] = fields.slice(2).map(decode);
            if (iv.length !== 12 || body.length < 16) throw new Error('Invalid length');
            if (prefix === 'sfetw1' && body.length !== 48) throw new Error('Invalid wrapped key');
            checkCiphertext(key.suite, enc);
            const shared = agreement.has(key.suite)
                ? await api.derive(priv, enc)
                : await api.decapsulate(priv, enc);
            const additionalData = text(fields.slice(0, 4).join('.'));
            const secret = await deriveKey(shared, iv, additionalData);
            return new Uint8Array(
                await crypto.subtle.decrypt({ name: 'AES-GCM', iv, additionalData }, secret, body)
            );
        } catch {
            // Hide which part of an untrusted envelope failed.
            throw new Error('Cannot open recipient record');
        }
    }
    async function derive(priv, pub, salt, context) {
        const a = read(priv, 'private', 'recipient');
        const b = read(pub, 'public', 'recipient');
        if (!agreement.has(priv.suite) || priv.suite !== pub.suite) throw new Error('Curve mismatch');
        if (!ArrayBuffer.isView(salt) || salt.BYTES_PER_ELEMENT !== 1 || !salt.length || !context)
            throw new Error('Salt and context required');
        const info = text(context);
        const nonce = new Uint8Array(salt);
        const api = await apiFor(priv);
        return deriveKey(await api.derive(a.parts[0], b.parts[0]), nonce, info);
    }
    const kem = {
        async encapsulate(key) {
            const state = read(key, 'public', 'recipient');
            if (key.suite !== 'mlkem768') throw new TypeError('ML-KEM required');
            return (await apiFor(key)).encapsulate(state.parts[0]);
        },
        async decapsulate(key, ciphertext) {
            const state = read(key, 'private', 'recipient');
            if (key.suite !== 'mlkem768') throw new TypeError('ML-KEM required');
            checkCiphertext(key.suite, ciphertext);
            return (await apiFor(key)).decapsulate(state.parts[0], ciphertext);
        }
    };
    return {
        kem,
        agreement: { derive },
        recipient: {
            async encrypt(key, message) {
                return seal('sfetr1', key, text(message));
            },
            async decrypt(key, record) {
                return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(
                    await open('sfetr1', key, record)
                );
            },
            async wrap(key, bytes) {
                if (!ArrayBuffer.isView(bytes) || bytes.BYTES_PER_ELEMENT !== 1 || bytes.length !== 32)
                    throw new Error('Expected AES-256 bytes');
                return seal('sfetw1', key, new Uint8Array(bytes));
            },
            unwrap: (key, record) => open('sfetw1', key, record)
        }
    };
};
