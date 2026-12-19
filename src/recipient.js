const { algorithms, keyFormats, usages } = require('./native-crypto');
const { suites, agreement } = require('./suites');
const operations = require('./operations');
const { visibility: keyVisibility, purpose: keyPurpose } = require('./key-roles');
const { text, encode, decode, concat } = require('./bytes');

const prefixes = Object.freeze({ TEXT: 'sfetr1', WRAPPED_KEY: 'sfetw1' });

async function mac(key, bytes) {
    const hmac = await crypto.subtle.importKey(
        keyFormats.RAW,
        key,
        { name: algorithms.HMAC, hash: algorithms.SHA_256 },
        false,
        [operations.SIGN]
    );
    return crypto.subtle.sign(algorithms.HMAC, hmac, bytes);
}

async function deriveKey(bytes, salt, info) {
    // Node caps HKDF info at 1024 bytes. RFC 5869 §2.2–3 with L=HashLen
    // needs exactly one expand block, retaining the entire authenticated header.
    if (info.length > 1024) {
        const prk = await mac(salt, bytes);
        const raw = await mac(prk, concat(info, Uint8Array.of(1)));
        return crypto.subtle.importKey(keyFormats.RAW, raw, algorithms.AES_GCM, false, [
            operations.ENCRYPT,
            operations.DECRYPT
        ]);
    }
    const base = await crypto.subtle.importKey(keyFormats.RAW, bytes, algorithms.HKDF, false, [usages.DERIVE_KEY]);
    return crypto.subtle.deriveKey(
        { name: algorithms.HKDF, hash: algorithms.SHA_256, salt, info },
        base,
        { name: algorithms.AES_GCM, length: 256 },
        false,
        [operations.ENCRYPT, operations.DECRYPT]
    );
}

async function encapsulate(api, suite, pub) {
    if (!agreement.has(suite)) return api.encapsulate(pub);
    const pair = await api.generate();
    return { ciphertext: pair.publicKey, sharedKey: await api.derive(pair.privateKey, pub) };
}

function checkCiphertext(suite, bytes) {
    const sizes = { [suites.XWING_10]: 1120, [suites.ML_KEM_768]: 1088 };
    if (sizes[suite] && bytes.length !== sizes[suite]) throw new Error('Invalid encapsulation');
}

module.exports = function recipient(read, resolve) {
    async function apiFor(key) {
        return (await resolve(key.suite))[0].api;
    }
    async function seal(prefix, key, bytes) {
        const {
            parts: [pub]
        } = read(key, keyVisibility.PUBLIC, keyPurpose.RECIPIENT);
        const { ciphertext, sharedKey } = await encapsulate(await apiFor(key), key.suite, pub);
        const iv = crypto.getRandomValues(new Uint8Array(12));
        const header = [prefix, key.suite, encode(ciphertext), encode(iv)].join('.');
        const additionalData = text(header);
        const secret = await deriveKey(sharedKey, iv, additionalData);
        const body = await crypto.subtle.encrypt({ name: algorithms.AES_GCM, iv, additionalData }, secret, bytes);
        return header + '.' + encode(new Uint8Array(body));
    }
    async function open(prefix, key, record) {
        const {
            parts: [priv]
        } = read(key, keyVisibility.PRIVATE, keyPurpose.RECIPIENT);
        const api = await apiFor(key);
        try {
            const fields = record.split('.');
            if (fields.length !== 5 || fields[0] !== prefix || fields[1] !== key.suite)
                throw new Error('Invalid header');
            const [enc, iv, body] = fields.slice(2).map(decode);
            if (iv.length !== 12 || body.length < 16) throw new Error('Invalid length');
            if (prefix === prefixes.WRAPPED_KEY && body.length !== 48) throw new Error('Invalid wrapped key');
            checkCiphertext(key.suite, enc);
            const shared = agreement.has(key.suite)
                ? await api.derive(priv, enc)
                : await api.decapsulate(priv, enc);
            const additionalData = text(fields.slice(0, 4).join('.'));
            const secret = await deriveKey(shared, iv, additionalData);
            return new Uint8Array(
                await crypto.subtle.decrypt({ name: algorithms.AES_GCM, iv, additionalData }, secret, body)
            );
        } catch {
            // Hide which part of an untrusted envelope failed.
            throw new Error('Cannot open recipient record');
        }
    }
    async function derive(priv, pub, salt, context) {
        const a = read(priv, keyVisibility.PRIVATE, keyPurpose.RECIPIENT);
        const b = read(pub, keyVisibility.PUBLIC, keyPurpose.RECIPIENT);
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
            const state = read(key, keyVisibility.PUBLIC, keyPurpose.RECIPIENT);
            if (key.suite !== suites.ML_KEM_768) throw new TypeError('ML-KEM required');
            return (await apiFor(key)).encapsulate(state.parts[0]);
        },
        async decapsulate(key, ciphertext) {
            const state = read(key, keyVisibility.PRIVATE, keyPurpose.RECIPIENT);
            if (key.suite !== suites.ML_KEM_768) throw new TypeError('ML-KEM required');
            checkCiphertext(key.suite, ciphertext);
            return (await apiFor(key)).decapsulate(state.parts[0], ciphertext);
        }
    };
    return {
        kem,
        agreement: { derive },
        recipient: {
            async encrypt(key, message) {
                return seal(prefixes.TEXT, key, text(message));
            },
            async decrypt(key, record) {
                return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(
                    await open(prefixes.TEXT, key, record)
                );
            },
            async wrap(key, bytes) {
                if (!ArrayBuffer.isView(bytes) || bytes.BYTES_PER_ELEMENT !== 1 || bytes.length !== 32)
                    throw new Error('Expected AES-256 bytes');
                return seal(prefixes.WRAPPED_KEY, key, new Uint8Array(bytes));
            },
            unwrap: (key, record) => open(prefixes.WRAPPED_KEY, key, record)
        }
    };
};
