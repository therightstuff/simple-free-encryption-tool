const { suites, signing, dualComponents } = require('./suites');
const { visibility: keyVisibility, purpose: keyPurpose } = require('./key-roles');
const { encode, decode } = require('./bytes');
const sizes = { [suites.ML_KEM_768]: [1184, 64], [suites.ML_DSA_65]: [1952, 32], [suites.XWING_10]: [1216, 32] };

async function validate(suite, api, bytes, secret) {
    const size = sizes[suite]?.[Number(secret)];
    if (size && bytes.length !== size) throw new Error('Invalid key length');
    await api.validate?.(bytes, secret);
    // A valid length alone does not establish a usable KEM public key.
    // Delegate coefficient and point checks to the same provider as delivery.
    if (!secret && (suite === suites.ML_KEM_768 || suite === suites.XWING_10)) await api.encapsulate(bytes);
    if (!secret && suite === suites.X25519) await api.derive((await api.generate()).privateKey, bytes);
}

module.exports = function keyStore(resolve) {
    const data = new WeakMap();
    function save(suite, visibility, parts, extractable, publicParts) {
        const purpose = signing.has(suite) ? keyPurpose.SIGNATURE : keyPurpose.RECIPIENT;
        const handle = Object.freeze({ suite, visibility, purpose });
        data.set(handle, { parts, extractable, publicParts });
        return handle;
    }
    function read(handle, visibility, purpose) {
        if (!data.has(handle) || handle.visibility !== visibility || handle.purpose !== purpose)
            throw new TypeError('Wrong key or purpose');
        return data.get(handle);
    }
    async function generate(suite, { extractable = false } = {}) {
        const providers = await resolve(suite);
        const pairs = await Promise.all(providers.map((p) => p.api.generate()));
        const pubs = pairs.map((p) => p.publicKey);
        return {
            publicKey: save(suite, keyVisibility.PUBLIC, pubs, true),
            privateKey: save(
                suite,
                keyVisibility.PRIVATE,
                pairs.map((p) => p.privateKey),
                extractable === true,
                pubs
            )
        };
    }
    function exportKey(key) {
        const state = data.get(key);
        if (!state?.extractable) throw new Error('Key export disabled');
        const { suite, purpose, visibility } = key;
        const record = { version: 1, suite, purpose, visibility, components: state.parts.map(encode) };
        // Dual signatures bind both public keys. Retain them with the private pair.
        if (suite === suites.DUAL_1 && visibility === keyVisibility.PRIVATE)
            record.publicComponents = state.publicParts.map(encode);
        return record;
    }
    async function importKey(
        { version, suite, purpose, visibility, components, publicComponents },
        { extractable = false } = {}
    ) {
        const secret = visibility === keyVisibility.PRIVATE;
        const expected = signing.has(suite) ? keyPurpose.SIGNATURE : keyPurpose.RECIPIENT;
        if (version !== 1 || (!secret && visibility !== keyVisibility.PUBLIC) || purpose !== expected)
            throw new Error('Invalid key metadata');
        const count = suite === suites.DUAL_1 ? 2 : 1;
        if (!Array.isArray(components) || components.length !== count) throw new Error('Invalid components');
        const parts = Array.from(components, decode);
        const paired = count === 2 && secret;
        if (paired && (!Array.isArray(publicComponents) || publicComponents.length !== 2))
            throw new Error('Invalid public components');
        const pubs = paired ? publicComponents.map(decode) : undefined;
        const selected = await resolve(suite);
        await Promise.all(
            selected.map(async ({ api }, i) => {
                const type = count === 1 ? suite : dualComponents[i];
                await validate(type, api, parts[i], secret);
                if (pubs) {
                    await validate(type, api, pubs[i], false);
                    const test = crypto.getRandomValues(new Uint8Array(32));
                    if (!(await api.verify(pubs[i], test, await api.sign(parts[i], test))))
                        throw new Error('Mismatched key pair');
                }
            })
        );
        return save(suite, visibility, parts, !secret || extractable === true, pubs);
    }
    return { read, keys: { generate, exportKey, importKey, isKey: (key) => data.has(key) } };
};
