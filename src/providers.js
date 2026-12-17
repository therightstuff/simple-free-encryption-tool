const { webProvider, signing, agreement, suites } = require('./web-provider');
const { encode } = require('./bytes');

async function works(suite, api) {
    try {
        const { publicKey, privateKey } = await api.generate();
        const sample = new Uint8Array([1]);
        if (signing.has(suite)) return await api.verify(publicKey, sample, await api.sign(privateKey, sample));
        if (agreement.has(suite)) {
            const peer = await api.generate();
            return (
                encode(await api.derive(privateKey, peer.publicKey)) ===
                encode(await api.derive(peer.privateKey, publicKey))
            );
        }
        const { sharedKey, ciphertext } = await api.encapsulate(publicKey);
        return (
            sharedKey.length === 32 && encode(sharedKey) === encode(await api.decapsulate(privateKey, ciphertext))
        );
    } catch {
        // Only a disposable capability probe can select another implementation.
        return false;
    }
}

function providers(extras, node) {
    const names = new Set(['Web Crypto', 'node:crypto']);
    for (const plugin of extras) {
        if (!plugin?.name || !plugin.suites || names.has(plugin.name))
            throw new Error('Invalid or duplicate provider');
        names.add(plugin.name);
    }
    const cache = new Map();
    const plugins = [node, ...extras].filter(Boolean);
    async function probe(suite) {
        const native = webProvider(suite);
        if (native && (await works(suite, native))) return { api: native, name: 'Web Crypto' };
        for (const plugin of plugins) {
            const api = plugin.suites[suite];
            // Respect provider precedence without exposing work to unselected plugins.
            // eslint-disable-next-line no-await-in-loop
            if (api && (await works(suite, api))) return { api, name: plugin.name };
        }
        return null;
    }
    function select(suite) {
        if (!cache.has(suite)) cache.set(suite, probe(suite));
        return cache.get(suite);
    }
    async function resolve(suite) {
        if (!suites.includes(suite)) throw new Error('Unknown suite');
        const parts = suite === 'dual1' ? ['ed25519', 'mldsa65'] : [suite];
        const result = await Promise.all(parts.map(select));
        if (result.includes(null))
            throw Object.assign(new Error('Unavailable suite. Check runtime or register a local provider.'), {
                code: 'ERR_UNSUPPORTED_SUITE'
            });
        return result;
    }
    async function capabilities() {
        const rows = await Promise.all(
            suites.map(async (suite) => {
                const selected = await resolve(suite).catch(() => null);
                const provider = selected ? [...new Set(selected.map((p) => p.name))].join(' + ') : null;
                const operations = signing.has(suite) ? ['sign', 'verify'] : ['encrypt', 'decrypt'];
                if (agreement.has(suite)) operations.push('derive');
                if (suite === 'mlkem768') operations.push('encapsulate', 'decapsulate');
                return operations.map((operation) => ({
                    suite,
                    operation,
                    available: !!selected,
                    provider,
                    experimental: ['mlkem768', 'mldsa65', 'dual1', 'xwing10'].includes(suite)
                }));
            })
        );
        return rows.flat();
    }
    return { resolve, capabilities };
}
module.exports = providers;
