const { text, encode, decode, concat } = require('./bytes');

function frame(bytes) {
    const length = new Uint8Array(4);
    new DataView(length.buffer).setUint32(0, bytes.length);
    return concat(length, bytes);
}
function payload(suite, pubs, message) {
    if (suite !== 'dual1') return text(message);
    return concat(text('sfet-dual1\0'), ...pubs.map(frame), text(message));
}

module.exports = function signatures(read, resolve) {
    async function sign(key, message) {
        const { parts, publicParts } = read(key, 'private', 'signature');
        const input = payload(key.suite, publicParts, message);
        const selected = await resolve(key.suite);
        const result = await Promise.all(selected.map(({ api }, i) => api.sign(parts[i], input)));
        const encoded = result.map(encode).join('.');
        return key.suite === 'dual1' ? 'sfets1.dual1.' + encoded : encoded;
    }
    async function verify(key, message, signature) {
        const { parts } = read(key, 'public', 'signature');
        const input = payload(key.suite, parts, message);
        const selected = await resolve(key.suite);
        if (typeof signature !== 'string') return false;
        const fields = signature.split('.');
        if (key.suite === 'dual1' && fields.splice(0, 2).join('.') !== 'sfets1.dual1') return false;
        if (fields.length !== parts.length) return false;
        try {
            const checks = await Promise.all(
                selected.map(({ api }, i) => api.verify(parts[i], input, decode(fields[i])))
            );
            return checks.every((ok) => ok === true);
        } catch {
            // Invalid signature encodings can cause provider exceptions.
            return false;
        }
    }
    return { sign, verify };
};
