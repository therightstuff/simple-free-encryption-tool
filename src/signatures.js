const { suites } = require('./suites');
const { visibility: keyVisibility, purpose: keyPurpose } = require('./key-roles');
const { text, encode, decode, concat } = require('./bytes');
const dualHeader = 'sfets1.' + suites.DUAL_1;
const dualDomain = text('sfet-' + suites.DUAL_1 + '\0');

function frame(bytes) {
    const length = new Uint8Array(4);
    new DataView(length.buffer).setUint32(0, bytes.length);
    return concat(length, bytes);
}
function payload(suite, pubs, message) {
    if (suite !== suites.DUAL_1) return text(message);
    return concat(dualDomain, ...pubs.map(frame), text(message));
}

module.exports = function signatures(read, resolve) {
    async function sign(key, message) {
        const { parts, publicParts } = read(key, keyVisibility.PRIVATE, keyPurpose.SIGNATURE);
        const input = payload(key.suite, publicParts, message);
        const selected = await resolve(key.suite);
        const result = await Promise.all(selected.map(({ api }, i) => api.sign(parts[i], input)));
        const encoded = result.map(encode).join('.');
        return key.suite === suites.DUAL_1 ? dualHeader + '.' + encoded : encoded;
    }
    async function verify(key, message, signature) {
        const { parts } = read(key, keyVisibility.PUBLIC, keyPurpose.SIGNATURE);
        const input = payload(key.suite, parts, message);
        const selected = await resolve(key.suite);
        if (typeof signature !== 'string') return false;
        const fields = signature.split('.');
        if (key.suite === suites.DUAL_1 && fields.splice(0, 2).join('.') !== dualHeader) return false;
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
