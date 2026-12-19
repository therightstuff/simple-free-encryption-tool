function encode(bytes) {
    let text = '';
    for (let i = 0; i < bytes.length; i += 8192) text += String.fromCodePoint(...bytes.subarray(i, i + 8192));
    return btoa(text).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
}

function decode(value) {
    if (typeof value !== 'string' || !value) throw new TypeError('Expected encoded bytes');
    const bytes = Uint8Array.from(atob(value.replaceAll('-', '+').replaceAll('_', '/')), (c) => c.codePointAt(0));
    if (encode(bytes) !== value) throw new Error('Noncanonical encoding');
    return bytes;
}

function text(value) {
    if (typeof value !== 'string' || /[\uD800-\uDFFF]/u.test(value)) throw new TypeError('Expected valid text');
    return new TextEncoder().encode(value);
}

function concat(...parts) {
    const out = new Uint8Array(parts.reduce((n, part) => n + part.length, 0));
    let i = 0;
    for (const part of parts) {
        out.set(part, i);
        i += part.length;
    }
    return out;
}

module.exports = { encode, decode, text, concat };
