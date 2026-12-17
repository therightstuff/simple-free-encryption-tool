const curves = {
    x25519: { name: 'X25519' },
    ed25519: { name: 'Ed25519' },
    p256: { name: 'ECDH', namedCurve: 'P-256' },
    p384: { name: 'ECDH', namedCurve: 'P-384' },
    ecdsa256: { name: 'ECDSA', namedCurve: 'P-256' },
    ecdsa384: { name: 'ECDSA', namedCurve: 'P-384' }
};
const ml = { mlkem768: { name: 'ML-KEM-768' }, mldsa65: { name: 'ML-DSA-65' } };
const signing = new Set(['ed25519', 'ecdsa256', 'ecdsa384', 'mldsa65', 'dual1']);
const agreement = new Set(['p256', 'p384', 'x25519']);
const suites = [...Object.keys(curves), ...Object.keys(ml), 'dual1', 'xwing10'];

function webProvider(suite) {
    const subtle = globalThis.crypto?.subtle;
    const algorithm = curves[suite] || ml[suite];
    if (!algorithm || !subtle) return null;
    const signAlgorithm =
        algorithm.name === 'ECDSA'
            ? { name: 'ECDSA', hash: suite === 'ecdsa256' ? 'SHA-256' : 'SHA-384' }
            : algorithm;
    const formats = ml[suite] ? ['raw-public', 'raw-seed'] : ['spki', 'pkcs8'];
    const usages = agreement.has(suite) ? [[], ['deriveBits']] : [['verify'], ['sign']];
    if (suite === 'mlkem768') usages.splice(0, 2, ['encapsulateBits'], ['decapsulateBits']);
    const load = (bytes, index) => subtle.importKey(formats[index], bytes, algorithm, false, usages[index]);
    return {
        async generate() {
            const pair = await subtle.generateKey(algorithm, true, usages.flat());
            const [pub, priv] = await Promise.all([
                subtle.exportKey(formats[0], pair.publicKey),
                subtle.exportKey(formats[1], pair.privateKey)
            ]);
            return { publicKey: new Uint8Array(pub), privateKey: new Uint8Array(priv) };
        },
        validate: (bytes, isPrivate) => load(bytes, Number(isPrivate)),
        async derive(priv, pub) {
            const publicKey = await load(pub, 0);
            const value = await subtle.deriveBits(
                { name: algorithm.name, public: publicKey },
                await load(priv, 1),
                suite === 'p384' ? 384 : 256
            );
            const bytes = new Uint8Array(value);
            if (!bytes.some(Boolean)) throw new Error('Invalid agreement');
            return bytes;
        },
        async sign(priv, message) {
            return new Uint8Array(await subtle.sign(signAlgorithm, await load(priv, 1), message));
        },
        async verify(pub, message, sig) {
            return subtle.verify(signAlgorithm, await load(pub, 0), sig, message);
        },
        async encapsulate(pub) {
            const result = await subtle.encapsulateBits(algorithm, await load(pub, 0));
            return { ciphertext: new Uint8Array(result.ciphertext), sharedKey: new Uint8Array(result.sharedKey) };
        },
        async decapsulate(priv, ciphertext) {
            return new Uint8Array(await subtle.decapsulateBits(algorithm, await load(priv, 1), ciphertext));
        }
    };
}

module.exports = { webProvider, signing, agreement, suites };
