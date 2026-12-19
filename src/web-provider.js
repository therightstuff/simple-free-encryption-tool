const { algorithms, keyFormats, usages } = require('./native-crypto');
const { suites, agreement } = require('./suites');
const operations = require('./operations');
const namedCurves = Object.freeze({ P256: 'P-256', P384: 'P-384' });
const curves = {
    [suites.X25519]: { name: algorithms.X25519 },
    [suites.ED25519]: { name: algorithms.ED25519 },
    [suites.P256]: { name: algorithms.ECDH, namedCurve: namedCurves.P256 },
    [suites.P384]: { name: algorithms.ECDH, namedCurve: namedCurves.P384 },
    [suites.ECDSA_256]: { name: algorithms.ECDSA, namedCurve: namedCurves.P256 },
    [suites.ECDSA_384]: { name: algorithms.ECDSA, namedCurve: namedCurves.P384 }
};
const ml = {
    [suites.ML_KEM_768]: { name: algorithms.ML_KEM_768 },
    [suites.ML_DSA_65]: { name: algorithms.ML_DSA_65 }
};

function webProvider(suite) {
    const subtle = globalThis.crypto?.subtle;
    const algorithm = curves[suite] || ml[suite];
    if (!algorithm || !subtle) return null;
    const signAlgorithm =
        algorithm.name === algorithms.ECDSA
            ? {
                  name: algorithms.ECDSA,
                  hash: suite === suites.ECDSA_256 ? algorithms.SHA_256 : algorithms.SHA_384
              }
            : algorithm;
    const formats = ml[suite] ? [keyFormats.PUBLIC, keyFormats.SEED] : [keyFormats.SPKI, keyFormats.PKCS8];
    const keyUsages = agreement.has(suite) ? [[], [usages.DERIVE_BITS]] : [[operations.VERIFY], [operations.SIGN]];
    if (suite === suites.ML_KEM_768) keyUsages.splice(0, 2, [usages.ENCAPSULATE_BITS], [usages.DECAPSULATE_BITS]);
    const load = (bytes, index) => subtle.importKey(formats[index], bytes, algorithm, false, keyUsages[index]);
    return {
        async generate() {
            const pair = await subtle.generateKey(algorithm, true, keyUsages.flat());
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
                suite === suites.P384 ? 384 : 256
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

module.exports = { webProvider };
