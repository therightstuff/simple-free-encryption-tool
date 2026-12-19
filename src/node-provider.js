const providerNames = require('./provider-names');
const { keyFormats } = require('./native-crypto');
const { suites } = require('./suites');
const native = require('node:crypto');

// Fixed DER headers for seed-only PKCS8 and SPKI (ML-KEM-768 and ML-DSA-65).
// This adapter is probed only where Web Crypto lacks the corresponding operation.
function adapter(signing) {
    const privateHeader = signing
        ? '3034020100300b060960864801650304031204228020'
        : '3054020100300b060960864801650304040204428040';
    const publicHeader = signing
        ? '308207b2300b0609608648016503040312038207a100'
        : '308204b2300b0609608648016503040402038204a100';
    const load = (header, bytes, type) => ({
        key: Buffer.concat([Buffer.from(header, 'hex'), bytes]),
        format: keyFormats.DER,
        type
    });
    const secret = (seed) => native.createPrivateKey(load(privateHeader, seed, keyFormats.PKCS8));
    const pub = (bytes) => native.createPublicKey(load(publicHeader, bytes, keyFormats.SPKI));
    return {
        generate() {
            const privateKey = native.randomBytes(signing ? 32 : 64);
            const der = native
                .createPublicKey(secret(privateKey))
                .export({ format: keyFormats.DER, type: keyFormats.SPKI });
            if (!der.subarray(0, 22).equals(Buffer.from(publicHeader, 'hex')))
                throw new Error('Unexpected key format');
            return { privateKey, publicKey: der.subarray(22) };
        },
        sign: (seed, message) => native.sign(null, message, secret(seed)),
        verify: (key, message, sig) => native.verify(null, message, pub(key), sig),
        encapsulate: (key) => native.encapsulate(pub(key)),
        decapsulate: (seed, ciphertext) => native.decapsulate(secret(seed), ciphertext)
    };
}
module.exports = {
    name: providerNames.NODE,
    suites: { [suites.ML_KEM_768]: adapter(false), [suites.ML_DSA_65]: adapter(true) }
};
