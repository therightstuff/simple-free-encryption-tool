// Optional peer. Keep all imports out of the default browser and Node graphs.
module.exports = async function noble() {
    const [hybrid, kem, dsa] = await Promise.all([
        import('@noble/post-quantum/hybrid.js'),
        import('@noble/post-quantum/ml-kem.js'),
        import('@noble/post-quantum/ml-dsa.js')
    ]);
    function adapter(algorithm) {
        return {
            generate() {
                const seed = crypto.getRandomValues(new Uint8Array(algorithm.lengths.seed));
                return { publicKey: algorithm.keygen(seed).publicKey, privateKey: seed };
            },
            encapsulate(key) {
                const { cipherText, sharedSecret } = algorithm.encapsulate(key);
                return { ciphertext: cipherText, sharedKey: sharedSecret };
            },
            decapsulate(seed, ciphertext) {
                return algorithm.decapsulate(ciphertext, algorithm.keygen(seed).secretKey);
            },
            sign(seed, message) {
                return algorithm.sign(message, algorithm.keygen(seed).secretKey);
            },
            verify(key, message, signature) {
                return algorithm.verify(signature, message, key);
            }
        };
    }
    return {
        name: 'Noble',
        suites: {
            xwing10: adapter(hybrid.ml_kem768_x25519),
            mlkem768: adapter(kem.ml_kem768),
            mldsa65: adapter(dsa.ml_dsa65)
        }
    };
};
