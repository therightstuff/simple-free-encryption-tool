const { algorithms, keyFormats } = require('./native-crypto');
const operations = require('./operations');
const NodeRSA = require('node-rsa').default;

const legacy = Object.freeze({ below: 2048, status: 'legacy', code: 'RSA_LEGACY' });
const discouraged = Object.freeze({ below: 3072, status: 'discouraged', code: 'RSA_DISCOURAGED' });
const upgradeAdvised = Object.freeze({ below: 4096, status: 'upgrade-advised', code: 'RSA_UPGRADE' });
const preferredClassical = Object.freeze({ below: Infinity, status: 'preferred-classical', code: null });
const bands = [legacy, discouraged, upgradeAdvised, preferredClassical];
const rsaPem = Object.freeze({ PRIVATE: 'pkcs8-private-pem', PUBLIC: 'pkcs8-public-pem' });
const hybridRecommendation = 'X-Wing';
const classicalRecommendation = 'RSA-4096';

function assessment(bits) {
    const { status, code } = bands.find(band => bits < band.below);
    const recommendations = code ? [classicalRecommendation, hybridRecommendation] : [hybridRecommendation];
    return { bits, status, code, recommendations, quantumResistant: false };
}

function createRsa() {
    const warned = new Set();
    function advise(operation, bits) {
        const { code } = assessment(bits);
        const id = operation + code;
        if (!code || warned.has(id)) return;
        warned.add(id);
        console.warn(code, operation, bits, 'bit RSA. Upgrade to RSA-4096 or hybrid X-Wing.');
    }

    async function decrypt(privateKey, message, exact) {
        const keyObj = await globalThis.crypto.subtle.importKey(
            keyFormats.PKCS8,
            pemToDer(privateKey),
            { name: algorithms.RSA_OAEP, hash: algorithms.SHA_256 },
            false,
            [operations.DECRYPT]
        );
        advise(operations.DECRYPT, keyObj.algorithm.modulusLength);
        const msgBytes = Uint8Array.from(atob(message), c => c.codePointAt(0));
        const decrypted = await globalThis.crypto.subtle.decrypt(
            { name: algorithms.RSA_OAEP }, keyObj, msgBytes
        );
        return new TextDecoder('utf-8', { fatal: exact, ignoreBOM: exact }).decode(decrypted);
    }

    const rsa = {
        inspectKey(pem) {
            if (typeof pem !== 'string' || !pem.startsWith('-----BEGIN ')) throw new TypeError('RSA PEM required');
            return assessment(new NodeRSA(pem).getKeySize());
        },

        INVALID_CALL_WITHOUT_KEYSIZE: 'generateKeys called without keySize argument',
        INVALID_CALL_WITH_INVALID_KEYSIZE: 'Key size must be a number and a multiple of 8.',

        // both parameters must be strings, publicKey PEM formatted
        encrypt: async function (publicKey, message) {
            const keyObj = await globalThis.crypto.subtle.importKey(
                keyFormats.SPKI,
                pemToDer(publicKey),
                { name: algorithms.RSA_OAEP, hash: algorithms.SHA_256 },
                false,
                [operations.ENCRYPT]
            );
            advise(operations.ENCRYPT, keyObj.algorithm.modulusLength);
            const msgBytes = new TextEncoder().encode(message);
            const encrypted = await globalThis.crypto.subtle.encrypt(
                { name: algorithms.RSA_OAEP }, keyObj, msgBytes
            );
            return btoa(String.fromCodePoint(...new Uint8Array(encrypted)));
        },

        // both parameters must be strings, privateKey PEM formatted
        decrypt: (privateKey, message) => decrypt(privateKey, message, false),
        decryptExact: (privateKey, message) => decrypt(privateKey, message, true),

        // generate PEM formatted public / private key pair asynchronously
        generateKeys: function (keySize, next) {
            return new Promise((resolve, reject) => {
                try {
                    if (!keySize) {
                        throw new Error(rsa.INVALID_CALL_WITHOUT_KEYSIZE);
                    }
                    keySize = Number(keySize);
                    if (Number.isNaN(keySize) || keySize % 8 !== 0) {
                        throw new Error(rsa.INVALID_CALL_WITH_INVALID_KEYSIZE);
                    }
                    const startTime = Date.now();
                    let key = new NodeRSA({ b: keySize });
                    const endTime = Date.now();
                    advise(operations.GENERATE_KEYS, key.getKeySize());
                    const keys = {
                        keySize: keySize,
                        time: endTime - startTime,
                        private: key.exportKey(rsaPem.PRIVATE),
                        public: key.exportKey(rsaPem.PUBLIC)
                    };
                    if (next) {
                        next(null, keys);
                    }
                    return resolve(keys);
                } catch (error) {
                    if (next) {
                        next(error);
                    }
                    return reject(error);
                }
            });
        },

        sign: function(privateKey, message) {
            let key = new NodeRSA(privateKey);
            advise(operations.SIGN, key.getKeySize());
            return key.sign(message, 'base64');
        },

        verify: function(publicKey, message, signature) {
            let key = new NodeRSA(publicKey);
            advise(operations.VERIFY, key.getKeySize());
            return key.verify(message, signature, 'utf8', 'base64');
        }
    };
    return rsa;
}

function pemToDer(pem) {
    const b64 = pem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
    const binary = atob(b64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.codePointAt(i);
    return bytes.buffer;
}

module.exports = Object.assign(createRsa(), { createRsa });
