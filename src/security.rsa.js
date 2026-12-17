const NodeRSA = require('node-rsa').default;

const bands = [
    [2048, 'legacy', 'RSA_LEGACY'],
    [3072, 'discouraged', 'RSA_DISCOURAGED'],
    [4096, 'upgrade-advised', 'RSA_UPGRADE'],
    [Infinity, 'preferred-classical', null]
];

function assessment(bits) {
    const [, status, code] = bands.find(([limit]) => bits < limit);
    const recommendations = code ? ['RSA-4096', 'X-Wing'] : ['X-Wing'];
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
            'pkcs8',
            pemToDer(privateKey),
            { name: 'RSA-OAEP', hash: 'SHA-256' },
            false,
            ['decrypt']
        );
        advise('decrypt', keyObj.algorithm.modulusLength);
        const msgBytes = Uint8Array.from(atob(message), c => c.codePointAt(0));
        const decrypted = await globalThis.crypto.subtle.decrypt(
            { name: 'RSA-OAEP' }, keyObj, msgBytes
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
                'spki',
                pemToDer(publicKey),
                { name: 'RSA-OAEP', hash: 'SHA-256' },
                false,
                ['encrypt']
            );
            advise('encrypt', keyObj.algorithm.modulusLength);
            const msgBytes = new TextEncoder().encode(message);
            const encrypted = await globalThis.crypto.subtle.encrypt(
                { name: 'RSA-OAEP' }, keyObj, msgBytes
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
                    advise('generateKeys', key.getKeySize());
                    const keys = {
                        keySize: keySize,
                        time: endTime - startTime,
                        private: key.exportKey('pkcs8-private-pem'),
                        public: key.exportKey('pkcs8-public-pem')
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
            advise('sign', key.getKeySize());
            return key.sign(message, 'base64');
        },

        verify: function(publicKey, message, signature) {
            let key = new NodeRSA(publicKey);
            advise('verify', key.getKeySize());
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
