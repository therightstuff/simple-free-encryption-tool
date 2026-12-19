// Native API identifiers have different spellings and stability guarantees from stored suites.
const algorithms = Object.freeze({
    AES_GCM: 'AES-GCM',
    HMAC: 'HMAC',
    HKDF: 'HKDF',
    SHA_256: 'SHA-256',
    SHA_384: 'SHA-384',
    RSA_OAEP: 'RSA-OAEP',
    X25519: 'X25519',
    ED25519: 'Ed25519',
    ML_KEM_768: 'ML-KEM-768',
    ML_DSA_65: 'ML-DSA-65',
    ECDH: 'ECDH',
    ECDSA: 'ECDSA'
});
const keyFormats = Object.freeze({
    SPKI: 'spki',
    PKCS8: 'pkcs8',
    RAW: 'raw',
    PUBLIC: 'raw-public',
    SEED: 'raw-seed',
    DER: 'der'
});
const usages = Object.freeze({
    DERIVE_KEY: 'deriveKey',
    DERIVE_BITS: 'deriveBits',
    ENCAPSULATE_BITS: 'encapsulateBits',
    DECAPSULATE_BITS: 'decapsulateBits'
});
module.exports = { algorithms, keyFormats, usages };
