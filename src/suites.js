// These values are serialized. A new wire revision needs its own identifier.
const suites = Object.freeze({
    X25519: 'x25519',
    ED25519: 'ed25519',
    P256: 'p256',
    P384: 'p384',
    ECDSA_256: 'ecdsa256',
    ECDSA_384: 'ecdsa384',
    ML_KEM_768: 'mlkem768',
    ML_DSA_65: 'mldsa65',
    DUAL_1: 'dual1',
    XWING_10: 'xwing10'
});

const dualComponents = Object.freeze([suites.ED25519, suites.ML_DSA_65]);
const signing = new Set([...dualComponents, suites.ECDSA_256, suites.ECDSA_384, suites.DUAL_1]);
const agreement = new Set([suites.P256, suites.P384, suites.X25519]);
const experimental = new Set([suites.ML_KEM_768, suites.ML_DSA_65, suites.DUAL_1, suites.XWING_10]);

module.exports = { suites, dualComponents, signing, agreement, experimental };
