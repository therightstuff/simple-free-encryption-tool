import sfet from '../index.js';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { ml_kem768_x25519 as xwing } from '@noble/post-quantum/hybrid.js';
import { ml_kem768 as kem } from '@noble/post-quantum/ml-kem.js';
import { ml_dsa65 as dsa } from '@noble/post-quantum/ml-dsa.js';
import vectors from './fixtures/known-answers.json' with { type: 'json' };
import { webProvider } from '../src/web-provider.js';
import nodeProvider from '../src/node-provider.js';
import noble from '../src/noble.js';

const { suites } = sfet;
const bytes = hex => Uint8Array.from(Buffer.from(hex, 'hex'));
const hex = data => Buffer.from(data).toString('hex');
const hash = data => createHash('sha256').update(data).digest('hex');
const plugin = await noble();

// https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-10
// First vector. expectedSs is the published shared secret (ss). Fixtures use SHA-256 over decoded pk and ct to keep the file small.
const vector = vectors.xwing;
const seed = bytes(vector.seed);
const { publicKey } = xwing.keygen(seed);
assert.equal(hash(publicKey), vector.publicHash);
const { cipherText, sharedSecret } = xwing.encapsulate(publicKey, bytes(vector.eseed));
assert.equal(hash(cipherText), vector.cipherHash);
assert.equal(hex(sharedSecret), vector.expectedSs);
assert.equal(hex(await plugin.suites[suites.XWING_10].decapsulate(seed, cipherText)), vector.expectedSs);

// https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files
// ML-KEM-keyGen-FIPS203 and ML-DSA-keyGen-FIPS204 internalProjection.json,
// group 2, test case 26. Hash decoded ek/dk and pk/sk respectively. KEM seed = d || z.
function checkKeygen(algorithm, sample) {
    const pair = algorithm.keygen(bytes(sample.seed));
    assert.equal(hash(pair.publicKey), sample.publicHash);
    assert.equal(hash(pair.secretKey), sample.privateHash);
    return pair.publicKey;
}
const kemKey = checkKeygen(kem, vectors.kem);
const dsaKey = checkKeygen(dsa, vectors.dsa);
const { ciphertext, sharedKey } = await plugin.suites[suites.ML_KEM_768].encapsulate(kemKey);
const message = bytes('010203');
const signature = await plugin.suites[suites.ML_DSA_65].sign(bytes(vectors.dsa.seed), message);
const web = { [suites.ML_KEM_768]: webProvider(suites.ML_KEM_768), [suites.ML_DSA_65]: webProvider(suites.ML_DSA_65) };
await Promise.all([web, nodeProvider.suites, plugin.suites].map(async provider => {
    const recovered = await provider[suites.ML_KEM_768].decapsulate(bytes(vectors.kem.seed), ciphertext);
    assert.equal(hex(recovered), hex(sharedKey));
    assert.ok(await provider[suites.ML_DSA_65].verify(dsaKey, message, signature));
    const signed = await provider[suites.ML_DSA_65].sign(bytes(vectors.dsa.seed), message);
    assert.ok(await plugin.suites[suites.ML_DSA_65].verify(dsaKey, message, signed));
}));

// RFC 7748 §6.1 and RFC 8032 §7.1 test 1, wrapped in RFC 8410 DER.
const alice = bytes('302e020100300506032b656e04220420' +
    '77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a');
const bob = bytes('302a300506032b656e032100' +
    'de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f');
assert.equal(hex(await webProvider(suites.X25519).derive(alice, bob)),
    '4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742');
const ed = webProvider(suites.ED25519);
const signing = bytes('302e020100300506032b657004220420' +
    '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60');
const verifying = bytes('302a300506032b6570032100' +
    'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a');
const empty = new Uint8Array();
const signed = await ed.sign(signing, empty);
assert.equal(hex(signed), 'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155' +
    '5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b');
assert.ok(await ed.verify(verifying, empty, signed));
console.log('X-Wing draft 10, NIST ACVP key generation and RFC curve vectors passed.');
