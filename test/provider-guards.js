const native = require('node:crypto');
const { suites } = require('../src/suites');
const nodeProvider = require('../src/node-provider');
const { webProvider } = require('../src/web-provider');
const { algorithms, keyFormats } = require('../src/native-crypto');

afterEach(() => jest.restoreAllMocks());

test('Node rejects a different algorithm header before stripping the DER prefix', () => {
    // Substitute another real native key to simulate an incompatible provider export.
    const adapter = nodeProvider.suites[suites.ML_KEM_768];
    const signingAlgorithm = algorithms.ML_DSA_65.toLowerCase();
    const incompatible = native.generateKeyPairSync(signingAlgorithm).publicKey;
    const exportKey = jest.spyOn(incompatible, 'export');
    const createPublicKey = jest.spyOn(native, 'createPublicKey').mockReturnValueOnce(incompatible);
    expect(() => adapter.generate()).toThrow('Unexpected key format');
    expect(exportKey).toHaveBeenCalledWith({ format: keyFormats.DER, type: keyFormats.SPKI });
    expect(createPublicKey).toHaveBeenCalledTimes(1);
});

test('a provider returning all zero bytes cannot establish a shared key', async () => {
    const adapter = webProvider(suites.X25519);
    const alice = await adapter.generate();
    const bob = await adapter.generate();
    // Native engines may reject invalid points before returning bytes. Exercise the explicit result check.
    jest.spyOn(crypto.subtle, 'deriveBits').mockResolvedValueOnce(new ArrayBuffer(32));
    await expect(adapter.derive(alice.privateKey, bob.publicKey)).rejects.toThrow('Invalid agreement');
});
