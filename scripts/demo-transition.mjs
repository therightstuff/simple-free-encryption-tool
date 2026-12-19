import assert from 'node:assert/strict';

const message = 'Meet at noon 🌿';

async function checkNonceEdit(page, iv, record) {
    const nonce = page.locator('#rsaNonce');
    await nonce.fill((iv.startsWith('A') ? 'B' : 'A') + iv.slice(1));
    await page.getByTestId('decrypt-rsa').click();
    await page.waitForSelector('#rsaTextStatus.status-error');
    assert.match(await page.locator('#rsaTextStatus').innerText(), /nonce/);
    assert.equal(await page.locator('#rsaPlaintext').inputValue(), '');
    assert.equal(await page.locator('#rsaEncryptedText').inputValue(), record);
    await page.locator('#restoreNonce').click();
    assert.equal(await nonce.inputValue(), iv);
}

async function runExperiment(page, suite, expected, signing = false) {
    await page.locator('#trialSuite').selectOption(suite);
    assert.match(await page.locator('#trialProvider').innerText(), /Using ./);
    const publicKey = page.locator('#rsaPublicKey');
    const privateKey = page.locator('#rsaPrivateKey');
    const plaintext = page.locator('#rsaPlaintext');
    assert.equal(await privateKey.inputValue(), '');
    await page.locator('#generateRsaKeys').press('Enter');
    await page.waitForSelector('#rsaStatus.status-success, #rsaStatus.status-error');
    assert.match(await page.locator('#rsaStatus').innerText(), /keys generated/);
    const secret = await privateKey.inputValue();
    const pub = await publicKey.inputValue();
    const algorithm = suite.replace(/^agree-/u, '');
    assert.equal(JSON.parse(secret).suite, algorithm);
    assert.equal(JSON.parse(pub).suite, algorithm);
    assert.equal(await page.locator('#keySize').isVisible(), false);
    assert.equal(await page.locator('#rsaSignature').isVisible(), signing);
    assert.equal(await page.locator('#rsaEncryptedText').isVisible(), !signing);
    await plaintext.fill(message);
    const output = page.locator(signing ? '#rsaSignature' : '#rsaEncryptedText');
    const status = signing ? '#rsaSigningStatus' : '#rsaTextStatus';
    const unused = signing ? publicKey : privateKey;
    await unused.fill('');
    await page.getByTestId(signing ? 'sign-rsa' : 'encrypt-rsa').press('Enter');
    await page.waitForSelector(status + '.status-success, ' + status + '.status-error');
    const result = await output.inputValue();
    assert.ok(result.length > 20, await page.locator(status).innerText());
    assert.match(await page.locator('#trialHistory li').first().textContent(), /public key bytes.*bytes.*ms/);
    const nonce = page.locator('#rsaNonce');
    const iv = await nonce.inputValue();
    if (!signing) {
        assert.equal(Buffer.from(iv, 'base64').length, 12);
        await plaintext.fill('');
    }
    await output.fill('');
    assert.equal(await nonce.inputValue(), '');
    await output.fill(result);
    assert.equal(await nonce.inputValue(), iv);
    await publicKey.fill(signing ? pub : '');
    await privateKey.fill(signing ? '' : secret);
    if (!signing) await checkNonceEdit(page, iv, result);
    await page.getByTestId(signing ? 'verify-rsa' : 'decrypt-rsa').press('Enter');
    await page.waitForSelector(status + '.status-success, ' + status + '.status-error');
    assert.match(await page.locator(status).innerText(), expected);
    assert.equal(await plaintext.inputValue(), message);
    if (signing) {
        assert.equal(await page.locator('#rsaVerified').textContent(), 'true');
        await plaintext.fill('changed');
        assert.equal(await page.locator('#rsaVerified').textContent(), '');
        await page.getByTestId('verify-rsa').click();
        await page.waitForSelector('#rsaSigningStatus.status-error');
        assert.equal(await page.locator('#rsaVerified').textContent(), 'false');
    }
}

async function checkMigration(page, publicKey, privateKey) {
    const report = await page.evaluate(async ({ pub, priv, text }) => {
        const client = window.sfet.createClient({ providers: [await window.sfetNoble()] });
        const suite = client.suites.XWING_10;
        const hybrid = await client.keys.generate(suite);
        const format = client.migration.formats.RSA;
        const plan = await client.migration.plan([
            { id: 'old', keys: { [format]: pub }, allow: format },
            { id: 'new', keys: { [suite]: hybrid.publicKey } }
        ]);
        const record = await client.rsa.encrypt(pub, text);
        const replacement = await client.migration.reEncrypt({ format, key: priv, record }, hybrid);
        return {
            ready: plan.routes.every(route => route.ready),
            legacy: plan.legacyCount,
            verified: replacement.verified,
            recovered: await client.rsa.decrypt(priv, record)
        };
    }, { pub: publicKey, priv: privateKey, text: message });
    assert.deepEqual(report, { ready: true, legacy: 1, verified: true, recovered: message });
}

export async function checkDemo(page) {
    const suites = await page.evaluate(() => window.sfet.suites);
    const links = await page.locator('nav[aria-label="GitHub guides"] a').evaluateAll(elements => elements.map(link => link.href));
    const base = 'https://github.com/therightstuff/simple-free-encryption-tool/blob/master/';
    assert.ok(links.includes(base + 'README.md#cryptography-101'));
    for (const guide of ['quick-start','providers','migration/index','algorithms/index']) {
        assert.ok(links.includes(base + 'docs/' + guide + '.md'));
    }
    assert.equal(await page.locator('#keySize').inputValue(), '4096');
    await page.locator('#keySize').selectOption('3072');
    await page.locator('#keySize').selectOption('4096');
    const { public: pem, private: secret } = await page.evaluate(() => window.sfet.rsa.generateKeys(2048));
    await page.locator('#rsaPublicKey').fill(pem);
    await page.locator('#inspectRsa').press('Enter');
    assert.match(await page.locator('#inspectStatus').innerText(), /2048-bit RSA.*4096.*X-Wing/);
    await page.locator('#rsaPublicKey').fill('');
    assert.equal(await page.locator('#inspectStatus').textContent(), '');
    await page.locator('#rsaPublicKey').fill(pem);
    await page.locator('#rsaPrivateKey').fill(secret);
    await page.locator('#rsaPlaintext').fill(message);
    await page.getByTestId('encrypt-rsa').click();
    await page.waitForSelector('#rsaTextStatus.status-success');
    assert.equal(await page.locator('#rsaNonce').isVisible(), false);
    await page.locator('#rsaPlaintext').fill('');
    await page.getByTestId('decrypt-rsa').click();
    await page.waitForSelector('#rsaTextStatus.status-success');
    assert.equal(await page.locator('#rsaPlaintext').inputValue(), message);
    await page.getByTestId('sign-rsa').click();
    await page.getByTestId('verify-rsa').click();
    assert.equal(await page.locator('#rsaVerified').textContent(), 'true');
    await page.locator('#trialReset').click();
    await checkMigration(page, pem, secret);
    await page.setViewportSize({ width: 390, height: 900 });
    await runExperiment(page, suites.XWING_10, /Message decrypted/);
    await runExperiment(page, suites.P256, /Message decrypted/);
    await runExperiment(page, suites.ML_DSA_65, /Signature verified/, true);
    await runExperiment(page, suites.DUAL_1, /Signature verified/, true);
    assert.equal(await page.locator('#trialHistory li').count(), 4);
    await runExperiment(page, suites.ML_KEM_768, /Message decrypted/);
    await runExperiment(page, suites.X25519, /Message decrypted/);
    await runExperiment(page, suites.P384, /Message decrypted/);
    await runExperiment(page, suites.ED25519, /Signature verified/, true);
    await runExperiment(page, suites.ECDSA_256, /Signature verified/, true);
    await runExperiment(page, suites.ECDSA_384, /Signature verified/, true);
    await runExperiment(page, 'agree-' + suites.P256, /Both peers derived matching AES keys/);
    await runExperiment(page, 'agree-' + suites.P384, /Both peers derived matching AES keys/);
    await runExperiment(page, 'agree-' + suites.X25519, /Both peers derived matching AES keys/);
    assert.match(await page.locator('#rsaEncryptedText').inputValue(), /^sfet1[.]/);
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), true);
    assert.ok(await page.locator('#agreementSalt').inputValue());
    await page.locator('#agreementSalt').fill('');
    await page.getByTestId('decrypt-rsa').click();
    await page.waitForSelector('#rsaTextStatus.status-error');
    await page.locator('#trialReset').click();
    assert.equal(await page.locator('#peerPrivate').inputValue(), '');
    assert.equal(await page.locator('#rsaPrivateKey').inputValue(), '');
    assert.equal(await page.locator('#trialHistory li').count(), 0);
    assert.equal(await page.locator('#rsaEncryptedText').inputValue(), '');
    await page.evaluate(() => window.startTrials(null));
    await page.locator('#trialSuite').selectOption(suites.XWING_10);
    assert.equal(await page.locator('#generateRsaKeys').isDisabled(), true);
    assert.match(await page.locator('#trialProvider').innerText(), /noble\.js/);
    await page.locator('#trialSuite').selectOption(suites.P384);
    assert.equal(await page.locator('#generateRsaKeys').isEnabled(), true);
    await page.evaluate(() => window.startTrials());
    await page.locator('#trialSuite').selectOption(await page.evaluate(() => window.sfet.migration.formats.RSA));
    await page.setViewportSize({ width: 1280, height: 900 });
}
