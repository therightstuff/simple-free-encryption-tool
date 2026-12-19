import assert from 'node:assert/strict';

async function runExperiment(page, suite, expected) {
    await page.locator('#trialSuite').selectOption(suite);
    assert.match(await page.locator('#trialProvider').innerText(), /Using ./);
    await page.locator('#trialRun').press('Enter');
    await page.waitForSelector('#trialStatus.status-success, #trialStatus.status-error');
    assert.match(await page.locator('#trialStatus').innerText(), expected);
    assert.ok((await page.locator('#trialResult').inputValue()).length > 20);
    assert.match(await page.locator('#trialHistory li').first().innerText(), /public key bytes.*bytes.*ms/);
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
    const pem = await page.evaluate(async () => (await window.sfet.rsa.generateKeys(2048)).public);
    await page.locator('#rsaPublicKey').fill(pem);
    await page.locator('#inspectRsa').press('Enter');
    assert.match(await page.locator('#inspectStatus').innerText(), /2048-bit RSA.*4096.*X-Wing/);
    await page.locator('#rsaPublicKey').fill('');
    assert.equal(await page.locator('#inspectStatus').textContent(), '');
    await page.setViewportSize({ width: 390, height: 900 });
    await runExperiment(page, suites.XWING_10, /matches your message/);
    await runExperiment(page, suites.P256, /matches your message/);
    await runExperiment(page, suites.ML_DSA_65, /Signature verified/);
    await runExperiment(page, suites.DUAL_1, /Signature verified/);
    assert.equal(await page.locator('#trialHistory li').count(), 4);
    await runExperiment(page, 'agree-' + suites.X25519, /Both peers derived matching AES keys/);
    assert.match(await page.locator('#trialResult').inputValue(), /^sfet1[.]/);
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), true);
    await page.locator('#trialReset').click();
    assert.equal(await page.locator('#trialHistory li').count(), 0);
    assert.equal(await page.locator('#trialResult').inputValue(), '');
    await page.locator('#migrateRun').press('Enter');
    await page.waitForSelector('#migrateStatus.status-success, #migrateStatus.status-error', { timeout: 30000 });
    assert.match(await page.locator('#migrateStatus').innerText(), /recovered.*verified.*1 legacy.*still read/);
    await page.locator('#migrateReset').click();
    assert.equal(await page.locator('#migrateStatus').textContent(), '');
    await page.evaluate(() => window.startTrials(null));
    await page.locator('#trialSuite').selectOption(suites.XWING_10);
    assert.equal(await page.locator('#trialRun').isDisabled(), true);
    assert.match(await page.locator('#trialProvider').innerText(), /noble\.js/);
    assert.equal(await page.locator('#migrateRun').isDisabled(), true);
    await page.locator('#trialSuite').selectOption(suites.P384);
    assert.equal(await page.locator('#trialRun').isEnabled(), true);
    await page.evaluate(() => window.startTrials());
    await page.setViewportSize({ width: 1280, height: 900 });
}
