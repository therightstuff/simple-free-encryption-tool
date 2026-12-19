/* global fileActionFailure -- Defined by the demo and invoked inside page.evaluate. */
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright-core';
import launchBrowser from './browser-launcher.js';
import { checkDemo } from './demo-transition.mjs';
import { checkRecipients } from './recipient-interop.mjs';
import sfet from '../index.js';

const sectionDefaults = {
    'demo-rsa': true,
    'demo-measurements': false,
    'demo-aes': true,
    'demo-sha256': true,
    'demo-md5': false
};
const preferencePrefix = 'sfet.demo.section.';
const md5Preference = preferencePrefix + 'demo-md5';
const { browser, executablePath } = await launchBrowser(chromium);
try {
    console.log('Testing with', executablePath, '(Chromium ' + browser.version() + ')');
    const page = await browser.newPage();
    page.setDefaultTimeout(5000);
    await page.addInitScript(() => {
        document.addEventListener('DOMContentLoaded', () => {
            const banner = document.createElement('div');
            banner.textContent = 'Automated test · isolated browser';
            banner.style.cssText = 'position:fixed;top:0;left:0;right:0;text-align:center;background:#213448;color:white;pointer-events:none;z-index:99999';
            document.body.append(banner);
        });
        const writes = [];
        const record = (kind, key) => writes.push({ kind, key: String(key ?? '') });
        for (const method of ['setItem', 'removeItem', 'clear']) {
            const original = Storage.prototype[method];
            Object.defineProperty(Storage.prototype, method, {
                configurable: true,
                value(...args) {
                    record(method, args[0]);
                    return original.apply(this, args);
                }
            });
        }
        const open = indexedDB.open.bind(indexedDB);
        indexedDB.open = (...args) => {
            record('indexedDB.open', args[0]);
            return open(...args);
        };
        window.__sfetStorageWrites = writes;
    });
    // Serve the actual demo on a secure loopback origin for browser Web Crypto.
    const demo = new URL('../dist/', import.meta.url);
    await page.route('http://localhost/', route => route.fulfill({
        contentType: 'text/html',
        path: fileURLToPath(new URL('index.html', demo))
    }));
    await page.route(/^http:\/\/localhost\/(?:js|css|images)\/[\w.-]+$/, route => {
        const asset = new URL(route.request().url()).pathname.slice(1);
        return route.fulfill({ path: fileURLToPath(new URL(asset, demo)) });
    });
    await page.goto('http://localhost/');
    await checkRecipients(page);
    await checkInitialSections(page);
    const actionRequests = [];
    page.on('request', request => actionRequests.push(request.url()));
    await page.locator('#aesPlaintext').fill('Draft retained during initialization');
    await page.evaluate(() => window.renderDemo());
    assert.equal(await page.locator('#aesPlaintext').inputValue(), 'Draft retained during initialization');
    assert.equal(await page.locator('#sfetDemo').count(), 1,
        'rendering the demo again must not replace or duplicate the live page');
    assert.equal(await page.locator('#trialSuite').inputValue(), sfet.suites.XWING_10);
    assert.equal(await page.locator('#demo-rsa + #demo-aes').count(), 1);
    assert.match(await page.locator('#trialProvider').innerText(), /Hybrid.*category 3/i);
    assert.equal(await page.locator('#demo-migrate').count(), 0);
    await page.locator('#trialSuite').selectOption(sfet.migration.formats.RSA);
    const labelableFields = [
        'trialSuite',
        'rsaNonce',
        'md5Plaintext',
        'md5Hash',
        'sha256Plaintext',
        'sha256Hash',
        'keySize',
        'rsaPublicKey',
        'rsaPrivateKey',
        'rsaPlaintext',
        'rsaEncryptedText',
        'rsaSignature',
        'aesModeSelector',
        'aesKey',
        'aesIv',
        'aesNonce',
        'aesSelector',
        'aesSourceFile',
        'aesPlaintext',
        'aesEncryptedText'
    ];
    await Promise.all(labelableFields.map(async (id) => {
        assert.equal(await page.locator(`#${id}`).evaluate(element => element.labels?.[0]?.htmlFor), id,
            `${id} must have an explicit label`);
    }));
    assert.match(await page.locator('#rsaVerified').getAttribute('aria-label') ||
        await page.locator('#rsaVerified').getAttribute('aria-labelledby') || '', /.+/);

    await Promise.all(['demo-aes', 'demo-rsa', 'demo-sha256'].map(async (id) => {
        assert.equal(await page.locator(`#${id}`).evaluate(element => element.open), true,
            `${id} must be expanded initially`);
    }));
    assert.equal(await page.locator('#aesModeSelector').inputValue(), 'gcm');
    await Promise.all([['aesKeyStatus', 'aesKey'], ['aesStatus', 'aesPlaintext'], ['aesDecryptStatus', 'aesEncryptedText']].map(async ([statusId, fieldId]) => {
        assert.equal(await page.locator(`#${statusId}`).evaluate((status, id) => {
            const field = document.getElementById(id);
            return status.parentElement?.contains(field) && Boolean(status.compareDocumentPosition(field) & Node.DOCUMENT_POSITION_FOLLOWING);
        }, fieldId), true, `${statusId} must be directly above the field for its action`);
    }));
    assert.equal(await page.locator('#rsaStatus').evaluate(status =>
        status.parentElement?.contains(document.querySelector('#generateRsaKeys'))), true,
    'RSA generation feedback must stay with its action control');
    await Promise.all(['rsaTextStatus', 'rsaSigningStatus'].map(async (statusId) => {
        assert.equal(await page.locator(`#${statusId}`).evaluate(status =>
            status.parentElement?.querySelectorAll('button').length === 2), true,
        `${statusId} must stay with its action controls`);
    }));
    /* eslint-disable no-await-in-loop -- One page shares viewport and mode; parallel changes would race the assertions. */
    for (const width of [320, 390, 681, 1025, 1280]) {
        await page.setViewportSize({ width, height: 900 });
        await assertPublisher(page);
        await assertStableFeedback(page, width);
        await assertFeedbackLayout(page);
        assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), true,
            `demo must not overflow at ${width}px`);
    }
    /* eslint-enable no-await-in-loop */
    const copyControls = [
        'copy-md5Plaintext',
        'copy-md5Hash',
        'copy-sha256Plaintext',
        'copy-sha256Hash',
        'copy-rsaPublicKey',
        'copy-rsaPrivateKey',
        'copy-rsaPlaintext',
        'copy-rsaEncryptedText',
        'copy-rsaSignature',
        'copy-rsaVerified',
        'copy-aesKey',
        'copy-aesIv',
        'copy-aesNonce',
        'copy-aesPlaintext',
        'copy-aesEncryptedText',
    ];
    await Promise.all(copyControls.map(async (testId) => {
        const control = page.getByTestId(testId);
        assert.match(await control.getAttribute('aria-label') || '', /copy/i);
        assert.match(await control.getAttribute('title') || '', /copy/i);
    }));
    await Promise.all(['download-rsaPublicKey', 'download-rsaPrivateKey'].map(async (testId) => {
        const control = page.getByTestId(testId);
        assert.match(await control.getAttribute('aria-label') || '', /download|save/i);
        assert.match(await control.getAttribute('title') || '', /download|save/i);
        await assertIconFitsControl(control);
    }));
    /* eslint-disable no-await-in-loop -- One page shares viewport and mode; parallel changes would race the assertions. */
    for (const width of [390, 1280]) {
        await page.setViewportSize({ width, height: 900 });
        for (const testId of [...copyControls, 'download-rsaPublicKey', 'download-rsaPrivateKey']) {
            if (testId === 'copy-aesIv') await page.locator('#aesModeSelector').selectOption('cbc');
            if (testId === 'copy-aesNonce') await page.locator('#aesModeSelector').selectOption('gcm');
            await assertIconFitsControl(page.getByTestId(testId));
        }
    }
    /* eslint-enable no-await-in-loop */
    await page.getByTestId('encrypt-rsa').click();
    await assertStatus(page, '#rsaTextStatus', /public key/i);
    await page.getByTestId('decrypt-rsa').click();
    await assertStatus(page, '#rsaTextStatus', /private key/i);
    await page.getByTestId('sign-rsa').click();
    await assertStatus(page, '#rsaSigningStatus', /private key/i);
    await page.getByTestId('verify-rsa').click();
    await assertStatus(page, '#rsaSigningStatus', /public key/i);
    await page.getByTestId('decrypt-aes').click();
    assert.match(await page.getByTestId('aes-decrypt-status').textContent() || '', /32-character key/i);
    assert.equal(await page.locator('#aesKey').getAttribute('aria-invalid'), 'true');
    assert.equal(await page.getByTestId('encrypt-aes').evaluate(button =>
        button.closest('.transform-grid')?.contains(document.querySelector('#aesPlaintext'))), true);

    const aesKey = 'A'.repeat(32);
    await page.locator('#aesKey').fill(aesKey);
    await page.locator('#aesEncryptedText').fill('not-valid-ciphertext');
    await page.getByTestId('decrypt-aes').click();
    await assertStatus(page, '#aesDecryptStatus', /saved nonce/i);
    assert.equal(await page.locator('#aesNonce').getAttribute('aria-invalid'), 'true');
    assert.equal(await page.locator('#aesNonce').evaluate(field => field.classList.contains('input-error')), true);

    await page.locator('#aesKey').fill('short key');
    await page.getByTestId('encrypt-aes').click();
    await assertStatus(page, '#aesStatus', /32-character key/i);
    assert.equal((await page.getByTestId('aes-decrypt-status').textContent() || '').trim(), '',
        'an encryption attempt must clear superseded AES decryption feedback even when encryption fails');
    assert.equal(await page.locator('#aesNonce').getAttribute('aria-invalid'), null,
        'a replacement encryption attempt must clear superseded AES decryption invalid state even when it fails');
    assert.equal(await page.locator('#aesNonce').evaluate(field => field.classList.contains('input-error')), false,
        'a replacement encryption attempt must clear superseded AES decryption error styling even when it fails');

    await page.locator('#aesKey').fill(aesKey);
    await page.locator('#aesPlaintext').fill('Corrected AES input');
    await page.getByTestId('encrypt-aes').click();
    await page.waitForFunction(() => document.querySelector('#aesEncryptedText').value !== 'not-valid-ciphertext');
    await assertStatus(page, '#aesStatus', /encryption successful/i);
    assert.equal((await page.getByTestId('aes-decrypt-status').textContent() || '').trim(), '',
        'successful encryption must not leave superseded AES decryption feedback visible');
    await Promise.all(['aesKey', 'aesIv', 'aesNonce', 'aesPlaintext', 'aesEncryptedText'].map(async (id) => {
        assert.equal(await page.locator(`#${id}`).getAttribute('aria-invalid'), null,
            `${id} must clear stale invalid state after successful AES encryption`);
        assert.equal(await page.locator(`#${id}`).evaluate(field => field.classList.contains('input-error')), false,
            `${id} must clear stale visual error state after successful AES encryption`);
    }));
    await page.evaluate(() => {
        Object.defineProperty(navigator, 'clipboard', {
            configurable: true,
            value: {
                writeText(value) {
                    window.__sfetCopiedValue = value;
                    return Promise.resolve();
                }
            }
        });
    });
    await page.getByTestId('copy-aesKey').click();
    await assertStatus(page, '#aesKeyStatus', /copied/i);
    assert.equal(await page.evaluate(() => window.__sfetCopiedValue), aesKey);

    await page.evaluate(() => {
        const prototype = Object.getPrototypeOf(navigator);
        Object.defineProperty(prototype, 'clipboard', { configurable: true, value: undefined });
        delete navigator.clipboard;
        // eslint-disable-next-line no-restricted-properties -- This stub verifies the supported legacy clipboard fallback; removing it loses compatibility coverage.
        document.execCommand = command => {
            window.__sfetFallbackCommand = command;
            return command === 'copy';
        };
    });
    await page.getByTestId('copy-aesKey').click();
    assert.equal(await page.evaluate(() => window.__sfetFallbackCommand), 'copy');
    await assertStatus(page, '#aesKeyStatus', /copied/i);

    await page.evaluate(() => {
        Object.defineProperty(navigator, 'clipboard', {
            configurable: true,
            value: { writeText: () => Promise.reject(new Error('Clipboard permission denied')) }
        });
    });
    await page.getByTestId('copy-aesKey').click();
    await assertStatus(page, '#aesKeyStatus', /could not copy|copy failed/i);
    assert.doesNotMatch(await page.getByTestId('aes-key-status').textContent() || '', new RegExp(aesKey));

    await checkDemo(page);
    const publicPem = '-----BEGIN PUBLIC KEY-----\npublic-key\n-----END PUBLIC KEY-----\n';
    const privatePem = '-----BEGIN PRIVATE KEY-----\nprivate-key\n-----END PRIVATE KEY-----\n';
    await page.evaluate(() => {
        window.__rsaGenerationCalls = 0;
        window.sfet.rsa.generateKeys = () => new Promise(resolve => {
            window.__rsaGenerationCalls += 1;
            window.__resolveRsaGeneration = resolve;
        });
    });
    await page.getByTestId('generate-rsa-keys').click();
    assert.equal(await page.getByTestId('generate-rsa-keys').isDisabled(), true);
    assert.equal(await page.locator('#keySize').isDisabled(), true);
    await page.waitForFunction(() => typeof window.__resolveRsaGeneration === 'function');
    await page.evaluate(() => window.generateKeys());
    assert.equal(await page.evaluate(() => window.__rsaGenerationCalls), 1,
        'RSA key generation must ignore a second request while one is active');
    await page.getByTestId('copy-aesKey').click();
    await assertStatus(page, '#aesKeyStatus', /could not copy/i);
    await page.evaluate(() => window.__resolveRsaGeneration({
        public: 'generated public key', private: 'generated private key', keySize: 2048, time: 1
    }));
    await assertStatus(page, '#rsaStatus', /keys generated/i);
    assert.doesNotMatch(await page.getByTestId('aes-key-status').textContent() || '', /keys generated/i);
    assert.equal(await page.getByTestId('generate-rsa-keys').isDisabled(), false);
    assert.equal(await page.locator('#keySize').isDisabled(), false);
    await page.evaluate(() => {
        // Hold the failure until the pending controls have been inspected.
        window.sfet.rsa.generateKeys = () => new Promise((resolve, reject) => {
            window.__rejectRsaGeneration = reject;
        });
    });
    await page.getByTestId('generate-rsa-keys').click();
    assert.equal(await page.getByTestId('generate-rsa-keys').isDisabled(), true);
    await page.waitForFunction(() => typeof window.__rejectRsaGeneration === 'function');
    assert.equal(await page.locator('#keySize').isDisabled(), true);
    await page.evaluate(() => window.__rejectRsaGeneration(new Error('generation failed')));
    await assertStatus(page, '#rsaStatus', /unable to generate/i);
    assert.equal(await page.getByTestId('generate-rsa-keys').isDisabled(), false);
    assert.equal(await page.locator('#keySize').isDisabled(), false);

    await page.locator('#rsaPublicKey').fill('');
    await page.locator('#rsaPrivateKey').fill('');
    assert.equal(await page.getByTestId('download-rsaPublicKey').isDisabled(), true);
    assert.equal(await page.getByTestId('download-rsaPrivateKey').isDisabled(), true);
    await page.locator('#rsaPublicKey').fill(publicPem);
    await page.locator('#rsaPrivateKey').fill(privatePem);

    const publicDownloadPromise = page.waitForEvent('download');
    await page.getByTestId('download-rsaPublicKey').click();
    const publicDownload = await publicDownloadPromise;
    assert.equal(publicDownload.suggestedFilename(), 'sfet-public-key.pem');
    assert.equal(await readFile(await publicDownload.path(), 'utf8'), publicPem);

    const privateDownloadPromise = page.waitForEvent('download');
    await page.getByTestId('download-rsaPrivateKey').click();
    const privateDownload = await privateDownloadPromise;
    assert.equal(privateDownload.suggestedFilename(), 'sfet-private-key.pem');
    assert.equal(await readFile(await privateDownload.path(), 'utf8'), privatePem);

    await page.locator('#rsaPrivateKey').fill('');
    assert.equal(await page.getByTestId('download-rsaPrivateKey').isDisabled(), true);

    await page.locator('#sha256Plaintext').fill('local-only checksum');
    await page.getByTestId('hash-sha256').click();
    await page.waitForFunction(() => document.querySelector('#sha256Hash').value.length > 0);

    const plaintext = 'Browser-only AES interaction';
    await page.locator('#aesPlaintext').fill(plaintext);
    await page.getByTestId('encrypt-aes').click();
    await page.waitForFunction(() => document.querySelector('#aesEncryptedText').value.length > 0);
    const firstCiphertext = await page.locator('#aesEncryptedText').inputValue();
    const firstNonce = await page.locator('#aesNonce').inputValue();
    await page.getByTestId('encrypt-aes').click();
    await page.waitForFunction(({ ciphertext, nonce }) => {
        return document.querySelector('#aesEncryptedText').value !== ciphertext &&
            document.querySelector('#aesNonce').value !== nonce;
    }, { ciphertext: firstCiphertext, nonce: firstNonce });
    const ciphertextToDecrypt = await page.locator('#aesEncryptedText').inputValue();
    await page.locator('#aesEncryptedText').fill('not-valid-ciphertext');
    await page.getByTestId('decrypt-aes').click();
    await assertStatus(page, '#aesDecryptStatus', /unable to decrypt/i);
    await Promise.all(['aesKey', 'aesNonce', 'aesEncryptedText'].map(async (id) => {
        assert.equal(await page.locator(`#${id}`).getAttribute('aria-invalid'), 'true',
            `${id} must identify the failed AES decryption input`);
        assert.equal(await page.locator(`#${id}`).evaluate(field => field.classList.contains('input-error')), true,
            `${id} must visibly identify the failed AES decryption input`);
    }));
    await page.locator('#aesEncryptedText').fill(ciphertextToDecrypt);
    await page.getByTestId('decrypt-aes').click();
    await page.waitForFunction(value => document.querySelector('#aesPlaintext').value === value, plaintext);
    await assertStatus(page, '#aesDecryptStatus', /decryption successful/i);
    await Promise.all(['aesKey', 'aesIv', 'aesNonce', 'aesPlaintext', 'aesEncryptedText'].map(async (id) => {
        assert.equal(await page.locator(`#${id}`).getAttribute('aria-invalid'), null,
            `${id} must clear stale invalid state after successful AES decryption`);
        assert.equal(await page.locator(`#${id}`).evaluate(field => field.classList.contains('input-error')), false,
            `${id} must clear stale visual error state after successful AES decryption`);
    }));
    assert.deepEqual(actionRequests, []);

    assert.match(await page.evaluate(() => fileActionFailure('encrypted', {
        message: 'Maximum call stack size exceeded'
    })), /too large.*not changed/i);
    assert.match(await page.evaluate(() => fileActionFailure('encrypted', {
        message: 'Unexpected browser failure'
    })), /not changed.*smaller file/i);

    await page.locator('#aesSelector').selectOption('file');
    await page.locator('#aesSourceFile').setInputFiles({
        name: 'sample.bin',
        mimeType: 'application/octet-stream',
        buffer: Buffer.from([0, 1, 2, 3])
    });
    await page.evaluate(() => {
        window.sfet.aes.gcm.encrypt = () => Promise.reject(new RangeError('Maximum call stack size exceeded'));
        window.sfet.aes.gcm.decrypt = () => Promise.reject(new RangeError('Maximum call stack size exceeded'));
    });
    await page.getByTestId('encrypt-aes-file').click();
    await assertStatus(page, '#aesFileStatus', /too large.*not changed/i);
    assert.equal(await page.locator('#aesSourceFile').getAttribute('aria-invalid'), 'true');
    await page.getByTestId('decrypt-aes-file').click();
    await assertStatus(page, '#aesFileStatus', /too large.*not changed/i);
    assert.equal(await page.locator('#aesSourceFile').getAttribute('aria-invalid'), 'true');

    const browserStorage = await page.evaluate(() => ({
        writes: window.__sfetStorageWrites,
        cookie: document.cookie,
        local: { ...localStorage },
        session: { ...sessionStorage }
    }));
    assert.deepEqual(browserStorage.writes, []);
    assert.equal(browserStorage.cookie, '');
    assert.deepEqual(browserStorage.local, {});
    assert.deepEqual(browserStorage.session, { [md5Preference]: String(true) });

    await checkSectionRefresh(page);

    // Transfer a disposable key explicitly to exercise independent Web Crypto runtimes.
    const portable = await sfet.aes.generateKey({ extractable: true });
    const raw = Array.from(new Uint8Array(await crypto.subtle.exportKey('raw', portable)));
    const sealed = await sfet.aes.seal(portable, 'Node → browser');
    const exchanged = await page.evaluate(async ({ raw, sealed }) => {
        const key = await crypto.subtle.importKey('raw', Uint8Array.from(raw), 'AES-GCM', false, ['encrypt', 'decrypt']);
        const text = await window.sfet.aes.open(key, sealed);
        const reply = await window.sfet.aes.seal(key, 'Browser → Node');
        const local = await window.sfet.aes.generateKey();
        if (local.extractable) throw new Error('Browser key is extractable by default');
        const { extractIv, extractCiphertext, extractTag } = window.sfet.aes;
        return { text, reply, parts: [extractIv, extractCiphertext, extractTag].map(fn => Array.from(fn(reply))) };
    }, { raw, sealed });
    assert.equal(exchanged.text, 'Node → browser');
    assert.equal(await sfet.aes.open(portable, exchanged.reply), 'Browser → Node');
    assert.deepEqual(Buffer.concat(exchanged.parts.map(bytes => Buffer.from(bytes))),
        Buffer.from(exchanged.reply.split('.')[1], 'base64'));
    console.log('Sealed messages passed in both directions');

    const key = sfet.utils.randomstring.generateSync(32);
    await Promise.all(['cbc', 'gcm'].map(async mode => {
        const cipher = sfet.aes[mode];
        const parameter = mode === 'cbc' ? cipher.generateIv() : cipher.generateNonce();
        const ciphertext = await cipher.encrypt(key, 'Node → browser', parameter);
        const result = await page.evaluate(async ({ mode, key, parameter, ciphertext }) => {
            const cipher = window.sfet.aes[mode];
            const plaintext = await cipher.decrypt(key, ciphertext, parameter);
            const fresh = mode === 'cbc' ? cipher.generateIv() : cipher.generateNonce();
            return { plaintext, fresh, encrypted: await cipher.encrypt(key, 'Browser → Node', fresh) };
        }, { mode, key, parameter, ciphertext });
        assert.equal(result.plaintext, 'Node → browser');
        assert.equal(await cipher.decrypt(key, result.encrypted, result.fresh), 'Browser → Node');
        console.log(`AES-${mode.toUpperCase()} passed in both directions`);
    }));
    await checkUnavailableStorage(page);
} finally {
    await browser.close();
}

async function assertStatus(page, selector, expected) {
    await page.waitForFunction(({ selector, pattern }) => {
        const status = document.querySelector(selector);
        return Boolean(status && new RegExp(pattern, 'i').test(status.textContent || ''));
    }, { selector, pattern: expected.source });
    assert.match(await page.locator(selector).textContent() || '', expected);
}

async function assertIconFitsControl(control) {
    assert.equal(await control.locator('svg').getAttribute('viewBox'), '0 0 24 24');
    const { button, icon } = await control.evaluate(element => ({
        button: element.getBoundingClientRect().toJSON(),
        icon: element.querySelector('svg').getBoundingClientRect().toJSON()
    }));
    assert.equal(icon.width > 0 && icon.height > 0, true);
    assert.equal(icon.width < button.width && icon.height < button.height, true);
    assert.equal(icon.width / button.width >= 0.5 && icon.height / button.height >= 0.5, true);
    assert.equal(Math.abs((icon.x + icon.width / 2) - (button.x + button.width / 2)) <= 1, true);
    assert.equal(Math.abs((icon.y + icon.height / 2) - (button.y + button.height / 2)) <= 1, true);
}

async function assertStableFeedback(page, width) {
    const shifts = await page.evaluate(() => {
        const controls = document.querySelectorAll('.transform-actions button, .transform-grid textarea, #generateRsaKeys, #aesKey');
        const positions = () => Array.from(controls, element => {
            const { x, y, width, height } = element.getBoundingClientRect();
            return [x, y, width, height].join(',');
        });
        const before = positions();
        const changes = [];
        const messages = {
            rsaStatus: 'Generating keys locally. This can take a moment.',
            inspectStatus: '2048-bit RSA. Upgrade to RSA-4096 or hybrid X-Wing. All RSA sizes remain vulnerable to quantum attacks.',
            rsaTextStatus: 'Unable to decrypt. Check the keys and encrypted text, or restore the original nonce.',
            rsaSigningStatus: 'Unable to verify. Check the algorithm, keys and input.',
            aesKeyStatus: 'Could not copy AES key. Select the value and copy it manually.',
            aesStatus: 'Enter or generate a 32-character key before encrypting.',
            aesDecryptStatus: 'Unable to decrypt this text. Check the key, parameter, and encrypted text.'
        };
        for (const [id, message] of Object.entries(messages)) {
            for (const [type, text] of [['info', 'Working…'], ['error', message], ['success', 'Message encrypted.']]) {
                window.notify(id, type, text);
                if (positions().some((position, index) => position !== before[index])) changes.push([id, type]);
            }
            window.clearStatus(id);
        }
        return changes;
    });
    assert.deepEqual(shifts, [], `Feedback moved controls at ${width}px`);
}

async function assertFeedbackLayout(page) {
    const layout = await page.evaluate(() => {
        const offsets = Array.from(document.querySelectorAll('.transform-grid'), grid => {
            const [first, last] = grid.querySelectorAll('.transform-actions button');
            const top = first.getBoundingClientRect();
            const bottom = last.getBoundingClientRect();
            const field = grid.querySelector('textarea').getBoundingClientRect();
            // On phones the buttons sit side by side between the two fields.
            if (top.y === bottom.y) return 0;
            return Math.abs((top.top + bottom.bottom - field.top - field.bottom) / 2);
        });
        const id = 'rsaTextStatus';
        window.notify(id, 'success', 'Message encrypted.');
        const bubble = document.getElementById(id).firstElementChild;
        const range = document.createRange();
        range.selectNodeContents(bubble);
        const text = range.getBoundingClientRect();
        const box = bubble.getBoundingClientRect();
        window.clearStatus(id);
        return { offsets, extraWidth: box.width - text.width, extraHeight: box.height - text.height };
    });
    assert.ok(layout.offsets.every(offset => offset <= 1), 'Button pairs must be centered on their text areas');
    assert.ok(layout.extraWidth <= 24 && layout.extraHeight <= 20, 'Short feedback should fit its text and padding');
}

async function sectionStates(page) {
    await page.waitForSelector('#sfetDemo');
    return page.locator('#sfetDemo details').evaluateAll(sections =>
        Object.fromEntries(sections.map(section => [section.id, section.open])));
}

async function checkInitialSections(page) {
    assert.deepEqual(await sectionStates(page), sectionDefaults);
    assert.deepEqual(await page.evaluate(() => ({ ...sessionStorage })), {});
    const summary = page.locator('#demo-md5 summary');
    await summary.focus();
    await page.keyboard.press('Space');
    assert.equal(await page.locator('#demo-md5').evaluate(section => section.open), true);
    await page.keyboard.press('Space');
    assert.equal(await page.locator('#demo-md5').evaluate(section => section.open), false);
    await page.keyboard.press('Space');
    await page.waitForFunction(key => sessionStorage.getItem(key) === String(true), md5Preference);
    await page.reload();
    assert.deepEqual(await sectionStates(page), { ...sectionDefaults, 'demo-md5': true });
}

async function checkSectionRefresh(page) {
    await page.locator('#demo-measurements > summary').click();
    await page.locator('#demo-rsa > summary').click();
    await page.locator('#demo-aes > summary').click();
    // Simulate navigation before the queued toggle reaches the section listener.
    await page.locator('#demo-sha256').evaluate(section => {
        section.addEventListener('toggle', event => event.stopImmediatePropagation(), { capture: true, once: true });
    });
    await page.locator('#demo-sha256 > summary').click();
    await page.reload();
    const reversed = Object.fromEntries(Object.entries(sectionDefaults).map(([id, open]) => [id, !open]));
    assert.deepEqual(await sectionStates(page), reversed);
    assert.equal(await page.locator('#aesPlaintext').inputValue(), '');
    assert.equal(await page.locator('#aesKey').inputValue(), '');
    const restoredFields = await page.locator('#sfetDemo input, #sfetDemo textarea').evaluateAll(fields =>
        fields.filter(field => field.value).map(field => field.id));
    assert.deepEqual(restoredFields, []);
    const preferences = Object.fromEntries(Object.entries(reversed).map(([id, open]) =>
        [preferencePrefix + id, String(open)]));
    assert.deepEqual(await page.evaluate(() => ({ ...sessionStorage })), preferences);
    assert.deepEqual(await page.evaluate(() => window.__sfetStorageWrites), []);
    assert.equal(await page.locator('#trialHistory li').count(), 0);
    await page.locator('#demo-rsa > summary').click();
    assert.equal(await page.locator('#demo-measurements').evaluate(section => section.open), true);
    await page.locator('#demo-md5 > summary').click();
    await page.waitForFunction(key => sessionStorage.getItem(key) === String(false), md5Preference);
    await page.evaluate(prefix => sessionStorage.setItem(prefix + 'demo-aes', 'invalid'), preferencePrefix);
    await page.reload();
    assert.deepEqual(await sectionStates(page), { ...sectionDefaults, 'demo-measurements': true, 'demo-sha256': false });
}

async function checkUnavailableStorage(page) {
    const errors = [];
    page.on('pageerror', error => errors.push(error.message));
    await page.addInitScript(() => {
        window.failedWrites = 0;
        Storage.prototype.setItem = () => {
            window.failedWrites += 1;
            throw new DOMException('Storage full', 'QuotaExceededError');
        };
    });
    await page.reload();
    await page.locator('#demo-md5 > summary').click();
    await page.waitForFunction(() => window.failedWrites > 0);
    assert.equal(await page.locator('#demo-md5').evaluate(section => section.open), true);
    await page.addInitScript(() => {
        Object.defineProperty(window, 'sessionStorage', {
            get() { throw new DOMException('Storage blocked', 'SecurityError'); }
        });
    });
    await page.reload();
    assert.deepEqual(await sectionStates(page), sectionDefaults);
    await page.locator('#demo-md5 > summary').click();
    await page.locator('#md5Plaintext').fill('abc');
    await page.getByRole('button', { name: 'Calculate legacy checksum' }).click();
    await assertStatus(page, '#md5Status', /generated/);
    assert.equal(await page.locator('#md5Hash').inputValue(), '900150983cd24fb0d6963f7d28e17f72');
    assert.deepEqual(errors, []);
}

async function assertPublisher(page) {
    const link = page.locator('.hero h1 + a');
    assert.equal(await link.innerText(), 'industrial curiosity');
    assert.equal(await link.getAttribute('href'), 'https://industrialcuriosity.com/');
    const placement = await link.evaluate(async publisher => {
        const logo = publisher.querySelector('img');
        await logo.decode();
        const title = publisher.previousElementSibling;
        const text = document.createRange();
        text.selectNodeContents(publisher.lastChild);
        const label = text.getBoundingClientRect();
        const icon = logo.getBoundingClientRect();
        return {
            local: new URL(logo.currentSrc).origin === location.origin,
            below: title.getBoundingClientRect().bottom <= icon.top,
            small: Number.parseFloat(getComputedStyle(publisher).fontSize) < Number.parseFloat(getComputedStyle(document.body).fontSize),
            beside: icon.width > 0 && icon.right <= label.left && icon.top < label.bottom && icon.bottom > label.top
        };
    });
    assert.deepEqual(placement, { local: true, below: true, small: true, beside: true });
}
