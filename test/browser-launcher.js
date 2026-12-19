const launchBrowser = require('../scripts/browser-launcher');

const chrome = '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';
const brave = '/Applications/Brave Browser.app/Contents/MacOS/Brave Browser';
const arc = '/home/user/Applications/Arc.app/Contents/MacOS/Arc';
const edge = String.raw`C:\Programs\Microsoft\Edge\Application\msedge.exe`;
const bundled = '/cache/playwright/chrome';
const mac = 'darwin';
const linux = 'linux';
const windows = 'win32';

function setup(installed, platform = mac, env = {}) {
    const browser = {};
    const chromium = {
        launch: jest.fn().mockResolvedValue(browser),
        executablePath: () => bundled
    };
    const options = { platform, env, home: '/home/user', canRun: path => installed.includes(path) };
    return { browser, chromium, run: () => launchBrowser(chromium, options) };
}

test.each([
    [mac, {}, [chrome, brave], chrome],
    [mac, {}, [brave, bundled], brave],
    [mac, {}, [arc], arc],
    [windows, { 'ProgramFiles(x86)': 'C:/Programs' }, [edge], edge],
    [linux, {}, ['/usr/bin/google-chrome', '/snap/bin/chromium'], '/usr/bin/google-chrome'],
    [linux, { PATH: '/opt/bin:/usr/bin' }, ['/opt/bin/brave-browser'], '/opt/bin/brave-browser'],
    [linux, {}, ['/snap/bin/chromium'], '/snap/bin/chromium'],
    [linux, {}, [bundled], bundled],
    [mac, { CHROME_BIN: brave }, [chrome, brave], brave]
])('selects the preferred browser on %s with %j from %j', async (platform, env, installed, expected) => {
    const { browser, chromium, run } = setup(installed, platform, env);
    await expect(run()).resolves.toEqual({ browser, executablePath: expected });
    expect(chromium.launch).toHaveBeenCalledTimes(1);
    expect(chromium.launch).toHaveBeenCalledWith({ executablePath: expected });
});

test('a broken automatic candidate falls back once even with duplicate PATH entries', async () => {
    const first = '/usr/bin/google-chrome';
    const second = '/usr/bin/brave-browser';
    const { chromium, run } = setup([first, second], linux, { PATH: '/usr/bin:/usr/bin' });
    chromium.launch.mockRejectedValueOnce(new Error('Cannot start'));
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => {});
    try {
        await expect(run()).resolves.toMatchObject({ executablePath: second });
        expect(chromium.launch.mock.calls).toEqual([[{ executablePath: first }], [{ executablePath: second }]]);
        expect(warn).toHaveBeenCalledWith(expect.stringContaining('Cannot start'));
    } finally {
        warn.mockRestore();
    }
});

test('explicit override failures never fall back to a different browser', async () => {
    const { chromium, run } = setup([brave], mac, { CHROME_BIN: chrome });
    chromium.launch.mockRejectedValueOnce(new Error('Pinned browser failed'));
    await expect(run()).rejects.toThrow('Pinned browser failed');
    expect(chromium.launch).toHaveBeenCalledTimes(1);
});

test('no installation gives setup guidance without launching anything', async () => {
    const { chromium, run } = setup([]);
    await expect(run()).rejects.toThrow(/No Chromium browser found.*CHROME_BIN/);
    expect(chromium.launch).not.toHaveBeenCalled();
});

test('when every launch fails the error preserves both causes and suggests an override', async () => {
    const { chromium, run } = setup([chrome, brave]);
    const failures = [new Error('Chrome failed'), new Error('Brave failed')];
    chromium.launch.mockRejectedValueOnce(failures[0]).mockRejectedValueOnce(failures[1]);
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => {});
    try {
        await expect(run()).rejects.toMatchObject({
            errors: failures,
            message: expect.stringContaining('CHROME_BIN')
        });
    } finally {
        warn.mockRestore();
    }
});
