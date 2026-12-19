const { accessSync, constants, statSync } = require('node:fs');
const { homedir } = require('node:os');
const { posix, win32 } = require('node:path');

const macOS = 'darwin';
const windows = 'win32';
const macApps = ['Google Chrome', 'Brave Browser', 'Microsoft Edge', 'Chromium', 'Vivaldi', 'Arc'];
const windowsApps = [
    'Google/Chrome/Application/chrome.exe',
    'BraveSoftware/Brave-Browser/Application/brave.exe',
    'Microsoft/Edge/Application/msedge.exe',
    'Chromium/Application/chrome.exe',
    'Vivaldi/Application/vivaldi.exe'
];
const linuxCommands = [
    'google-chrome', 'google-chrome-stable', 'brave-browser', 'brave-browser-stable', 'brave',
    'microsoft-edge', 'microsoft-edge-stable', 'chromium', 'chromium-browser', 'vivaldi', 'vivaldi-stable'
];

function candidates(platform, env, home) {
    if (platform === macOS) {
        const roots = ['/Applications', posix.join(home, 'Applications')];
        return macApps.flatMap(app => roots.map(root => posix.join(root, app + '.app', 'Contents/MacOS', app)));
    }
    if (platform === windows) {
        const roots = [env.ProgramFiles, env['ProgramFiles(x86)'], env.LOCALAPPDATA].filter(Boolean);
        return windowsApps.flatMap(app => roots.map(root => win32.join(root, app)));
    }
    const searchPath = (env.PATH || '').split(posix.delimiter).filter(posix.isAbsolute);
    const roots = ['/usr/bin', '/usr/local/bin', '/snap/bin', ...searchPath];
    return linuxCommands.flatMap(command => roots.map(root => posix.join(root, command)));
}

function executable(path) {
    try {
        accessSync(path, constants.X_OK);
        return statSync(path).isFile();
    } catch (error) {
        if (['ENOENT', 'ENOTDIR', 'EACCES'].includes(error.code)) return false;
        throw error;
    }
}

async function launchBrowser(chromium, {
    platform = process.platform, env = process.env, home = homedir(), canRun = executable
} = {}) {
    const launch = async executablePath => ({ browser: await chromium.launch({ executablePath }), executablePath });
    // A pinned browser must fail visibly if it cannot launch, especially in CI.
    if (env.CHROME_BIN) return launch(env.CHROME_BIN);

    const failures = [];
    const paths = new Set([...candidates(platform, env, home), chromium.executablePath()]);
    for (const executablePath of paths) {
        if (!canRun(executablePath)) continue;
        try {
            // Launch one at a time so only the selected browser creates a live profile.
            // eslint-disable-next-line no-await-in-loop
            return await launch(executablePath);
        } catch (error) {
            failures.push(error);
            console.warn(`Browser launch failed for ${executablePath}: ${error.message}`);
        }
    }
    const reason = failures.length ? 'No detected Chromium browser could start.' : 'No Chromium browser found.';
    throw new AggregateError(failures, reason + ' Install Chrome, Brave, Edge, Chromium or Vivaldi, or set CHROME_BIN to the browser executable.');
}

module.exports = launchBrowser;
