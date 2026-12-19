# Local verification

Use the Node.js version in `.nvmrc` and install the locked dependencies:

```sh
npm ci
```

## Run the demo locally

Run `npm run demo` and open http://127.0.0.1:8000/ in your browser. Press Ctrl+C to stop the server.

The server exposes only `dist/` on the loopback interface. The browser bundles are checked in. After changing the library source, run `npm run build` and refresh the page.

Public-key tools, AES and SHA-256 start expanded. Legacy MD5 and the sizes and timings panel start collapsed. When session storage is available, refreshing the tab restores each section’s open or closed state. Refreshing clears keys, messages, files and results.

## Verify changes

Run the complete definition-of-done check:

```sh
npm run verify
```

This runs lint, unit tests with coverage, both browser builds, release checks and a real browser. Unit tests run once through `npm run build`. Failures stop verification with a nonzero exit status.

The Jest command enables Node’s experimental VM modules so tests can load the real optional Noble provider through dynamic imports. This flag applies only to Jest. Coverage measures the configured source modules. The separate browser checks exercise the browser entry point and demo.

### Check the release

After building, `npm run test:release` checks published X-Wing draft 10, NIST ACVP and RFC curve vectors and Markdown targets. It packs the checkout into a disposable directory, installs it without the optional peer, then adds the pinned peer and runs the Node guides. npm needs cache access and may contact the registry. The temporary install disables lifecycle scripts and is removed on exit.

The browser runner exercises the rebuilt standalone demo, the browser quick start, historical 5.0.1 records and two-way Node interoperability. It simulates absent native ML algorithms to exercise the companion. Node 25 can emit experimental API warnings. Keep these visible. The build logs the size of each bundle. Review changes separately for the default `windowSfet.js` and the optional `noble.js`.

### Browser configuration

Run `npm run test:browser` after building, or use `npm run verify` for the full check. Both commands automatically try Chrome, Brave, Microsoft Edge, Chromium and Vivaldi, in that order. On macOS they also try Arc. An existing Playwright Chromium installation is the last fallback. The runner prints the selected executable and Chromium version.

- **macOS** checks the system and user Applications folders.
- **Windows** checks both Program Files folders and the user's local app data.
- **Linux** checks standard executable directories, Snap and absolute directories on `PATH`.

To require a particular browser, set `CHROME_BIN` to its executable. For example, on macOS run

```sh
CHROME_BIN='/Applications/Brave Browser.app/Contents/MacOS/Brave Browser' npm run test:browser
```

If that executable fails, the command stops. Automatic discovery only retries launch failures. A failed interoperability check always fails the run.

Playwright launches a separate headless browser with a temporary profile and closes it after the checks. No personal browser profile is used.

## Local quality rules

```sh
npm run lint
```

ESLint and SonarJS run locally without a Sonar account, server, token or paid license. After dependencies are installed, lint needs no network access. Configuration lives in `eslint.config.mjs`; the lockfile records exact dependency versions.

Lint covers authored JavaScript, including test and automation scripts and inline JavaScript in `dist/index.html`. Generated bundles, vendor scripts and coverage output are excluded. The configuration enables ESLint and SonarJS recommended rules, `no-await-in-loop`, and a property restriction for deprecated `execCommand`. The latter detects the clipboard API without requiring a type-aware analyzer.

Fix findings before calling work complete. Only use narrow, explained exceptions where changing the code would undermine correctness or supported compatibility. Read-only browser assertions can run together; operations changing a shared page's viewport or AES mode must stay sequential.

These checks are not an exact replica of SonarCloud analysis, and do not update its dashboard. The GitHub Test and Build workflow runs the same `npm run verify` command and checks for generated-file drift. Repository administrators can require that job in branch rules to enforce verification before merging.
