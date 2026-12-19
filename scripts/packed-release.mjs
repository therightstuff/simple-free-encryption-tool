import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';

const read = (file) => readFileSync(file, 'utf8');
const github = 'https://github.com/therightstuff/simple-free-encryption-tool/blob/master/';
const readme = 'README.md';
const quickStart = 'docs/quick-start.md';
const guides = [quickStart, '#cryptography-101', 'docs/providers.md', 'docs/migration/index.md',
    'docs/algorithms/index.md', 'docs/usage.md', 'docs/keys-and-messages.md'];
const docs = readdirSync('docs', { recursive: true })
    .filter((path) => path.endsWith('.md'))
    .map((path) => join('docs', path));
const overview = read(readme);
const entries = overview.split('\n').filter(line => line.startsWith('- ['));
for (const guide of guides) {
    const entry = entries.find(line => line.includes('](' + guide + ')'));
    assert.ok(entry?.split(' — ')[1]?.trim(), 'Expected a described guide for ' + guide);
}
assert.doesNotMatch(overview, /^```/m, 'Keep runnable examples in the quick start');
for (const source of [readme, ...docs]) {
    for (const [, url] of read(source).matchAll(/\]\(([^)]+)\)/g)) {
        const [path, anchor] = url.split('#');
        assert.ok(!path.startsWith(github), source + ' must use a relative project link for ' + url);
        if (path.includes('://')) continue;
        const target = path ? resolve(dirname(source), path) : source;
        assert.ok(existsSync(target), source + ' links to ' + target);
        if (anchor) {
            const headings = Array.from(read(target).matchAll(/^#+ (.+)$/gm), (m) =>
                m[1]
                    .toLowerCase()
                    .replaceAll(/[^a-z0-9 -]/g, '')
                    .replaceAll(' ', '-')
            );
            assert.ok(headings.includes(anchor), source + ' missing ' + url);
        }
    }
}

const directory = mkdtempSync(join(tmpdir(), 'sfet-release-'));
const run = (cmd, args) => execFileSync(cmd, args, { cwd: directory, encoding: 'utf8', timeout: 120000 });
const snippets = (path) =>
    read(path)
        .split('```js\n')
        .slice(1)
        .map((block) => block.split('```')[0]);
function example(code) {
    writeFileSync(join(directory, 'example.cjs'), code);
    return run(process.execPath, ['example.cjs']);
}
try {
    const archive = execFileSync(
        process.execPath,
        [process.env.npm_execpath, 'pack', '--silent', '--ignore-scripts', '--pack-destination', directory],
        { encoding: 'utf8' }
    ).trim();
    writeFileSync(join(directory, 'package.json'), '{"private":true}');
    const install = ['install', '--ignore-scripts', '--prefer-offline', '--no-audit', '--no-fund'];
    run(process.execPath, [process.env.npm_execpath, ...install, './' + archive]);
    assert.ok(!existsSync(join(directory, 'node_modules/@noble/post-quantum')));
    const [basic, quick] = snippets(quickStart);
    assert.match(example(basic), /Meet at noon/);
    run(process.execPath, [process.env.npm_execpath, ...install, '@noble/post-quantum@0.8.0']);
    assert.match(example(quick), /Meet at noon\s+Bring a map/);
    const prefix = quick.slice(0, quick.indexOf('    const key ='));
    const blocks = docs.filter((path) => path.startsWith('docs/algorithms/')).flatMap(snippets);
    blocks.push(snippets('docs/migration/index.md').join('\n'));
    const code = prefix + blocks.map((block) => '{\n' + block + '\n}').join('\n') + '\n}\nmain();';
    assert.match(example(code), /Bring a map/);
    console.log('Packed release, optional peer, guide targets and Node examples passed');
} finally {
    rmSync(directory, { recursive: true, force: true });
}
