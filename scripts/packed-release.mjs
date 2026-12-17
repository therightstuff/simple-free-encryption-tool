import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';

const read = (file) => readFileSync(file, 'utf8');
const github = 'https://github.com/therightstuff/simple-free-encryption-tool/blob/master/';
const guides = ['quick-start', 'introduction', 'providers', 'migration/index', 'algorithms/index'];
const docs = readdirSync('docs', { recursive: true })
    .filter((path) => path.endsWith('.md'))
    .map((path) => join('docs', path));
for (const guide of guides) assert.ok(read('README.md').includes(github + 'docs/' + guide + '.md'));
for (const source of ['README.md', ...docs]) {
    for (const [, url] of read(source).matchAll(/\]\(([^)]+)\)/g)) {
        const [path, anchor] = url.split('#');
        if (path.includes('://') && !path.startsWith(github)) continue;
        const target = path ? resolve(dirname(source), path) : source;
        const destination = path.startsWith(github) ? path.slice(github.length) : target;
        assert.ok(existsSync(destination), source + ' links to ' + target);
        if (anchor) {
            const headings = Array.from(read(destination).matchAll(/^#+ (.+)$/gm), (m) =>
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
    assert.match(example(snippets('README.md')[0]), /Meet at noon/);
    run(process.execPath, [process.env.npm_execpath, ...install, '@noble/post-quantum@0.8.0']);
    const [quick] = snippets('docs/quick-start.md');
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
