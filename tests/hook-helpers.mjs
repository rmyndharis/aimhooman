import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join } from 'node:path';

export const CLI = join(process.cwd(), 'bin/aimhooman.mjs');

function windowsCommands(name) {
    try {
        return execFileSync('where.exe', [name], { encoding: 'utf8' })
            .split(/\r?\n/)
            .filter(Boolean);
    } catch {
        return [];
    }
}

function resolveBash() {
    if (process.platform !== 'win32') return '/bin/bash';
    for (const gitPath of windowsCommands('git.exe')) {
        const gitDirectory = dirname(gitPath);
        const root = ['bin', 'cmd'].includes(basename(gitDirectory).toLowerCase())
            ? dirname(gitDirectory)
            : gitDirectory;
        const candidate = join(root, 'bin', 'bash.exe');
        if (existsSync(candidate)) return candidate;
    }
    const direct = windowsCommands('bash.exe').find((path) => existsSync(path));
    if (direct) return direct;
    throw new Error('Git for Windows bash.exe is required for shell integration tests');
}

export const BASH = resolveBash();

export function shellPath(value) {
    return value.replaceAll('\\', '/');
}

export function shellQuote(value) {
    return `'${shellPath(value).replace(/'/g, `'\\''`)}'`;
}

export function initializeHookRepo(dir, profile) {
    mkdirSync(dir, { recursive: true });
    execFileSync('git', ['init', '-q'], { cwd: dir });
    execFileSync('git', ['config', 'user.email', 't@t'], { cwd: dir });
    execFileSync('git', ['config', 'user.name', 't'], { cwd: dir });
    writeFileSync(join(dir, 'README.md'), 'base\n');
    execFileSync('git', ['add', 'README.md'], { cwd: dir });
    execFileSync('git', ['commit', '--no-verify', '-q', '-m', 'base'], { cwd: dir });
    execFileSync(process.execPath, [CLI, 'init', '--profile', profile], { cwd: dir });
    return dir;
}

export function makeHookRepo(profile, prefix) {
    return initializeHookRepo(mkdtempSync(join(tmpdir(), prefix)), profile);
}

// The retired built-in secret rules have a stand-in for the bypass tests: a
// local pack can still declare category "secret", and that is the one category
// the clean-profile backstop denies when the Git guard is bypassed.
export function writeLocalSecretRule(dir, rule = {}) {
    mkdirSync(join(dir, '.git/aimhooman/rules'), { recursive: true });
    writeFileSync(join(dir, '.git/aimhooman/rules/local.json'), JSON.stringify([{
        id: 'local.acme-secret',
        version: 1,
        provider: 'local',
        category: 'secret',
        kind: 'path',
        match: { paths: ['acme.env'] },
        actions: { clean: 'block', strict: 'block', compliance: 'block' },
        reason: 'ACME credential file',
        ...rule,
    }]));
}

export function stageLocalSecretContent(dir, file = 'notes.txt') {
    writeLocalSecretRule(dir, {
        id: 'local.blocked-secret',
        kind: 'code',
        match: { content: ['BLOCKED-SECRET'] },
        reason: 'ACME token content',
    });
    writeFileSync(join(dir, file), 'safe\nBLOCKED-SECRET\n');
    execFileSync('git', ['add', file], { cwd: dir });
}

export function gitValue(cwd, ...args) {
    return execFileSync('git', args, { cwd, encoding: 'utf8' }).trim();
}

export async function invokePreToolUse(cwd, payload, options) {
    return invokePreToolUseRaw(cwd, JSON.stringify(payload), options);
}

// No host waits on a check that a test runs in its own process, and one cut off there skips
// the cleanup the next test needs, so its time starts an hour from now. A test of the time
// passes its own start.
export async function invokePreToolUseRaw(cwd, rawPayload, options = { since: performance.now() + 3_600_000 }) {
    const { runHook } = await import('../src/hook.mjs');
    const { Readable } = await import('node:stream');
    const writes = [];
    const origWrite = process.stdout.write.bind(process.stdout);
    const stdinDesc = Object.getOwnPropertyDescriptor(process, 'stdin');
    const realCwd = process.cwd();
    process.stdout.write = (chunk, ...args) => {
        if (typeof chunk === 'string' && chunk.startsWith('{')) {
            writes.push(chunk);
            return true;
        }
        return origWrite(chunk, ...args);
    };
    Object.defineProperty(process, 'stdin', {
        value: Readable.from([rawPayload]),
        configurable: true,
    });
    process.chdir(cwd);
    try {
        await runHook(['pre-tool-use'], options);
    } finally {
        Object.defineProperty(process, 'stdin', stdinDesc);
        process.stdout.write = origWrite;
        process.chdir(realCwd);
    }
    return writes.length ? JSON.parse(writes.join('')) : null;
}
