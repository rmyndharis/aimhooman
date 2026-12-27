import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { chmodSync, existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, dirname, join, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadRules } from '../src/rules.mjs';
import {
    RULESET_END,
    RULESET_START,
    extractRuleset,
    normalizedRuleset,
} from '../src/ruleset-text.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const registry = JSON.parse(readFileSync(join(ROOT, 'docs/hosts.json'), 'utf8'));
const providerTerms = new Map([
    ['claude-code', '.claude'],
    ['codex', '.codex'],
    ['copilot', '.copilot'],
    ['cursor', '.cursor'],
    ['aider', 'aider'],
    ['crush', '.crush'],
    ['specstory', '.specstory'],
    ['continue', '.continue'],
    ['playwright-mcp', '.playwright-mcp'],
    ['remember', '.remember'],
    ['superpowers', '.superpowers'],
]);

test('adapter copies contain only their wrapper and the ordered canonical ruleset', () => {
    const canonicalText = readFileSync(join(ROOT, 'AGENTS.md'), 'utf8');
    const canonical = normalizedRuleset(canonicalText, 'AGENTS.md');
    const registered = new Set(registry.hosts.map((host) => host.canonical_copy).filter(Boolean));
    const discovered = new Set(findMarkedMarkdown(ROOT)
        .filter((path) => path !== 'AGENTS.md'));
    assert.deepEqual([...registered].sort(), [...discovered].sort());

    for (const path of registered) {
        const text = readFileSync(join(ROOT, path), 'utf8');
        assert.equal(normalizedRuleset(text, path), canonical, `${path} ruleset differs from AGENTS.md`);
        const wrapper = removeRuleset(text).trim();
        assert.match(
            wrapper,
            /^(?:---\r?\n[\s\S]*?\r?\n---\r?\n\r?\n)?# aimhooman$/,
            `${path} contains policy text outside the canonical ruleset region`,
        );
    }
    assert.equal(removeRuleset(canonicalText).trim(), '# aimhooman: ship it like a hooman');
});

test('ruleset comparison preserves meaningful Markdown whitespace', () => {
    const canonical = [
        RULESET_START,
        '- command:',
        '    nested: true',
        RULESET_END,
    ].join('\n');
    const drifted = [
        RULESET_START,
        '- command:',
        '  nested: true',
        RULESET_END,
    ].join('\r\n');
    assert.notEqual(normalizedRuleset(drifted), normalizedRuleset(canonical));
    assert.equal(normalizedRuleset(canonical.replace(/\n/g, '\r\n')), normalizedRuleset(canonical));
});

test('host registry paths exist and the generated support table is current', () => {
    assert.equal(registry.schema_version, 1);
    const ids = new Set();
    for (const host of registry.hosts) {
        assert.equal(ids.has(host.id), false, `duplicate host id: ${host.id}`);
        ids.add(host.id);
        assert.match(host.spec, /^https:\/\//);
        assert.ok(host.files.length > 0);
        assert.ok(['static', 'live'].includes(host.check_level), `${host.id}: unexpected check_level ${host.check_level}`);
        assert.match(host.last_checked, /^\d{4}-\d{2}-\d{2}$/);
        assert.equal(typeof host.version_checked, 'string');
        assert.ok(host.version_checked.length > 0);
        for (const path of host.files) assert.equal(existsSync(join(ROOT, path)), true, `${host.id}: ${path}`);
        if (host.canonical_copy) assert.ok(host.files.includes(host.canonical_copy));
    }
    execFileSync(process.execPath, ['scripts/sync-hosts.mjs', '--check'], { cwd: ROOT });
});

test('GitHub Copilot hooks preserve enforcement exits on Bash and PowerShell', () => {
    const manifest = JSON.parse(readFileSync(join(ROOT, '.github/hooks/aimhooman.json'), 'utf8'));
    for (const event of ['sessionStart', 'preToolUse']) {
        for (const hook of manifest.hooks[event]) {
            assert.match(hook.bash, /^if command -v aimhooman/);
            assert.doesNotMatch(hook.bash, /aimhooman hook .* \|\| exit 0/);
            assert.match(hook.powershell, /Get-Command aimhooman/);
            assert.match(hook.powershell, /exit \$LASTEXITCODE/);
        }
    }
});

// A host runs the tool call when the hook cannot start, fails or runs out of time, unless the
// hook's entry says that its failure blocks. The guard's does; the session-start hook guards
// nothing.
test('the plugin hook file blocks the tool call when the guard itself fails', () => {
    const { hooks } = JSON.parse(readFileSync(join(ROOT, 'hooks/hooks.json'), 'utf8'));
    assert.deepEqual(hooks.PreToolUse.map((entry) => entry.hooks.map((hook) => hook.onFailure)), [['block']]);
    assert.deepEqual(hooks.SessionStart.map((entry) => entry.hooks.map((hook) => hook.onFailure)), [[undefined]]);
});

// The hook has to know how long its host waits, and a host file is read at one moment, so the
// number on the command lines is the one the host gets from the same file.
test('the GitHub Copilot hook file tells the guard the time it gives the host', () => {
    const [hook] = JSON.parse(readFileSync(join(ROOT, '.github/hooks/aimhooman.json'), 'utf8')).hooks.preToolUse;
    assert.equal(hook.bash.match(/ AIMHOOMAN_HOOK_SECONDS=(\d+) aimhooman hook pre-tool-use;/)?.[1], String(hook.timeoutSec));
    assert.equal(hook.powershell.match(/\$env:AIMHOOMAN_HOOK_SECONDS = '(\d+)'; & aimhooman hook pre-tool-use;/)?.[1], String(hook.timeoutSec));
});

// No other test starts the shells that run the two command lines of the Copilot hook file, so
// this one runs the line of the shell it has. The hook has to get the file's number, and the
// line has to end with the hook's status: an error is how a hook that failed refuses there.
test('a GitHub Copilot hook line hands the hook its time and returns its status', () => {
    const [hook] = JSON.parse(readFileSync(join(ROOT, '.github/hooks/aimhooman.json'), 'utf8')).hooks.preToolUse;
    const dir = mkdtempSync(join(tmpdir(), 'aim-copilot-line-'));
    try {
        // A stand-in for the installed command: it prints what it was given and exits with 7.
        if (process.platform === 'win32') {
            writeFileSync(join(dir, 'aimhooman.cmd'), '@echo off\r\necho %AIMHOOMAN_HOOK_SECONDS% %*\r\nexit /b 7\r\n');
        } else {
            writeFileSync(join(dir, 'aimhooman'), '#!/bin/sh\necho "$AIMHOOMAN_HOOK_SECONDS $*"\nexit 7\n');
            chmodSync(join(dir, 'aimhooman'), 0o755);
        }
        const env = { ...process.env };
        delete env.AIMHOOMAN_HOOK_SECONDS;
        const path = Object.keys(env).find((name) => name.toUpperCase() === 'PATH') ?? 'PATH';
        env[path] = `${dir}${delimiter}${env[path] ?? ''}`;
        const [shell, args] = process.platform === 'win32'
            ? ['powershell', ['-NoProfile', '-NonInteractive', '-Command', hook.powershell]]
            : ['bash', ['-c', hook.bash]];
        const run = spawnSync(shell, args, { env, encoding: 'utf8', timeout: 120_000 });
        assert.equal(run.status, 7, `${shell}: ${run.error?.message ?? run.stderr}`);
        assert.equal(run.stdout.trim(), `${hook.timeoutSec} hook pre-tool-use`);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('Gemini CLI context points at the canonical repository instructions', () => {
    const settings = JSON.parse(readFileSync(join(ROOT, '.gemini/settings.json'), 'utf8'));
    assert.deepEqual(settings.context?.fileName, ['AGENTS.md']);
    const gemini = registry.hosts.find((host) => host.id === 'gemini-cli');
    assert.ok(gemini?.files.includes('.gemini/settings.json'));
    assert.ok(gemini?.files.includes('GEMINI.md'));
});

test('agent policy names every provider with built-in rules', () => {
    const policy = extractRuleset(readFileSync(join(ROOT, 'AGENTS.md'), 'utf8'), 'AGENTS.md').toLowerCase();
    assertProviderCoverage(policy, loadRules());
});

test('provider sync catches a provider used only by a content rule', () => {
    const policy = extractRuleset(readFileSync(join(ROOT, 'AGENTS.md'), 'utf8'), 'AGENTS.md').toLowerCase();
    assert.throws(
        () => assertProviderCoverage(policy, [
            ...loadRules(),
            { provider: 'message-only-provider', kind: 'message' },
        ]),
        /message-only-provider/,
    );
});

function assertProviderCoverage(policy, rules) {
    const providers = new Set(rules
        .filter((rule) => !['generic', 'aimhooman'].includes(rule.provider))
        .map((rule) => rule.provider));
    const missingTerms = [...providers].filter((provider) => !providerTerms.has(provider)).sort();
    assert.deepEqual(missingTerms, [], `providers need instruction terms: ${missingTerms.join(', ')}`);
    const unusedTerms = [...providerTerms.keys()].filter((provider) => !providers.has(provider)).sort();
    assert.deepEqual(unusedTerms, [], `instruction terms have no rules: ${unusedTerms.join(', ')}`);
    for (const [provider, term] of providerTerms) {
        assert.match(policy, new RegExp(escapeRegExp(term)), `policy does not name ${provider}`);
    }
}

function removeRuleset(text) {
    extractRuleset(text);
    const start = text.indexOf(RULESET_START);
    const end = text.indexOf(RULESET_END) + RULESET_END.length;
    return text.slice(0, start) + text.slice(end);
}

function findMarkedMarkdown(directory) {
    const found = [];
    for (const entry of readdirSync(directory, { withFileTypes: true })) {
        if (['.git', 'node_modules', 'docs', '_docs'].includes(entry.name)) continue;
        const path = join(directory, entry.name);
        if (entry.isDirectory()) found.push(...findMarkedMarkdown(path));
        else if (/\.mdc?$/.test(entry.name) && readFileSync(path, 'utf8').includes(RULESET_START)) {
            // Registry paths are Git/package paths and always use forward
            // slashes, independent of the checkout host's native separator.
            found.push(relative(ROOT, path).split(sep).join('/'));
        }
    }
    return found;
}

function escapeRegExp(value) {
    return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}
