import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { rmSync } from 'node:fs';
import { PassThrough, Readable } from 'node:stream';
import { fileURLToPath } from 'node:url';
import { runHookEntry } from '../src/hook-entry.mjs';
import { initializeHookRepo } from './hook-helpers.mjs';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const CLI = fileURLToPath(new URL('../bin/aimhooman.mjs', import.meta.url));
const HOOK_ENTRY_URL = new URL('../src/hook-entry.mjs', import.meta.url).href;

async function captureRunHookEntry(args, options) {
    const writes = [];
    const origWrite = process.stdout.write.bind(process.stdout);
    process.stdout.write = (chunk, ...rest) => {
        if (typeof chunk === 'string' && chunk.startsWith('{')) {
            writes.push(chunk);
            return true;
        }
        return origWrite(chunk, ...rest);
    };
    try {
        const status = await runHookEntry(args, options);
        return { status, stdout: writes.join('') };
    } finally {
        process.stdout.write = origWrite;
    }
}

function median(values) {
    const sorted = [...values].sort((a, b) => a - b);
    return sorted[Math.floor(sorted.length / 2)];
}

test('non-shell pre-tool-use skips heavy parser modules in isolated process and bin router', async () => {
    const nonShellTools = ['Read', 'Edit', 'Write', 'Grep', 'Glob', 'mcp__fs__read_file'];

    // Verify in-process fast-path returns 0 with empty stdout for each non-shell tool.
    for (const tool of nonShellTools) {
        const { status, stdout } = await captureRunHookEntry(['pre-tool-use'], {
            stdin: Readable.from([JSON.stringify({ tool_name: tool, tool_input: { file_path: 'README.md' } })]),
        });
        assert.equal(status, 0, tool);
        assert.equal(stdout, '', tool);
    }

    // Prove in a fresh child Node process that neither runHookEntry nor bin/aimhooman.mjs
    // ever loads hook.mjs, shell-parse.mjs, src/shell/*, or cli.mjs for non-shell tools.
    const guardHook = [
        "import * as mod from 'node:module';",
        "const forbidden = /\\/(hook|shell-parse|cli)\\.mjs$|\\/src\\/shell\\//;",
        "const check = (url) => { if (forbidden.test(url)) throw new Error('unexpected module load: ' + url); };",
        "if (typeof mod.registerHooks === 'function') {",
        "  mod.registerHooks({ load(url, ctx, next) { check(url); return next(url, ctx); } });",
        "} else {",
        "  const src = 'const f=/\\\\/(hook|shell-parse|cli)\\\\.mjs$|\\\\/src\\\\/shell\\\\//;export async function load(u,c,n){if(f.test(u))throw new Error(\"unexpected module load: \"+u);return n(u,c);}';",
        "  mod.register('data:text/javascript,' + encodeURIComponent(src));",
        "}",
    ].join('\n');

    const probeScript = [
        `const { runHookEntry } = await import(${JSON.stringify(HOOK_ENTRY_URL)});`,
        "const { Readable } = await import('node:stream');",
        `for (const tool of ${JSON.stringify(nonShellTools)}) {`,
        "  const code = await runHookEntry(['pre-tool-use'], { stdin: Readable.from([JSON.stringify({ tool_name: tool })]) });",
        "  if (code !== 0) process.exit(code || 1);",
        "}",
    ].join('\n');

    const child = spawnSync(
        process.execPath,
        ['--import', `data:text/javascript,${encodeURIComponent(guardHook)}`, '--input-type=module', '-e', probeScript],
        { encoding: 'utf8' },
    );
    assert.equal(child.status, 0, child.stderr);

    const cliChild = spawnSync(
        process.execPath,
        ['--import', `data:text/javascript,${encodeURIComponent(guardHook)}`, CLI, 'hook', 'pre-tool-use'],
        { input: JSON.stringify({ tool_name: 'Read', tool_input: { file_path: 'README.md' } }), encoding: 'utf8' },
    );
    assert.equal(cliChild.status, 0, cliChild.stderr);
    assert.equal(cliChild.stdout, '');
});

test('non-shell hook pre-tool-use fast-path latency stays under 25ms', async (t) => {
    const payload = JSON.stringify({ tool_name: 'Read', tool_input: { file_path: 'README.md' } });
    const inProcSamples = [];
    for (let i = 0; i < 7; i++) {
        const start = performance.now();
        const { status } = await captureRunHookEntry(['pre-tool-use'], {
            stdin: Readable.from([payload]),
        });
        inProcSamples.push(performance.now() - start);
        assert.equal(status, 0);
    }
    assert.ok(median(inProcSamples) < 25, `in-process median ${median(inProcSamples)}ms >= 25ms`);

    // Strip NODE_V8_COVERAGE so subprocess timing measures production startup rather than
    // V8 coverage JSON serialization (tests 1 and 4 still cover bin/aimhooman.mjs and hook-entry.mjs).
    const benchEnv = { ...process.env };
    delete benchEnv.NODE_V8_COVERAGE;

    // Measure subprocess overhead relative to bare ESM node with symmetric stdin pipe setup.
    const measureSpawn = (args, input) => {
        const start = performance.now();
        const res = spawnSync(process.execPath, args, { input, encoding: 'utf8', env: benchEnv });
        const elapsed = performance.now() - start;
        assert.equal(res.status, 0, res.stderr);
        return elapsed;
    };
    const bareArgs = ['--input-type=module', '-e', ''];
    const hookArgs = [CLI, 'hook', 'pre-tool-use'];
    measureSpawn(bareArgs, '');
    measureSpawn(hookArgs, payload);

    const bareSamples = [];
    const hookSamples = [];
    for (let i = 0; i < 7; i++) {
        bareSamples.push(measureSpawn(bareArgs, ''));
        hookSamples.push(measureSpawn(hookArgs, payload));
    }
    // Use the fastest sample of each to exclude transient OS scheduling spikes under parallel CI runs.
    const bareMin = Math.min(...bareSamples);
    const hookMin = Math.min(...hookSamples);
    const delta = hookMin - bareMin;
    t.diagnostic(`fast-path subprocess min: hook=${hookMin.toFixed(2)}ms bare=${bareMin.toFixed(2)}ms delta=${delta.toFixed(2)}ms`);
    // Parallel test workers on shared Node 22 CI runners add 15-30ms of ESM/stat jitter;
    // test 1 deterministically enforces zero heavy module loads, while this bounds subprocess overhead.
    const deltaLimit = process.platform === 'win32' ? 75 : 50;
    assert.ok(delta < deltaLimit, `subprocess delta over bare node was ${delta.toFixed(2)}ms (>= ${deltaLimit}ms)`);
});

test('runHookEntry denies malformed, empty, oversized, errored, and timed-out stdin', async () => {
    const expectDeny = async (rawOrStream, options, reasonPattern) => {
        const stdin = typeof rawOrStream === 'string' ? Readable.from([rawOrStream]) : rawOrStream;
        const { status, stdout } = await captureRunHookEntry(['pre-tool-use'], { stdin, ...options });
        assert.equal(status, 0);
        const parsed = JSON.parse(stdout);
        assert.equal(parsed.permissionDecision, 'deny');
        assert.equal(parsed.hookSpecificOutput.permissionDecision, 'deny');
        assert.equal(parsed.hookSpecificOutput.hookEventName, 'PreToolUse');
        assert.match(parsed.permissionDecisionReason, reasonPattern);
    };

    await expectDeny('', {}, /was empty/);
    await expectDeny('   \n\t  ', {}, /was empty/);
    await expectDeny('{not-json', {}, /is not valid JSON/);
    await expectDeny('[]', {}, /must be a JSON object/);
    await expectDeny('null', {}, /must be a JSON object/);
    await expectDeny('"hello"', {}, /must be a JSON object/);
    await expectDeny('{"tool_name":"Read"}', { maxBytes: 8 }, /exceeded the 8-byte input limit/);

    const ttyStream = Object.assign(new PassThrough(), { isTTY: true });
    await expectDeny(ttyStream, {}, /was empty/);

    const errorStream = new PassThrough();
    const errorPromise = expectDeny(errorStream, {}, /is not valid JSON \(boom\)/);
    queueMicrotask(() => errorStream.emit('error', new Error('boom')));
    await errorPromise;

    // Stdin timeout before EOF emits a host-deadline deny JSON.
    const hanging = new PassThrough();
    await expectDeny(
        hanging,
        { since: performance.now() - 59_990 },
        /ran out of the 60 seconds its host allows\); run it in simpler steps\./,
    );

    // Legacy Copilot payloads (toolName without tool_name) default to a 5s host deadline when AIMHOOMAN_HOOK_SECONDS is unset.
    const prevSeconds = process.env.AIMHOOMAN_HOOK_SECONDS;
    delete process.env.AIMHOOMAN_HOOK_SECONDS;
    try {
        await expectDeny(
            JSON.stringify({ toolName: 'bash', toolArgs: { command: 'git status' } }),
            { since: performance.now() - 4500 },
            /ran out of the 5 seconds its host allows\); the hook file here does not pass its timeout/,
        );

        // AIMHOOMAN_HOOK_SECONDS overrides the 5s legacy deadline.
        process.env.AIMHOOMAN_HOOK_SECONDS = '30';
        await expectDeny(
            JSON.stringify({ toolName: 'bash', toolArgs: { command: 'git status' } }),
            { since: performance.now() - 25_000 },
            /ran out of the 30 seconds its host allows\); run it in simpler steps\./,
        );
    } finally {
        if (prevSeconds === undefined) delete process.env.AIMHOOMAN_HOOK_SECONDS;
        else process.env.AIMHOOMAN_HOOK_SECONDS = prevSeconds;
    }
});

test('shell tools route through src/hook.mjs and bin router validates hook events', async () => {
    const strictRepoDir = mkdtempSync(join(tmpdir(), 'aim-hook-entry-strict-'));
    const cleanRepoDir = mkdtempSync(join(tmpdir(), 'aim-hook-entry-clean-'));
    try {
        initializeHookRepo(strictRepoDir, 'strict');
        initializeHookRepo(cleanRepoDir, 'clean');

        // Shell tools via bin/aimhooman.mjs lazily import src/hook.mjs with pre-read stdin.
        const blocked = spawnSync(process.execPath, [CLI, 'hook', 'pre-tool-use'], {
            cwd: strictRepoDir,
            input: JSON.stringify({ tool_name: 'Bash', tool_input: { command: 'git commit --no-verify -m x' } }),
            encoding: 'utf8',
        });
        assert.equal(blocked.status, 0, blocked.stderr);
        const denied = JSON.parse(blocked.stdout);
        assert.equal(denied.permissionDecision, 'deny');
        assert.match(denied.permissionDecisionReason, /bypass|--no-verify/i);

        const psBlocked = spawnSync(process.execPath, [CLI, 'hook', 'pre-tool-use'], {
            cwd: strictRepoDir,
            input: JSON.stringify({ tool_name: 'powershell', tool_input: { command: 'git commit --no-verify -m x' } }),
            encoding: 'utf8',
        });
        assert.equal(psBlocked.status, 0, psBlocked.stderr);
        assert.equal(JSON.parse(psBlocked.stdout).permissionDecision, 'deny');

        for (const toolName of ['command', 'my_command', 'custom.command', 'tool:command']) {
            const out = spawnSync(process.execPath, [CLI, 'hook', 'pre-tool-use'], {
                cwd: strictRepoDir,
                input: JSON.stringify({ tool_name: toolName, tool_input: { command: 'git commit --no-verify -m x' } }),
                encoding: 'utf8',
            });
            assert.equal(out.status, 0, `${toolName}: ${out.stderr}`);
            const parsed = JSON.parse(out.stdout);
            assert.equal(parsed.permissionDecision, 'deny', toolName);
            assert.match(parsed.permissionDecisionReason, /bypass|--no-verify/i, toolName);
        }

        // In-process shell tool routing via runHookEntry also evaluates hooks without re-reading stdin.
        const origCwd = process.cwd();
        process.chdir(cleanRepoDir);
        try {
            const safeInProc = await captureRunHookEntry(['pre-tool-use'], {
                stdin: Readable.from([JSON.stringify({ tool_name: 'Bash', tool_input: { command: 'echo ok' } })]),
            });
            assert.equal(safeInProc.status, 0);
            assert.equal(safeInProc.stdout, '');
        } finally {
            process.chdir(origCwd);
        }

        // session-start and invalid event invocation through bin/aimhooman.mjs.
        const sessionStart = spawnSync(process.execPath, [CLI, 'hook', 'session-start'], {
            cwd: cleanRepoDir,
            input: '{}',
            encoding: 'utf8',
        });
        assert.equal(sessionStart.status, 0, sessionStart.stderr);

        for (const badArgs of [['hook'], ['hook', 'unknown-event'], ['hook', 'pre-tool-use', 'extra']]) {
            const invalid = spawnSync(process.execPath, [CLI, ...badArgs], {
                cwd: cleanRepoDir,
                encoding: 'utf8',
            });
            assert.equal(invalid.status, 20, `${badArgs.join(' ')} exited ${invalid.status}`);
            assert.match(invalid.stderr, /hook requires exactly one supported event/);
        }

        // Abrupt stdin close before EOF fails closed immediately instead of stalling until host timeout.
        const abrupt = new Readable({ read() {} });
        const start = performance.now();
        setTimeout(() => abrupt.destroy(), 10);
        const closedOut = await captureRunHookEntry(['pre-tool-use'], { stdin: abrupt });
        const elapsed = performance.now() - start;
        assert.equal(closedOut.status, 0);
        assert.equal(JSON.parse(closedOut.stdout).permissionDecision, 'deny');
        assert.ok(elapsed < 5000, `abrupt stdin close took ${elapsed.toFixed(0)}ms`);

        // Non-stringifiable tool_name values fail closed with valid deny JSON instead of crashing.
        const weird = await captureRunHookEntry(['pre-tool-use'], {
            stdin: Readable.from(['{"tool_name":{"toString":null},"tool_input":{"command":"git commit --no-verify -m x"}}']),
        });
        assert.equal(weird.status, 0);
        assert.equal(JSON.parse(weird.stdout).permissionDecision, 'deny');

        // Huge AIMHOOMAN_HOOK_SECONDS values clamp timer delay instead of overflowing to 1ms timeout.
        const prevSec = process.env.AIMHOOMAN_HOOK_SECONDS;
        process.env.AIMHOOMAN_HOOK_SECONDS = '1000000000';
        try {
            const slow = new PassThrough();
            const pending = captureRunHookEntry(['pre-tool-use'], { stdin: slow });
            setTimeout(() => slow.end(JSON.stringify({ tool_name: 'Read', tool_input: { file_path: 'README.md' } })), 30);
            const clamped = await pending;
            assert.equal(clamped.status, 0);
            assert.equal(clamped.stdout, '');
        } finally {
            if (prevSec === undefined) delete process.env.AIMHOOMAN_HOOK_SECONDS;
            else process.env.AIMHOOMAN_HOOK_SECONDS = prevSec;
        }
    } finally {
        rmSync(strictRepoDir, { recursive: true, force: true });
        rmSync(cleanRepoDir, { recursive: true, force: true });
    }
});
