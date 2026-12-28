import test from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Script } from 'node:vm';
import {
    lineUnits,
    normalizeAnsiCQuotes,
    parseGit,
    stripShellComments,
} from '../src/shell-parse.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const SRC_DIR = join(ROOT, 'src');

function runWithTimeout(fn, timeoutMs) {
    const key = Symbol.for('aimhooman.test.timeoutCheck');
    const script = new Script("globalThis[Symbol.for('aimhooman.test.timeoutCheck')]()");
    globalThis[key] = fn;
    try {
        return script.runInThisContext({ timeout: timeoutMs });
    } finally {
        delete globalThis[key];
    }
}

function nestedBashCommand(depth, innerCommand) {
    let current = innerCommand;
    for (let i = 0; i < depth; i += 1) {
        const escaped = current.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
        current = `bash -c "${escaped}"`;
    }
    return current;
}

function abortWithTimeout(buildCommand, cwd) {
    for (const count of [4000, 12000, 24000]) {
        try {
            runWithTimeout(() => parseGit(buildCommand(count), cwd), 1);
        } catch (error) {
            if (error?.code === 'ERR_SCRIPT_EXECUTION_TIMEOUT') return true;
            throw error;
        }
    }
    return false;
}

test('vm.Script timeout inside parseGit never leaks depth, per-parse context, or memo state', () => {
    const timedOutRepo = join(tmpdir(), 'aim-timed-out-repo');
    const cleanRepo = join(tmpdir(), 'aim-clean-repo');
    const globRepo = join(tmpdir(), 'aim-glob-repo');

    const timedOut = abortWithTimeout((count) => {
        const units = Array.from(
            { length: count },
            (_, index) => `V${index}=.git/hooks; echo "leaked-${index}" > leaked-${index}.sh;`,
        ).join(' ');
        return nestedBashCommand(
            4,
            `H=.git/hooks; find .git/hooks -type f; ${units} echo .g(i)t; git push --no-verify origin main`,
        );
    }, timedOutRepo);
    assert.equal(timedOut, true, 'expected vm.Script to abort parseGit with ERR_SCRIPT_EXECUTION_TIMEOUT');

    // parseDepth must restart at 0 so a depth-12 nested command right after timeout still resolves.
    const deepNested = nestedBashCommand(12, 'git push --no-verify origin main');
    const deepParsed = parseGit(deepNested, cleanRepo);
    assert.equal(deepParsed.unreadable, false);
    assert.equal(
        deepParsed.commands.some((candidate) => candidate.verb === 'push' && candidate.noVerify),
        true,
        'depth-12 nested push after timeout must parse without hitting MAX_PARSE_DEPTH',
    );

    // Outer cwd, line, writtenInLine, valuesAround, spelledAround, spelledFinds, and groupsAreGlobs stay clean.
    const clean = parseGit('git commit -m ok', cleanRepo);
    assert.equal(clean.commit, true);
    assert.equal(clean.noVerify, false);
    assert.equal(clean.uncertainShell, false);
    assert.equal(clean.unreadable, false);
    assert.equal(clean.commands.length, 1);
    assert.equal(clean.commands[0].verb, 'commit');
    assert.equal(clean.commands[0].cwd, cleanRepo);
    assert.deepEqual(clean.gitCwds, [cleanRepo]);

    // Inline script state written during the timed-out call must not appear in subsequent script candidates.
    const scripted = parseGit('echo "fresh-only" > run.sh && sh run.sh', cleanRepo);
    const scriptCandidate = scripted.commands.find((candidate) => candidate.verb === 'script');
    assert.ok(scriptCandidate);
    assert.deepEqual(scriptCandidate.inline, ['\nfresh-only']);
    assert.equal(scriptCandidate.inline.some((line) => line.includes('leaked-')), false);

    // Groups-as-globs expansion during an aborted parse must not poison subsequent lex/expand calls.
    const globTimedOut = abortWithTimeout(
        (count) => `echo .g(i)t; ${Array.from({ length: count }, (_, i) => `echo g${i}`).join('; ')}`,
        globRepo,
    );
    assert.equal(globTimedOut, true, 'expected vm.Script to abort groups-as-globs parse');

    assert.equal(normalizeAnsiCQuotes("$'\\x61\\x62'"), '"ab"');
    assert.equal(stripShellComments('echo ok # comment\n'), 'echo ok \n');
    assert.deepEqual(
        lineUnits('echo a && echo b').map((unit) => unit.text),
        ['echo a ', ' echo b'],
    );
});

test('src/shell modules never import shell-parse and src/ has zero circular dependencies', () => {
    const files = readdirSync(SRC_DIR, { recursive: true, withFileTypes: true })
        .filter((entry) => entry.isFile() && entry.name.endsWith('.mjs'))
        .map((entry) => resolve(entry.parentPath, entry.name))
        .sort();

    const shellParsePath = resolve(SRC_DIR, 'shell-parse.mjs');
    const shellDir = `${resolve(SRC_DIR, 'shell')}/`;
    const graph = new Map();

    for (const file of files) {
        const source = readFileSync(file, 'utf8');
        const imports = [];
        for (const match of source.matchAll(/(?:^|\n)\s*import\s+(?:[^'"]*?\s+from\s+)?['"](\.[^'"]+)['"]/g)) {
            const target = resolve(dirname(file), match[1]);
            imports.push(target);
            if (file.startsWith(shellDir)) {
                assert.notEqual(target, shellParsePath, `${file} must not import shell-parse.mjs`);
            }
        }
        graph.set(file, imports);
    }

    const state = new Map();
    const stack = [];
    function visit(node) {
        const current = state.get(node);
        if (current === 'visiting') {
            const cycleStart = stack.indexOf(node);
            assert.fail(`circular dependency detected: ${[...stack.slice(cycleStart), node].join(' -> ')}`);
        }
        if (current === 'visited') return;
        state.set(node, 'visiting');
        stack.push(node);
        for (const next of graph.get(node) ?? []) {
            if (graph.has(next)) visit(next);
        }
        stack.pop();
        state.set(node, 'visited');
    }

    for (const file of files) visit(file);
});

test('parseGit handles null input, cutWhere imports, prefixHooksRisk merging, and bounded recursion', () => {
    assert.equal(parseGit(null).classification, 'none');
    assert.equal(parseGit(undefined).classification, 'none');

    // Positional parameter spreading with spaces exercises cutWhere without ReferenceError.
    const cfg = parseGit('set -- "user.name" "Jane Doe"; git config $1');
    assert.equal(cfg.commands.some((c) => c.verb === 'aimhooman-hooks'), false);

    // Nested hook-touching commands preserve prefixHooksRisk through mergeGitRun.
    const nestedHooks = parseGit("eval 'rm -rf .git/hooks'");
    assert.equal(nestedHooks.prefixHooksRisk, true);

    // MAX_PARSE_DEPTH sets unreadCode: true.
    const deep = parseGit(nestedBashCommand(20, 'echo hi'));
    assert.equal(deep.unreadable, true);
    assert.equal(deep.unreadCode, true);

    // Nested cmd /c payloads stay linear instead of branching exponentially.
    let nestedCmd = 'git status';
    for (let i = 0; i < 12; i += 1) nestedCmd = `cmd /c "${nestedCmd.replaceAll('"', '\\"')}"`;
    const t0 = performance.now();
    parseGit(nestedCmd, process.cwd(), { posix: false });
    assert.ok(performance.now() - t0 < 500, 'nested cmd /c should stay linear');

    // Assignment-unit scanning stays linear on repeated '=' chains without terminators.
    const redosStart = performance.now();
    parseGit(`${'a='.repeat(40)}x; echo $a`);
    assert.ok(performance.now() - redosStart < 200, 'assignment-unit scan should stay linear');

    // Deeply nested $(...) in aimhooman name checks do not overflow the stack, and Windows shims match.
    const deepAim = `${'$('.repeat(30)}aimhooman${')'.repeat(30)} uninstall`;
    assert.doesNotThrow(() => parseGit(deepAim));
    const winShim = parseGit('aimhooman.cmd uninstall', process.cwd(), { posix: false });
    assert.equal(winShim.commands.some((c) => c.verb === 'aimhooman' && c.subcommand === 'uninstall'), true);
});
