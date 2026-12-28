import test from 'node:test';
import assert from 'node:assert';
import { execFileSync, spawnSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { appendFileSync, chmodSync, existsSync, lstatSync, mkdtempSync, mkdirSync, writeFileSync, renameSync, rmSync, readFileSync, readdirSync, statSync, symlinkSync, truncateSync, unlinkSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { join } from 'node:path';

const CLI = join(process.cwd(), 'bin/aimhooman.mjs');

// Git refuses to make a commit with nothing staged. Repair runs after git has
// already decided there is something, so unstaging the last path leaves git
// building an empty commit it would never have made on its own. The user asked
// to commit an artifact, not to mark the history with an empty one carrying that
// message.
test('a repair that empties the index stops the commit instead of leaving an empty one', () => {
    const dir = makeRepo('clean');
    try {
        const before = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: dir, encoding: 'utf8' }).trim();
        mkdirSync(join(dir, '.playwright-mcp'));
        writeFileSync(join(dir, '.playwright-mcp/trace.json'), '{}');
        execFileSync('git', ['add', '-f', '.playwright-mcp/trace.json'], { cwd: dir });

        const commit = spawnSync('git', ['commit', '-m', 'add trace'], { cwd: dir, encoding: 'utf8' });

        assert.notEqual(commit.status, 0, `git made a commit anyway: ${commit.stderr}`);
        assert.equal(
            execFileSync('git', ['rev-parse', 'HEAD'], { cwd: dir, encoding: 'utf8' }).trim(),
            before,
            'HEAD moved, so an empty commit landed'
        );
        assert.match(commit.stderr, /nothing else was staged/);
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

// The other half: when something legitimate is still staged, the repair takes the
// artifact out and the commit goes through. That is the whole point.
test('a repair that leaves real work staged lets the commit through', () => {
    const dir = makeRepo('clean');
    try {
        writeFileSync(join(dir, 'app.js'), 'ship\n');
        execFileSync('git', ['add', 'app.js'], { cwd: dir });
        mkdirSync(join(dir, '.playwright-mcp'));
        writeFileSync(join(dir, '.playwright-mcp/trace.json'), '{}');
        execFileSync('git', ['add', '-f', '.playwright-mcp/trace.json'], { cwd: dir });

        const commit = spawnSync('git', ['commit', '-m', 'add app'], { cwd: dir, encoding: 'utf8' });

        assert.equal(commit.status, 0, commit.stderr);
        const files = execFileSync('git', ['show', '--name-only', '--format=', 'HEAD'], {
            cwd: dir,
            encoding: 'utf8',
        }).trim();
        assert.equal(files, 'app.js');
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

function makeRepo(profile) {
    const dir = mkdtempSync(join(tmpdir(), 'aim-cli-'));
    execFileSync('git', ['init', '-q'], { cwd: dir });
    execFileSync('git', ['config', 'user.email', 't@t'], { cwd: dir });
    execFileSync('git', ['config', 'user.name', 't'], { cwd: dir });
    writeFileSync(join(dir, 'README.md'), 'x');
    execFileSync('git', ['add', 'README.md'], { cwd: dir });
    execFileSync('git', ['commit', '-q', '-m', 'init'], { cwd: dir });
    execFileSync('node', [CLI, 'init', '--profile', profile], { cwd: dir });
    return dir;
}

function run(cmd, args, cwd) {
    try { return execFileSync('node', [CLI, cmd, ...args], { cwd, encoding: 'utf8' }); }
    catch (e) { return { code: e.status, stderr: e.stderr }; }
}

function result(cmd, args, cwd, input, env) {
    return spawnSync('node', [CLI, cmd, ...args], {
        cwd,
        input,
        encoding: 'utf8',
        ...(env ? { env: { ...process.env, ...env } } : {}),
    });
}

function globalFixtureEnv(home) {
    return {
        ...process.env,
        HOME: home,
        USERPROFILE: home,
        GIT_CONFIG_GLOBAL: join(home, 'global.gitconfig'),
        GIT_CONFIG_NOSYSTEM: '1',
    };
}

test('help lists command aliases and mutually exclusive lifecycle forms', () => {
    const help = result('--help', [], process.cwd());
    assert.equal(help.status, 0, help.stderr);
    assert.match(help.stdout, /aimhooman audit\|scan/);
    assert.match(help.stdout, /fix \(-m <file>\|--message <file>\) \[--apply \(strict only\)\]/);
    assert.match(help.stdout, /uninstall \[--purge-state\]\n\s+aimhooman uninstall --global/);
    assert.doesNotMatch(help.stdout, /uninstall[^\n]*--purge-state[^\n]*--global/);
});

// `aimhooman <subcommand> --help` used to fall into the subcommand's strict
// argument parser, which rejects --help as an unknown option and exits 20. A
// leading --help/-h/help on any known subcommand now routes to usage() with
// exit 0. Covers override (the originally-reported form), init, status, and a
// representative alias (-h).
test('subcommand --help prints usage and exits 0 instead of erroring on the unknown option', () => {
    for (const cmd of ['override', 'init', 'status', 'check', 'allow', 'deny', 'review']) {
        const out = result(cmd, ['--help'], process.cwd());
        assert.equal(out.status, 0, `${cmd} --help exited ${out.status}: ${out.stderr}`);
        assert.match(out.stdout, /aimhooman audit\|scan/, `${cmd} --help did not print usage`);
    }
    const shortFlag = result('override', ['-h'], process.cwd());
    assert.equal(shortFlag.status, 0, `override -h exited ${shortFlag.status}: ${shortFlag.stderr}`);
    assert.match(shortFlag.stdout, /aimhooman audit\|scan/, 'override -h did not print usage');
    // The help word form too.
    const wordForm = result('init', ['help'], process.cwd());
    assert.equal(wordForm.status, 0, `init help exited ${wordForm.status}: ${wordForm.stderr}`);
});

test('refcheck accepts Git 2.54 preparing phase without running the prepared scan', () => {
    const preparing = result('refcheck', ['preparing'], process.cwd(), 'malformed ref input\n');
    assert.equal(preparing.status, 0, preparing.stderr);
    assert.equal(preparing.stdout, '');
    assert.equal(preparing.stderr, '');

    const invalid = result('refcheck', ['prepare'], process.cwd(), '');
    assert.equal(invalid.status, 20, invalid.stderr);
    assert.match(invalid.stderr, /must be preparing, prepared, committed, or aborted/);
});

test('precommit names locally-ignored AI artifacts once per set change', () => {
    // The prevention layer keeps AI artifacts out of `git status`, which
    // also keeps their exclusion silent — a `git add .` never tells the
    // developer the chat log did not make the commit. The notice fires once
    // per set change, never changes the exit code, and costs one pruned
    // pathspec walk.
    const dir = makeRepo('clean');
    try {
        writeFileSync(join(dir, '.aider.chat.history.md'), 'log\n');
        writeFileSync(join(dir, 'app.js'), 'ship\n');
        execFileSync('git', ['add', 'app.js'], { cwd: dir });

        const first = result('precommit', [], dir);
        assert.equal(first.status, 0, first.stderr);
        assert.match(first.stderr, /1 AI artifact\(s\) present locally are kept out of commits/);
        assert.match(first.stderr, /\.aider\.chat\.history\.md/);
        assert.match(first.stderr, /shown once per set change/);

        // The same set stays silent on the next run.
        const second = result('precommit', [], dir);
        assert.equal(second.status, 0, second.stderr);
        assert.doesNotMatch(second.stderr, /AI artifact\(s\) present locally/);

        // A changed set brings the notice back.
        writeFileSync(join(dir, '.aider.input.history'), 'input\n');
        const third = result('precommit', [], dir);
        assert.equal(third.status, 0, third.stderr);
        assert.match(third.stderr, /2 AI artifact\(s\) present locally/);

        // The repair path still runs its own message: the forced add is
        // unstaged, the commit would proceed with app.js, and the notice
        // stays silent because the artifact set did not change.
        execFileSync('git', ['add', '-f', '.aider.input.history'], { cwd: dir });
        const repaired = result('precommit', [], dir);
        assert.equal(repaired.status, 0, repaired.stderr);
        assert.match(repaired.stderr, /unstaged 1 file\(s\) from this commit: \.aider\.input\.history/);
        assert.doesNotMatch(repaired.stderr, /present locally are kept out of commits/);
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('a vetoed ref update says the rejected commit object stays in the object store', () => {
    // The reference-transaction veto stops the ref, but the commit
    // object lingers in the local object store. Say so, with the conditional
    // cleanup command, so a blocked payload is not mistaken for gone — and
    // without claiming "unreachable", which is wrong for a commit another
    // ref already reaches.
    const dir = makeRepo('clean');
    try {
        writeFileSync(join(dir, '.claude.json'), '{"session":true}\n');
        execFileSync('git', ['add', '-f', '.claude.json'], { cwd: dir });

        const veto = spawnSync('git', ['commit', '--no-verify', '-m', 'wip'], { cwd: dir, encoding: 'utf8' });
        assert.notEqual(veto.status, 0, 'the blocked commit went through');
        assert.match(veto.stderr, /rejected before refs changed/);
        assert.match(veto.stderr, /remains in the local object store/);
        assert.match(veto.stderr, /git gc --prune=now/);
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('precommit: clean unstages an AI artifact and stops a commit it emptied', () => {
    const dir = makeRepo('clean');
    try {
        mkdirSync(join(dir, '.playwright-mcp'));
        writeFileSync(join(dir, '.playwright-mcp/trace.json'), '{}');
        execFileSync('git', ['add', '-f', '.playwright-mcp/trace.json'], { cwd: dir });
        const out = result('precommit', [], dir);
        // The artifact was the only staged path, so repairing the index leaves
        // nothing to commit. Exit 10 stops git rather than let it mint an empty
        // commit carrying the user's message.
        assert.equal(out.status, 10, out.stderr);
        const staged = execFileSync('git', ['diff', '--cached', '--name-only'], { cwd: dir, encoding: 'utf8' }).trim();
        assert.equal(staged, '');
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('precommit: clean omits the empty-commit hint when other files remain staged', () => {
    const dir = makeRepo('clean');
    try {
        mkdirSync(join(dir, '.playwright-mcp'));
        writeFileSync(join(dir, '.playwright-mcp/trace.json'), '{}');
        execFileSync('git', ['add', '-f', '.playwright-mcp/trace.json'], { cwd: dir });
        writeFileSync(join(dir, 'feature.txt'), 'safe\n');
        execFileSync('git', ['add', 'feature.txt'], { cwd: dir });

        const out = result('precommit', [], dir);
        assert.equal(out.status, 0, out.stderr);
        // The artifact is unstaged, the real feature work stays staged, and the
        // empty-commit hint is absent because feature.txt remains in the commit.
        const staged = execFileSync('git', ['diff', '--cached', '--name-only'], {
            cwd: dir,
            encoding: 'utf8',
        }).trim();
        assert.equal(staged, 'feature.txt');
        assert.doesNotMatch(out.stderr, /nothing else was staged/);
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('precommit: a zero-similarity blocked rename restores the possible source deletion', () => {
    const dir = makeRepo('clean');
    try {
        writeFileSync(join(dir, 'old.txt'), 'tracked');
        execFileSync('git', ['add', 'old.txt'], { cwd: dir });
        execFileSync('git', ['commit', '--no-verify', '-q', '-m', 'add old file'], { cwd: dir });
        unlinkSync(join(dir, 'old.txt'));
        execFileSync('git', ['add', '-u'], { cwd: dir });
        mkdirSync(join(dir, '.playwright-mcp'));
        writeFileSync(join(dir, '.playwright-mcp/trace.json'), '{}');
        execFileSync('git', ['add', '-f', '.playwright-mcp/trace.json'], { cwd: dir });

        const out = result('precommit', [], dir);
        // Repairing the index leaves nothing staged, so the commit stops rather
        // than land empty. The deletion it restored was staged work, so the
        // report names it instead of claiming nothing else was there.
        assert.equal(out.status, 10, out.stderr);
        assert.match(out.stderr, /the index is empty now/);
        assert.match(out.stderr, /also restored 1 staged deletion\(s\)/);
        assert.match(out.stderr, /old\.txt/);
        const staged = execFileSync('git', ['diff', '--cached', '--name-status'], {
            cwd: dir,
            encoding: 'utf8',
        }).trim();
        assert.equal(staged, '');
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('an unchanged file over the per-file scan budget does not wedge commits that do not touch it', () => {
    // The content scan now covers only changed files (path rules still run on
    // the full tree), so an oversized file that is unchanged in this commit
    // does not block it. When the oversized file itself changes, the budget
    // applies: clean/compliance commit with a warning (the final ref guard
    // downgrades a size-limit-only gap), strict stays fail-closed.
    const dir = mkdtempSync(join(tmpdir(), 'aim-scan-budget-'));
    try {
        execFileSync('git', ['init', '-q'], { cwd: dir });
        execFileSync('git', ['config', 'user.email', 't@t'], { cwd: dir });
        execFileSync('git', ['config', 'user.name', 't'], { cwd: dir });
        // ~3.3 MiB of ordinary source: over the default per-file budget.
        writeFileSync(join(dir, 'vendor.js'), 'export const chunk = 1;\n'.repeat(140000));
        writeFileSync(join(dir, 'app.js'), 'export const x = 1;\n');
        execFileSync('git', ['add', 'vendor.js', 'app.js'], { cwd: dir });
        execFileSync('git', ['commit', '-q', '-m', 'import the vendored bundle'], { cwd: dir });
        execFileSync('node', [CLI, 'init', '--profile', 'clean'], { cwd: dir });

        writeFileSync(join(dir, 'app.js'), 'export const x = 2;\n');
        execFileSync('git', ['add', 'app.js'], { cwd: dir });

        // Unchanged vendor.js is not content-scanned, so the commit passes.
        const ok = spawnSync('git', ['commit', '-m', 'tweak one line'], {
            cwd: dir,
            encoding: 'utf8',
        });
        assert.equal(ok.status, 0, ok.stdout + ok.stderr);
        assert.equal(
            execFileSync('git', ['log', '-1', '--format=%s'], { cwd: dir, encoding: 'utf8' }).trim(),
            'tweak one line',
        );

        // Changing the oversized file trips the budget again. On the clean
        // profile the commit now goes through with a warning: path rules still
        // covered the file, and the final ref guard downgrades a size-limit-only
        // gap instead of wedging the commit.
        writeFileSync(join(dir, 'vendor.js'), 'export const chunk = 2;\n'.repeat(140000));
        execFileSync('git', ['add', 'vendor.js'], { cwd: dir });
        const warned = spawnSync('git', ['commit', '-m', 'update vendor'], {
            cwd: dir,
            encoding: 'utf8',
        });
        assert.equal(warned.status, 0, warned.stdout + warned.stderr);
        assert.match(warned.stderr, /warning: scan incomplete \(skipped: size-limit=1 file\)/);
        assert.match(warned.stderr, /AIMHOOMAN_MAX_FILE_BYTES/);
        // The same gap trips pre-commit, commit-msg, and the ref guard in one
        // commit; the warning prints once, not three times.
        const warnings = warned.stderr.match(/warning: scan incomplete/g) || [];
        assert.equal(warnings.length, 1, `warning must print once, got:\n${warned.stderr}`);
        assert.equal(
            execFileSync('git', ['log', '-1', '--format=%s'], { cwd: dir, encoding: 'utf8' }).trim(),
            'update vendor',
        );

        // Raising the budget covers the file again, so the warning disappears.
        writeFileSync(join(dir, 'vendor.js'), 'export const chunk = 3;\n'.repeat(140000));
        execFileSync('git', ['add', 'vendor.js'], { cwd: dir });
        const raised = spawnSync('git', ['commit', '-m', 'update vendor again'], {
            cwd: dir,
            encoding: 'utf8',
            env: { ...process.env, AIMHOOMAN_MAX_FILE_BYTES: String(8 << 20) },
        });
        assert.equal(raised.status, 0, raised.stdout + raised.stderr);
        assert.doesNotMatch(raised.stderr, /scan incomplete/);
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('a gap in the total scan budget stops the commit at the final guard, and raising the budget lets it land', () => {
    // Only a file over the per-file limit is downgraded to a warning there: when the
    // budget for the whole scan runs out, no later guard can read the skipped files,
    // so the update is refused on every profile and the head stays where it was.
    const dir = makeRepo('clean');
    try {
        writeFileSync(join(dir, 'one.txt'), 'a'.repeat(40));
        writeFileSync(join(dir, 'two.txt'), 'b'.repeat(40));
        execFileSync('git', ['add', 'one.txt', 'two.txt'], { cwd: dir });
        const head = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: dir, encoding: 'utf8' }).trim();

        const stopped = spawnSync('git', ['commit', '-m', 'two files'], {
            cwd: dir,
            encoding: 'utf8',
            env: { ...process.env, AIMHOOMAN_MAX_TOTAL_BYTES: '16' },
        });
        assert.equal(stopped.status, 128, stopped.stdout + stopped.stderr);
        assert.match(stopped.stderr, /scan incomplete \(skipped: total-byte-limit=2 files\)/);
        assert.match(stopped.stderr, /raise AIMHOOMAN_MAX_FILE_BYTES \/ AIMHOOMAN_MAX_TOTAL_BYTES/);
        assert.match(stopped.stderr, /proposed commit [0-9a-f]{40} was rejected before refs changed/);
        assert.equal(execFileSync('git', ['rev-parse', 'HEAD'], { cwd: dir, encoding: 'utf8' }).trim(), head);
        assert.equal(
            execFileSync('git', ['diff', '--cached', '--name-only'], { cwd: dir, encoding: 'utf8' }).trim().split('\n').sort().join(),
            'one.txt,two.txt',
            'what was staged stays staged',
        );

        const landed = spawnSync('git', ['commit', '-m', 'two files'], { cwd: dir, encoding: 'utf8' });
        assert.equal(landed.status, 0, landed.stdout + landed.stderr);
        assert.doesNotMatch(landed.stderr, /scan incomplete/);
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('an oversized staged file still stops the strict profile', () => {
    const dir = mkdtempSync(join(tmpdir(), 'aim-scan-budget-strict-'));
    try {
        execFileSync('git', ['init', '-q'], { cwd: dir });
        execFileSync('git', ['config', 'user.email', 't@t'], { cwd: dir });
        execFileSync('git', ['config', 'user.name', 't'], { cwd: dir });
        writeFileSync(join(dir, 'app.js'), 'export const x = 1;\n');
        execFileSync('git', ['add', 'app.js'], { cwd: dir });
        execFileSync('git', ['commit', '-q', '-m', 'seed'], { cwd: dir });
        execFileSync('node', [CLI, 'init', '--profile', 'strict'], { cwd: dir });

        writeFileSync(join(dir, 'vendor.js'), 'export const chunk = 1;\n'.repeat(140000));
        execFileSync('git', ['add', 'vendor.js'], { cwd: dir });
        const wedged = spawnSync('git', ['commit', '-m', 'update vendor'], {
            cwd: dir,
            encoding: 'utf8',
        });
        assert.notEqual(wedged.status, 0);
        // Strict stops at the first guard (pre-commit, exit 31), before the
        // reference-transaction guard is even reached.
        assert.match(wedged.stderr, /scan incomplete \(skipped: size-limit=1 file\)/);
        assert.match(wedged.stderr, /raise AIMHOOMAN_MAX_FILE_BYTES/);
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('the scan budget knob refuses a value that is not a byte count, and caps the raise', () => {
    // The per-scan budget sizes the `cat-file --batch` read buffer, so an
    // unbounded raise trades a fail-closed rejection for an out-of-memory kill
    // of the verifier. A raise past the ceiling is refused rather than clamped
    // silently, so nobody walks away thinking a budget took that never did.
    const dir = makeRepo('clean');
    try {
        const junk = result('check', ['--tracked'], dir, undefined, {
            AIMHOOMAN_MAX_FILE_BYTES: '2MB',
        });
        assert.equal(junk.status, 20, junk.stderr);
        assert.match(junk.stderr, /AIMHOOMAN_MAX_FILE_BYTES must be a whole number of bytes/);

        const huge = result('check', ['--tracked'], dir, undefined, {
            AIMHOOMAN_MAX_TOTAL_BYTES: String(64 * (1 << 30)),
        });
        assert.equal(huge.status, 20, huge.stderr);
        assert.match(huge.stderr, /AIMHOOMAN_MAX_TOTAL_BYTES must be between 1 and 1073741824 bytes/);

        // Lowering needs no ceiling: a smaller budget only skips more, and a
        // skipped file is an incomplete scan — a warning on clean, a stop on
        // strict.
        writeFileSync(join(dir, 'notes.md'), 'a tracked file with some bytes in it\n');
        execFileSync('git', ['add', 'notes.md'], { cwd: dir });
        const lowered = result('check', ['--tracked'], dir, undefined, {
            AIMHOOMAN_MAX_FILE_BYTES: '8',
        });
        assert.equal(lowered.status, 0, lowered.stderr);
        assert.match(lowered.stderr, /warning: scan incomplete \(skipped: size-limit=1 file\)/);

        const loweredStrict = result('check', ['--tracked', '--profile', 'strict'], dir, undefined, {
            AIMHOOMAN_MAX_FILE_BYTES: '8',
        });
        assert.equal(loweredStrict.status, 31, loweredStrict.stderr);
        assert.match(loweredStrict.stderr, /scan incomplete \(skipped: size-limit=1 file\)/);
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('precommit: the clean repair reports the rule that took each file, not one guessed noun', () => {
    // The repair line was the only output for a clean-profile block, and its noun
    // was hardcoded to "AI artifact(s)". The rules that reach it span several
    // categories, so each finding must carry its own rule id, path and
    // remediation instead of a shared label that fits none of them.
    const dir = makeRepo('clean');
    try {
        mkdirSync(join(dir, '.claude'));
        writeFileSync(join(dir, '.claude/session-2026-07-13.json'), '{}');
        mkdirSync(join(dir, '.playwright-mcp'));
        writeFileSync(join(dir, '.playwright-mcp/trace.json'), '{}');
        execFileSync('git', ['add', '-f', '.claude/session-2026-07-13.json', '.playwright-mcp/trace.json'], { cwd: dir });

        const out = result('precommit', [], dir);
        // Repairing the index leaves nothing staged, so the commit stops
        // rather than land empty.
        assert.equal(out.status, 10, out.stderr);
        assert.match(out.stderr, /unstaged 2 file\(s\) from this commit: /);
        assert.doesNotMatch(out.stderr, /AI artifact/);
        // Both categories are in the set, and each finding carries its own rule
        // id, path and remediation instead of a shared label that fits neither.
        assert.match(out.stderr, /claude\.session-state/);
        assert.match(out.stderr, /\.claude\/session-2026-07-13\.json/);
        assert.match(out.stderr, /\.playwright-mcp\/trace\.json/);
        const staged = execFileSync('git', ['diff', '--cached', '--name-only'], {
            cwd: dir,
            encoding: 'utf8',
        }).trim();
        assert.equal(staged, '');
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('precommit: strict blocks and exits 10', () => {
    const dir = makeRepo('strict');
    try {
        mkdirSync(join(dir, '.playwright-mcp'));
        writeFileSync(join(dir, '.playwright-mcp/trace.json'), '{}');
        execFileSync('git', ['add', '-f', '.playwright-mcp/trace.json'], { cwd: dir });
        const out = run('precommit', [], dir);
        assert.equal(out.code, 10);
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('precommit: clean stops when a blocked artifact cannot be unstaged', () => {
    const dir = makeRepo('clean');
    try {
        mkdirSync(join(dir, '.playwright-mcp'), { recursive: true });
        writeFileSync(join(dir, '.playwright-mcp', 'trace.json'), '{}');
        execFileSync('git', ['add', '-f', '.playwright-mcp/trace.json'], { cwd: dir });
        writeFileSync(join(dir, '.git/index.lock'), 'held');
        const out = result('precommit', [], dir);
        assert.equal(out.status, 10, out.stderr);
        assert.match(out.stderr, /commit stopped; repair the index and retry/);
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('precommit: malformed local profile config fails closed', () => {
    const dir = makeRepo('strict');
    try {
        writeFileSync(join(dir, '.git/aimhooman/config.json'), '{bad');
        writeFileSync(join(dir, 'README.md'), 'changed');
        execFileSync('git', ['add', 'README.md'], { cwd: dir });
        const out = result('precommit', [], dir);
        assert.equal(out.status, 20, out.stderr);
        assert.match(out.stderr, /local config/);
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('commitmsg: clean strips AI attribution and exits 0', () => {
    const dir = makeRepo('clean');
    try {
        const msg = join(dir, 'MSG');
        writeFileSync(msg, 'Fix\n\nCo-authored-by: Claude <noreply@anthropic.com>\n');
        const out = run('commitmsg', [msg], dir);
        assert.equal(out.code, undefined);
        assert.doesNotMatch(readFileSync(msg, 'utf8'), /anthropic/i);
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('the backup of a message is as private as the message', { skip: process.platform === 'win32' }, () => {
    const dir = makeRepo('clean');
    try {
        for (const command of [['commitmsg'], ['fix', '--message']]) {
            const msg = join(dir, `MSG-${command[0]}`);
            writeFileSync(msg, 'Fix\n\nCo-authored-by: Claude <noreply@anthropic.com>\n', { mode: 0o600 });
            const out = result(command[0], [...command.slice(1), msg], dir);
            assert.equal(out.status, 0, out.stderr);
            assert.equal(statSync(`${msg}.aimhooman-bak`).mode & 0o777, 0o600, command[0]);
        }
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('a message reached through a link is repaired where the link leads', { skip: process.platform === 'win32' }, () => {
    const dir = makeRepo('clean');
    try {
        for (const command of [['commitmsg'], ['fix', '--message']]) {
            const msg = join(dir, `MSG-${command[0]}`);
            writeFileSync(msg, 'Fix\n\nCo-authored-by: Claude <noreply@anthropic.com>\n');
            symlinkSync(msg, `${msg}.link`);
            const out = result(command[0], [...command.slice(1), `${msg}.link`], dir);
            assert.equal(out.status, 0, out.stderr);
            assert.equal(readFileSync(msg, 'utf8'), 'Fix\n\n', command[0]);
            assert.equal(lstatSync(`${msg}.link`).isSymbolicLink(), true, command[0]);
            assert.match(readFileSync(`${msg}.link.aimhooman-bak`, 'utf8'), /anthropic/, command[0]);
        }
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('an exact attribution that ends the message without a line break is removed', () => {
    const dir = makeRepo('clean');
    try {
        const msg = join(dir, 'MSG');
        for (const command of [['commitmsg', msg], ['fix', '--message', msg]]) {
            for (const [before, after] of [
                ['Fix\n\nGenerated by ChatGPT', 'Fix\n\n'],
                ['Fix\r\n\r\nCo-authored-by: Claude <noreply@anthropic.com>', 'Fix\r\n\r\n'],
                ['Fix\n\nCo-authored-by: Claude\n  <noreply@anthropic.com>', 'Fix\n\n'],
            ]) {
                writeFileSync(msg, before);
                const out = result(command[0], command.slice(1), dir);
                assert.equal(out.status, 0, `${command[0]}: ${out.stderr}`);
                assert.equal(readFileSync(msg, 'utf8'), after, `${command[0]}: ${JSON.stringify(before)}`);
                assert.equal(readFileSync(`${msg}.aimhooman-bak`, 'utf8'), before);
            }
        }
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('commitmsg: an unsafe non-UTF-8 repair is rejected without changing any byte', () => {
    const dir = makeRepo('clean');
    try {
        const msg = join(dir, 'MSG');
        const original = Buffer.concat([
            Buffer.from('Subject '),
            Buffer.from([0xff]),
            Buffer.from('\n\nCo-authored-by: Claude <noreply@anthropic.com>\n'),
        ]);
        writeFileSync(msg, original);
        const out = result('commitmsg', [msg], dir);
        assert.equal(out.status, 10, out.stderr);
        assert.match(out.stderr, /not valid UTF-8/);
        assert.deepEqual(readFileSync(msg), original);
        assert.equal(existsSync(msg + '.aimhooman-bak'), false);
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('commitmsg: compliance keeps AI attribution', () => {
    const dir = makeRepo('compliance');
    try {
        const msg = join(dir, 'MSG');
        writeFileSync(msg, 'Fix\n\nCo-authored-by: Claude <noreply@anthropic.com>\n');
        run('commitmsg', [msg], dir);
        assert.match(readFileSync(msg, 'utf8'), /Co-authored-by: Claude/);
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('commitmsg: strict blocks and exits 10', () => {
    const dir = makeRepo('strict');
    try {
        const msg = join(dir, 'MSG');
        writeFileSync(msg, 'Fix\n\nCo-authored-by: Claude <noreply@anthropic.com>\n');
        const out = run('commitmsg', [msg], dir);
        assert.equal(out.code, 10);
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

// `git commit -v` writes the diff below a scissors line, and Git drops that
// line and everything after it, so a diff line quoting an attribution is not
// part of the message.
test('commitmsg: nothing from the scissors line on is read as the message', () => {
    const dir = makeRepo('strict');
    try {
        const msg = join(dir, 'MSG');
        const cut = ' ------------------------ >8 ------------------------\n';
        const diff = 'diff --git a/docs.md b/docs.md\n Co-authored-by: Claude <noreply@anthropic.com>\n';
        writeFileSync(msg, `Update docs\n\n#${cut}${diff}`);
        assert.equal(result('commitmsg', [msg], dir).status, 0);
        // The line opens with Git's comment string; under another one it is text.
        execFileSync('git', ['config', 'core.commentString', '//'], { cwd: dir });
        assert.equal(result('commitmsg', [msg], dir).status, 10);
        writeFileSync(msg, `Update docs\n\n//${cut}${diff}`);
        assert.equal(result('commitmsg', [msg], dir).status, 0);
        // Set last, auto wins, and Git may pick any of its characters.
        execFileSync('git', ['config', 'core.commentChar', 'auto'], { cwd: dir });
        writeFileSync(msg, `Update docs\n\n;${cut}${diff}`);
        assert.equal(result('commitmsg', [msg], dir).status, 0);
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('check --message reads what Git keeps, not the diff of a verbose commit', () => {
    const dir = makeRepo('strict');
    try {
        const msg = join(dir, 'MSG');
        const diff = 'diff --git a/docs.md b/docs.md\n Co-authored-by: Claude <noreply@anthropic.com>\n';
        const cut = '# ------------------------ >8 ------------------------\n';
        writeFileSync(msg, `Update docs\n\n${cut}${diff}`);
        const verbose = result('check', ['--message', msg], dir);
        assert.equal(verbose.status, 0, verbose.stderr);
        writeFileSync(msg, `Update docs\n\nCo-authored-by: Claude <noreply@anthropic.com>\n${cut}${diff}`);
        assert.equal(result('check', ['--message', msg], dir).status, 10);
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

// pre-commit runs an entry with the file it checks as the last argument, and
// hands a commit-msg hook the message file.
test('the pre-commit.com hooks stop a staged session file and an attribution line', () => {
    const hooks = readFileSync(join(process.cwd(), '.pre-commit-hooks.yaml'), 'utf8').split(/^- id: /m).slice(1)
        .map((text) => ({
            id: text.split(/\r?\n/)[0],
            args: /^  entry: aimhooman (.+)$/m.exec(text)[1].split(' '),
            message: /^  stages: \[commit-msg\]$/m.test(text),
        }));
    assert.deepEqual(hooks.map((hook) => [hook.id, hook.message]), [['aimhooman', false], ['aimhooman-message', true]]);
    const dir = makeRepo('clean');
    try {
        const msg = join(dir, 'MSG');
        const status = (hook) => result(hook.args[0], [...hook.args.slice(1), ...(hook.message ? [msg] : [])], dir).status;
        writeFileSync(msg, 'Fix\n');
        assert.deepEqual(hooks.map(status), [0, 0]);
        writeFileSync(msg, 'Fix\n\nCo-authored-by: Claude <noreply@anthropic.com>\n');
        assert.deepEqual(hooks.map(status), [0, 10]);
        mkdirSync(join(dir, '.playwright-mcp'));
        writeFileSync(join(dir, '.playwright-mcp/trace.json'), '{}');
        execFileSync('git', ['add', '-f', '.playwright-mcp/trace.json'], { cwd: dir });
        assert.deepEqual(hooks.map(status), [10, 10]);
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

// `git commit -F` keeps a scissors line typed into the message and what follows
// it; Git cuts there only for -v, commit.verbose or commit.cleanup=scissors.
test('commitmsg: a scissors line in -F text is read unless Git cuts there', () => {
    const dir = makeRepo('strict');
    try {
        const msg = join(dir, 'MSG');
        writeFileSync(msg, 'subj\n\n# ------------------------ >8 ------------------------\nCo-authored-by: Claude <noreply@anthropic.com>\n');
        assert.equal(result('commitmsg', [msg], dir).status, 10);
        execFileSync('git', ['config', 'commit.cleanup', 'scissors'], { cwd: dir });
        assert.equal(result('commitmsg', [msg], dir).status, 0);
        execFileSync('git', ['config', '--unset', 'commit.cleanup'], { cwd: dir });
        execFileSync('git', ['config', 'commit.verbose', 'true'], { cwd: dir });
        assert.equal(result('commitmsg', [msg], dir).status, 0);
        execFileSync('git', ['config', '--unset', 'commit.verbose'], { cwd: dir });
        assert.equal(result('commitmsg', [msg], dir).status, 10);
        // A key without a value is true to Git.
        appendFileSync(join(dir, '.git/config'), '[commit]\n\tverbose\n');
        assert.equal(result('commitmsg', [msg], dir).status, 0);
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

// Without an editor Git keeps the line, whatever commit.cleanup says, and a
// diff line typed below it proves nothing.
test('commit -F keeps a scissors line, so what follows it is still repaired', () => {
    const dir = makeRepo('clean');
    try {
        const trailer = 'Co-authored-by: Claude <noreply@anthropic.com>';
        for (const [name, body, config] of [
            ['scissors', '', ['-c', 'commit.cleanup=scissors']],
            ['typed-diff', 'diff --git a/x b/x\n', []],
        ]) {
            const msg = join(dir, `${name}.msg`);
            writeFileSync(msg, `subject\n\n# ------------------------ >8 ------------------------\n${body}${trailer}\n`);
            const out = spawnSync('git', [...config, 'commit', '-q', '--allow-empty', '-F', msg], { cwd: dir, encoding: 'utf8' });
            assert.equal(out.status, 0, `${name}: ${out.stderr}`);
            assert.doesNotMatch(execFileSync('git', ['log', '-1', '--format=%B'], { cwd: dir, encoding: 'utf8' }), /Co-authored-by/, name);
        }
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('clean repairs the message above the scissors line and keeps the rest byte for byte', () => {
    const dir = makeRepo('clean');
    try {
        const msg = join(dir, 'MSG');
        // A Latin-1 file in the diff is not UTF-8, and it is not message text.
        const trailer = 'Co-authored-by: Claude <noreply@anthropic.com>\n';
        const below = Buffer.from(`# ------------------------ >8 ------------------------\ndiff --git a/n.txt b/n.txt\n+caf\xe9\n ${trailer}`, 'latin1');
        for (const [cmd, ...args] of [['commitmsg', msg], ['fix', '--message', msg]]) {
            for (const text of [`Fix\n\n${trailer}`, 'Fix\n\n']) {
                writeFileSync(msg, Buffer.concat([Buffer.from(text), below]));
                const out = result(cmd, args, dir);
                assert.equal(out.status, 0, `${cmd}: ${out.stderr}`);
                assert.deepEqual(readFileSync(msg), Buffer.concat([Buffer.from('Fix\n\n'), below]), cmd);
            }
        }
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('check --json reports an unloadable local rule pack as an incomplete scan', () => {
    // The pack most teams write is a detector for their own token format. One
    // typo takes it out of the run, and a report that still says complete: true
    // actively certifies that nothing was missed.
    const dir = makeRepo('clean');
    try {
        mkdirSync(join(dir, '.git/aimhooman/rules'), { recursive: true });
        writeFileSync(join(dir, '.git/aimhooman/rules/broken.json'), JSON.stringify([{
            id: 'local.acme-token', version: 1, provider: 'local', category: 'secret', kind: 'code',
            match: { content: ['ACME_[A-Z'] },
            actions: { clean: 'block', strict: 'block', compliance: 'block' },
            reason: 'internal ACME token',
        }]));
        writeFileSync(join(dir, 'app.js'), 'const t = "ACME_TOKEN";\n');
        execFileSync('git', ['add', 'app.js'], { cwd: dir });

        const out = result('check', ['--staged', '--json'], dir);
        const report = JSON.parse(out.stdout);
        assert.equal(report.complete, false, 'a pack that never ran cannot be a complete scan');
        // Clean reports the gap and continues; strict refuses to run at all
        // (fail-closed 20, covered for precommit below).
        assert.equal(out.status, 0, out.stderr);

        const strictOut = result('check', ['--staged', '--json', '--profile', 'strict'], dir);
        assert.equal(strictOut.status, 20, strictOut.stderr);
        assert.match(strictOut.stderr, /rule pack|broken\.json/i);
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('init: a tracked hooks directory is refused with the reason, not a bare failure', () => {
    const dir = mkdtempSync(join(tmpdir(), 'aim-cli-tracked-hooks-'));
    try {
        execFileSync('git', ['init', '-q'], { cwd: dir });
        execFileSync('git', ['config', 'user.email', 't@t'], { cwd: dir });
        execFileSync('git', ['config', 'user.name', 't'], { cwd: dir });
        mkdirSync(join(dir, '.husky'), { recursive: true });
        writeFileSync(join(dir, '.husky/pre-commit'), '#!/bin/sh\necho team\n');
        execFileSync('git', ['add', '-A'], { cwd: dir });
        execFileSync('git', ['commit', '-q', '-m', 'hooks'], { cwd: dir });
        execFileSync('git', ['config', '--local', 'core.hooksPath', '.husky'], { cwd: dir });

        const out = result('init', [], dir);
        assert.notEqual(out.status, 0, 'init must not claim success without an active guard');
        assert.match(out.stderr, /tracked by this repository/, out.stderr);
        assert.match(out.stderr, /core\.hooksPath/, out.stderr);
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('commitmsg: allow override preserves matching attribution', () => {
    const dir = makeRepo('clean');
    try {
        execFileSync('node', [CLI, 'allow', 'attribution.claude-coauthor', '--reason', 'team policy'], { cwd: dir });
        const msg = join(dir, 'MSG');
        writeFileSync(msg, 'Fix\n\nCo-authored-by: Claude <noreply@anthropic.com>\n');
        const out = result('commitmsg', [msg], dir);
        assert.equal(out.status, 0, out.stderr);
        assert.match(readFileSync(msg, 'utf8'), /Co-authored-by: Claude/);
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('commitmsg: review-only local rule is reported without modifying the message', () => {
    const dir = makeRepo('clean');
    try {
        mkdirSync(join(dir, '.git/aimhooman/rules'), { recursive: true });
        writeFileSync(join(dir, '.git/aimhooman/rules/message.json'), JSON.stringify([{
            id: 'local.message-review', version: 1, provider: 'local', category: 'review', kind: 'message',
            match: { content: ['REVIEW-ME'] },
            actions: { clean: 'review', strict: 'review', compliance: 'review' },
            reason: 'manual review required',
        }]));
        const msg = join(dir, 'MSG');
        writeFileSync(msg, 'Fix\n\nREVIEW-ME\n');
        const out = result('commitmsg', [msg], dir);
        assert.equal(out.status, 0, out.stderr);
        assert.match(out.stderr, /REVIEW/);
        assert.match(readFileSync(msg, 'utf8'), /REVIEW-ME/);
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('commitmsg: non-repairable local blocks remain visible without changing the message', () => {
    const dir = makeRepo('clean');
    try {
        mkdirSync(join(dir, '.git/aimhooman/rules'), { recursive: true });
        writeFileSync(join(dir, '.git/aimhooman/rules/message.json'), JSON.stringify([{
            id: 'local.message-block', version: 1, provider: 'local', category: 'custom', kind: 'message',
            match: { content: ['KEEP-VISIBLE'] },
            actions: { clean: 'block', strict: 'block', compliance: 'block' },
            reason: 'local message policy matched',
        }]));
        const msg = join(dir, 'MSG');
        writeFileSync(msg, 'Fix\n\nKEEP-VISIBLE\n');
        const out = result('commitmsg', [msg], dir);
        assert.equal(out.status, 10, out.stderr);
        assert.match(out.stderr, /local\.message-block/);
        assert.equal(readFileSync(msg, 'utf8'), 'Fix\n\nKEEP-VISIBLE\n');
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('commitmsg: strict fails closed (exit 31) when a local message rule cannot evaluate an oversized line', () => {
    const dir = makeRepo('strict');
    try {
        mkdirSync(join(dir, '.git/aimhooman/rules'), { recursive: true });
        writeFileSync(join(dir, '.git/aimhooman/rules/message.json'), JSON.stringify([{
            id: 'local.message-marker', version: 1, provider: 'local', category: 'custom', kind: 'message',
            match: { content: ['LOCAL-MARKER'] },
            actions: { clean: 'block', strict: 'block', compliance: 'block' },
            reason: 'local message marker',
        }]));
        const msg = join(dir, 'MSG');
        // A single line beyond the local-match input limit cannot be evaluated by
        // the local rule, so the scan is incomplete; strict must fail closed.
        writeFileSync(msg, `subject\n\n${'x'.repeat(20000)} LOCAL-MARKER\n`);
        const out = result('commitmsg', [msg], dir);
        assert.equal(out.status, 31, out.stderr);
        assert.match(out.stderr, /scan incomplete/i);
        assert.match(out.stderr, /local-input-limit/);
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('fix: strict fails closed (exit 31) when a local message rule cannot evaluate an oversized line', () => {
    const dir = makeRepo('strict');
    try {
        mkdirSync(join(dir, '.git/aimhooman/rules'), { recursive: true });
        writeFileSync(join(dir, '.git/aimhooman/rules/message.json'), JSON.stringify([{
            id: 'local.message-marker', version: 1, provider: 'local', category: 'custom', kind: 'message',
            match: { content: ['LOCAL-MARKER'] },
            actions: { clean: 'block', strict: 'block', compliance: 'block' },
            reason: 'local message marker',
        }]));
        const msg = join(dir, 'MSG');
        writeFileSync(msg, `subject\n\n${'x'.repeat(20000)} LOCAL-MARKER\n`);
        const out = result('fix', ['--message', msg], dir);
        assert.equal(out.status, 31, out.stderr);
        assert.match(out.stderr, /scan incomplete/i);
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('fix: strict preview exits 31, not 11, when a removable line hides an incomplete recheck', () => {
    const dir = makeRepo('strict');
    try {
        mkdirSync(join(dir, '.git/aimhooman/rules'), { recursive: true });
        writeFileSync(join(dir, '.git/aimhooman/rules/message.json'), JSON.stringify([{
            id: 'local.message-marker', version: 1, provider: 'local', category: 'custom', kind: 'message',
            match: { content: ['LOCAL-MARKER'] },
            actions: { clean: 'block', strict: 'block', compliance: 'block' },
            reason: 'local message marker',
        }]));
        const msg = join(dir, 'MSG');
        // The exact attribution line gives the strict preview a line to remove,
        // and the oversized line keeps even the cleaned message's recheck
        // incomplete. The preview must fail closed (31) the way --apply does,
        // not ask for a review (11) of a repair it could not fully verify.
        writeFileSync(
            msg,
            `subject\n\nCo-authored-by: Claude <noreply@anthropic.com>\n${'x'.repeat(20000)} LOCAL-MARKER\n`,
        );
        const out = result('fix', ['--message', msg], dir);
        assert.equal(out.status, 31, out.stderr);
        assert.match(out.stderr, /scan incomplete/i);
        assert.match(out.stderr, /would remove 1 exact attribution line/);
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('strict staged check catches rename destination', () => {
    const dir = makeRepo('strict');
    try {
        execFileSync('git', ['mv', 'README.md', '.aider.chat.history.md'], { cwd: dir });
        const out = result('check', ['--staged', '--json'], dir);
        assert.equal(out.status, 10);
        const report = JSON.parse(out.stdout);
        assert.equal(report.findings[0]?.path, '.aider.chat.history.md');
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('strict staged checks keep instruction deletion and rename source review-required', () => {
    const dir = makeRepo('strict');
    try {
        writeFileSync(join(dir, 'CLAUDE.md'), '# shared instructions\n');
        execFileSync('git', ['add', 'CLAUDE.md'], { cwd: dir });
        execFileSync('git', ['-c', 'core.hooksPath=/dev/null', 'commit', '--no-verify', '-q', '-m', 'add instructions'], { cwd: dir });

        execFileSync('git', ['rm', '-q', 'CLAUDE.md'], { cwd: dir });
        let out = result('check', ['--staged', '--json'], dir);
        assert.equal(out.status, 10, out.stderr);
        assert.ok(JSON.parse(out.stdout).findings.some((finding) => finding.path === 'CLAUDE.md'));

        execFileSync('git', ['restore', '--staged', '--worktree', 'CLAUDE.md'], { cwd: dir });
        execFileSync('git', ['mv', 'CLAUDE.md', 'team-notes.md'], { cwd: dir });
        out = result('check', ['--staged', '--json'], dir);
        assert.equal(out.status, 10, out.stderr);
        assert.ok(JSON.parse(out.stdout).findings.some((finding) => (
            finding.path === 'CLAUDE.md' && finding.status === 'R'
        )));
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('clean precommit fully unstages a blocked rename', () => {
    const dir = makeRepo('clean');
    try {
        // A local path rule keeps the destination out of the managed excludes,
        // so the summary line cannot lean on the "AI artifact" noun at all.
        mkdirSync(join(dir, '.git/aimhooman/rules'), { recursive: true });
        writeFileSync(join(dir, '.git/aimhooman/rules/local.json'), JSON.stringify([{
            id: 'local.forbidden', version: 1, provider: 'local', category: 'custom', kind: 'path',
            match: { paths: ['forbidden.txt'] },
            actions: { clean: 'block', strict: 'block', compliance: 'block' },
            reason: 'forbidden by local policy',
        }]));
        execFileSync('git', ['config', 'diff.renames', 'false'], { cwd: dir });
        execFileSync('git', ['mv', 'README.md', 'forbidden.txt'], { cwd: dir });
        const out = result('precommit', [], dir);
        // Repairing the index leaves nothing staged, so the commit stops
        // rather than land empty.
        assert.equal(out.status, 10, out.stderr);
        // The summary counts files and the stanza names the rule that took it.
        assert.match(out.stderr, /unstaged 1 file\(s\)/);
        assert.match(out.stderr, /local\.forbidden/);
        assert.doesNotMatch(out.stderr, /AI artifact/);
        const staged = execFileSync('git', ['diff', '--cached', '--name-status'], {
            cwd: dir,
            encoding: 'utf8',
        }).trim();
        assert.equal(staged, '');
        // `git mv` stages a deletion of the source, which the repair restores,
        // so the report has to account for it rather than say nothing else was
        // staged.
        assert.match(out.stderr, /the index is empty now/);
        assert.match(out.stderr, /README\.md/);
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

// The sweep that restores possible rename sources is deliberate, but it takes
// paths the developer staged on purpose. Saying nothing leaves them committing a
// message that describes an untracking the commit does not contain.
test('clean precommit names the staged deletion its repair restored', () => {
    const dir = makeRepo('clean');
    try {
        writeFileSync(join(dir, 'legacy.txt'), 'tracked\n');
        execFileSync('git', ['add', 'legacy.txt'], { cwd: dir });
        execFileSync('git', ['commit', '--no-verify', '-q', '-m', 'add legacy'], { cwd: dir });
        execFileSync('git', ['rm', '--cached', '-q', 'legacy.txt'], { cwd: dir });
        mkdirSync(join(dir, '.claude'), { recursive: true });
        writeFileSync(join(dir, '.claude/session.json'), '{}');
        execFileSync('git', ['add', '-f', '.claude/session.json'], { cwd: dir });

        const out = result('precommit', [], dir);
        assert.equal(out.status, 10, out.stderr);
        assert.match(out.stderr, /legacy\.txt/, 'the repair must name the deletion it restored');
        assert.match(out.stderr, /git rm/, 'and say how to stage the removal again');
        assert.doesNotMatch(
            out.stderr,
            /nothing else was staged/,
            'something else was staged, and the repair took it',
        );
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('clean precommit preserves both index sides of a renamed file with blocked content', () => {
    const dir = makeRepo('clean');
    try {
        mkdirSync(join(dir, '.git/aimhooman/rules'), { recursive: true });
        writeFileSync(join(dir, '.git/aimhooman/rules/local.json'), JSON.stringify([{
            id: 'local.blocked-content', version: 1, provider: 'local', category: 'custom', kind: 'code',
            match: { content: ['BLOCKED-CONTENT'] },
            actions: { clean: 'block', strict: 'block', compliance: 'block' },
            reason: 'blocked content',
        }]));
        writeFileSync(join(dir, 'old.txt'), 'safe\n');
        execFileSync('git', ['add', 'old.txt'], { cwd: dir });
        execFileSync('git', ['commit', '--no-verify', '-q', '-m', 'add source'], { cwd: dir });
        execFileSync('git', ['mv', 'old.txt', 'new.txt'], { cwd: dir });
        writeFileSync(join(dir, 'new.txt'), 'safe\nBLOCKED-CONTENT\n');
        execFileSync('git', ['add', 'new.txt'], { cwd: dir });
        const worktreeBytes = readFileSync(join(dir, 'new.txt'));
        const headBytes = execFileSync('git', ['show', 'HEAD:old.txt'], { cwd: dir });

        const out = result('precommit', [], dir);
        // Repairing the index leaves nothing staged, so the commit stops
        // rather than land empty.
        assert.equal(out.status, 10, out.stderr);
        assert.equal(
            execFileSync('git', ['diff', '--cached', '--name-only'], { cwd: dir, encoding: 'utf8' }).trim(),
            '',
        );
        assert.equal(readFileSync(join(dir, 'new.txt'), 'utf8').includes('BLOCKED-CONTENT'), true);
        assert.deepEqual(readFileSync(join(dir, 'new.txt')), worktreeBytes);
        assert.deepEqual(execFileSync('git', ['show', 'HEAD:old.txt'], { cwd: dir }), headBytes);
        assert.equal(existsSync(join(dir, 'old.txt')), false);
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('strict staged check flags a local secret path renamed to a neutral name', () => {
    // Path-only rules fire by filename. A `git mv` to a neutral name must not
    // smuggle a local secret-category rule past the destination scan, which
    // only catches content-shaped matches. The finding is reported on the
    // destination (where the bytes now live) with the rename source preserved.
    const dir = makeRepo('strict');
    try {
        mkdirSync(join(dir, '.git/aimhooman/rules'), { recursive: true });
        writeFileSync(join(dir, '.git/aimhooman/rules/local.json'), JSON.stringify([{
            id: 'local.acme-env', version: 1, provider: 'local', category: 'secret', kind: 'path',
            match: { paths: ['acme.env'] },
            actions: { clean: 'block', strict: 'block', compliance: 'block' },
            reason: 'ACME env file holds credentials',
        }]));
        writeFileSync(join(dir, 'acme.env'), 'ACME_PASSWORD=hunter2\n');
        execFileSync('git', ['add', 'acme.env'], { cwd: dir });
        execFileSync('git', ['-c', 'core.hooksPath=/dev/null', 'commit', '--no-verify', '-q', '-m', 'track env'], { cwd: dir });
        execFileSync('git', ['mv', 'acme.env', 'config'], { cwd: dir });

        const out = result('check', ['--staged', '--json'], dir);
        assert.equal(out.status, 10, out.stderr);
        const findings = JSON.parse(out.stdout).findings;
        assert.ok(findings.some((finding) => (
            finding.ruleId === 'local.acme-env'
            && finding.decision === 'block'
            && finding.path === 'config'
            && finding.status === 'R'
            && finding.sourcePath === 'acme.env'
        )), `expected a reattributed rename finding, got ${JSON.stringify(findings)}`);
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('clean precommit removes a local secret path renamed to a neutral name', () => {
    // The finding must point at the destination so clean repair unstages the
    // blob carrying the match. A source-path finding would unstage the old
    // name and leave the blocked file staged under the new one.
    const dir = makeRepo('clean');
    try {
        mkdirSync(join(dir, '.git/aimhooman/rules'), { recursive: true });
        writeFileSync(join(dir, '.git/aimhooman/rules/local.json'), JSON.stringify([{
            id: 'local.acme-env', version: 1, provider: 'local', category: 'secret', kind: 'path',
            match: { paths: ['acme.env'] },
            actions: { clean: 'block', strict: 'block', compliance: 'block' },
            reason: 'ACME env file holds credentials',
        }]));
        writeFileSync(join(dir, 'acme.env'), 'ACME_PASSWORD=hunter2\n');
        execFileSync('git', ['add', 'acme.env'], { cwd: dir });
        execFileSync('git', ['-c', 'core.hooksPath=/dev/null', 'commit', '--no-verify', '-q', '-m', 'track env'], { cwd: dir });
        execFileSync('git', ['mv', 'acme.env', 'config'], { cwd: dir });

        const out = result('precommit', [], dir);
        // Repairing the index leaves nothing staged, so the commit stops
        // rather than land empty.
        assert.equal(out.status, 10, out.stderr);
        const staged = execFileSync('git', ['diff', '--cached', '--name-status'], {
            cwd: dir,
            encoding: 'utf8',
        }).trim();
        assert.equal(staged, '');
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('deleting a local secret path is not itself a finding', () => {
    // Removing a forbidden path is hygiene, not a violation: the delete branch of
    // the rename/delete review scan must keep suppressing the finding.
    const dir = makeRepo('strict');
    try {
        mkdirSync(join(dir, '.git/aimhooman/rules'), { recursive: true });
        writeFileSync(join(dir, '.git/aimhooman/rules/local.json'), JSON.stringify([{
            id: 'local.acme-env', version: 1, provider: 'local', category: 'secret', kind: 'path',
            match: { paths: ['acme.env'] },
            actions: { clean: 'block', strict: 'block', compliance: 'block' },
            reason: 'ACME env file holds credentials',
        }]));
        writeFileSync(join(dir, 'acme.env'), 'ACME_PASSWORD=hunter2\n');
        execFileSync('git', ['add', 'acme.env'], { cwd: dir });
        execFileSync('git', ['-c', 'core.hooksPath=/dev/null', 'commit', '--no-verify', '-q', '-m', 'track env'], { cwd: dir });
        execFileSync('git', ['rm', '-q', 'acme.env'], { cwd: dir });

        const out = result('check', ['--staged', '--json'], dir);
        assert.equal(out.status, 0, out.stderr);
        const findings = JSON.parse(out.stdout).findings;
        assert.ok(!findings.some((finding) => finding.matchedRuleIds?.includes('local.acme-env')));
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('staged check safely skips oversized files instead of hitting child-process maxBuffer', () => {
    const dir = makeRepo('strict');
    try {
        writeFileSync(join(dir, 'large.txt'), '');
        truncateSync(join(dir, 'large.txt'), 65 * 1024 * 1024);
        execFileSync('git', ['add', 'large.txt'], { cwd: dir });
        const out = result('check', ['--staged', '--json'], dir);
        assert.equal(out.status, 31, out.stderr);
        const report = JSON.parse(out.stdout);
        assert.equal(report.complete, false);
        assert.equal(report.stats.skipped['size-limit'], 1);
        assert.deepEqual(report.findings, []);
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('precommit warns on incomplete scans in clean/compliance and stops in strict', () => {
    for (const profile of ['clean', 'compliance']) {
        const dir = makeRepo(profile);
        try {
            // Use text content so the binary probe classifies it as text (size-limit)
            // rather than binary (complete).
            writeFileSync(join(dir, 'large.txt'), 'data line\n'.repeat(350000));
            execFileSync('git', ['add', 'large.txt'], { cwd: dir });
            const out = result('precommit', [], dir);
            // Frictionless profiles let the commit through with a warning; the
            // reference-transaction guard is the fail-closed stop for the
            // skipped content before any ref moves.
            assert.equal(out.status, 0, `${profile}: ${out.stderr}`);
            assert.match(out.stderr, /warning: scan incomplete/i);
            assert.equal(
                execFileSync('git', ['diff', '--cached', '--name-only'], {
                    cwd: dir,
                    encoding: 'utf8',
                }).trim(),
                'large.txt',
            );
        } finally {
            rmSync(dir, { recursive: true, force: true });
        }
    }

    const strictDir = makeRepo('strict');
    try {
        writeFileSync(join(strictDir, 'large.txt'), 'data line\n'.repeat(350000));
        execFileSync('git', ['add', 'large.txt'], { cwd: strictDir });
        const out = result('precommit', [], strictDir);
        assert.equal(out.status, 31, out.stderr);
        assert.match(out.stderr, /scan incomplete/i);
        assert.doesNotMatch(out.stderr, /warning: scan incomplete/i);
    } finally {
        rmSync(strictDir, { recursive: true, force: true });
    }
});

test('staged and tracked scans skip gitlink content without losing path checks', () => {
    const dir = makeRepo('strict');
    try {
        const oid = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: dir, encoding: 'utf8' }).trim();
        execFileSync('git', ['update-index', '--add', '--cacheinfo', `160000,${oid},vendor/submodule`], { cwd: dir });
        const staged = result('check', ['--staged', '--json'], dir);
        assert.equal(staged.status, 0, staged.stderr);
        execFileSync('git', ['commit', '--no-verify', '-q', '-m', 'gitlink'], { cwd: dir });
        const audit = result('audit', ['--json'], dir);
        assert.equal(audit.status, 0, audit.stderr);
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('audit scans blocked content from every unresolved conflict stage', () => {
    const dir = makeRepo('clean');
    try {
        mkdirSync(join(dir, '.git/aimhooman/rules'), { recursive: true });
        writeFileSync(join(dir, '.git/aimhooman/rules/local.json'), JSON.stringify([{
            id: 'local.blocked-content', version: 1, provider: 'local', category: 'custom', kind: 'code',
            match: { content: ['BLOCKED-CONTENT'] },
            actions: { clean: 'block', strict: 'block', compliance: 'block' },
            reason: 'blocked content',
        }]));
        const main = execFileSync(
            'git', ['branch', '--show-current'], { cwd: dir, encoding: 'utf8' },
        ).trim();
        writeFileSync(join(dir, 'conflict.txt'), 'base\n');
        execFileSync('git', ['add', 'conflict.txt'], { cwd: dir });
        execFileSync('git', ['commit', '--no-verify', '-q', '-m', 'conflict base'], { cwd: dir });

        execFileSync('git', ['checkout', '-q', '-b', 'blocked-side'], { cwd: dir });
        writeFileSync(join(dir, 'conflict.txt'), 'BLOCKED-CONTENT\n');
        execFileSync('git', ['add', 'conflict.txt'], { cwd: dir });
        execFileSync('git', ['-c', 'core.hooksPath=/dev/null', 'commit', '--no-verify', '-q', '-m', 'blocked side'], { cwd: dir });

        execFileSync('git', ['checkout', '-q', main], { cwd: dir });
        writeFileSync(join(dir, 'conflict.txt'), 'safe side\n');
        execFileSync('git', ['add', 'conflict.txt'], { cwd: dir });
        execFileSync('git', ['commit', '--no-verify', '-q', '-m', 'safe side'], { cwd: dir });
        const merge = spawnSync('git', ['merge', 'blocked-side'], { cwd: dir, encoding: 'utf8' });
        assert.equal(merge.status, 1);

        const audit = result('audit', ['--json'], dir);
        assert.equal(audit.status, 10, audit.stderr);
        const report = JSON.parse(audit.stdout);
        assert.equal(report.complete, false);
        assert.match(audit.stderr, /no single staged snapshot exists/);
        assert.ok(report.findings.some((finding) => (
            finding.path === 'conflict.txt'
            && finding.ruleId === 'local.blocked-content'
        )));
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('range and audit targets catch a violation already committed with hooks bypassed', () => {
    const dir = makeRepo('strict');
    try {
        writeFileSync(join(dir, 'safe-name'), 'safe\n');
        execFileSync('git', ['add', 'safe-name'], { cwd: dir });
        execFileSync('git', ['commit', '--no-verify', '-q', '-m', 'base'], { cwd: dir });
        execFileSync('git', ['mv', 'safe-name', '.aider.chat.history.md'], { cwd: dir });
        execFileSync('git', ['-c', 'core.hooksPath=/dev/null', 'commit', '--no-verify', '-q', '-m', 'rename'], { cwd: dir });

        const range = result('check', ['--range', 'HEAD~1..HEAD', '--json'], dir);
        assert.equal(range.status, 10, range.stderr);
        assert.equal(JSON.parse(range.stdout).findings[0]?.path, '.aider.chat.history.md');

        const audit = result('audit', ['--json'], dir);
        assert.equal(audit.status, 10, audit.stderr);
        assert.equal(JSON.parse(audit.stdout).target, 'tracked');
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('strict agent guard denies --no-verify before a combined add and commit', () => {
    const dir = makeRepo('strict');
    try {
        const payload = JSON.stringify({
            cwd: dir,
            tool_name: 'Bash',
            tool_input: { command: 'git add -A && git commit --no-verify -m leak' },
        });
        const out = result('hook', ['pre-tool-use'], dir, payload);
        assert.equal(out.status, 0, out.stderr);
        const decision = JSON.parse(out.stdout);
        assert.equal(decision.permissionDecision, 'deny');
        assert.match(decision.permissionDecisionReason, /forbids bypassing repository policy hooks/);
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('hook command exits 20 on an unsupported event', () => {
    // The hook subcommand validates its event before loading the parser module
    // or touching a repository, so an unsupported event fails fast with a usage
    // error rather than proceeding to the agent guard.
    const dir = mkdtempSync(join(tmpdir(), 'aim-hook-'));
    try {
        const out = result('hook', ['bogus-event'], dir);
        assert.equal(out.status, 20, out.stderr);
        assert.match(out.stderr, /hook requires exactly one supported event/);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('clean allows a benign non-git pipeline and denies a pipe to a shell', () => {
    const dir = makeRepo('clean');
    try {
        const benign = result('hook', ['pre-tool-use'], dir, JSON.stringify({
            cwd: dir,
            tool_name: 'Bash',
            tool_input: { command: 'gh issue view 747 --comments 2>&1 | tail -60' },
        }));
        assert.equal(benign.status, 0, benign.stderr);
        assert.doesNotMatch(benign.stdout, /"deny"/);

        const danger = result('hook', ['pre-tool-use'], dir, JSON.stringify({
            cwd: dir,
            tool_name: 'Bash',
            tool_input: { command: 'cat script.sh | bash' },
        }));
        const decision = JSON.parse(danger.stdout).hookSpecificOutput?.permissionDecision;
        assert.equal(decision, 'deny', danger.stdout);
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('strict agent guard recognizes bundled -n and core.hooksPath overrides', () => {
    const dir = makeRepo('strict');
    try {
        for (const command of [
            'git commit -an -m leak',
            'git -c core.hooksPath=/dev/null commit -m leak',
            'GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.hooksPath GIT_CONFIG_VALUE_0=/dev/null git commit -m leak',
            'env GIT_CONFIG_PARAMETERS=core.hooksPath=/dev/null git commit -m leak',
            'GIT_CONFIG_GLOBAL=/tmp/evil.cfg git commit -m leak',
            'git -c include.path=/tmp/evil.cfg commit -m leak',
        ]) {
            const payload = JSON.stringify({ cwd: dir, tool_name: 'Bash', tool_input: { command } });
            const out = result('hook', ['pre-tool-use'], dir, payload);
            assert.equal(out.status, 0, out.stderr);
            assert.equal(JSON.parse(out.stdout).permissionDecision, 'deny', command);
        }
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('agent guard evaluates git -C against the target repository policy', () => {
    const source = makeRepo('clean');
    const target = makeRepo('strict');
    try {
        for (const command of [
            `git -C "${target}" commit --no-verify -m leak`,
            `cd "${target}" && git commit --no-verify -m leak`,
            `env -C "${target}" git commit --no-verify -m leak`,
            `env --chdir="${target}" git commit --no-verify -m leak`,
            `sudo git -C "${target}" commit --no-verify -m leak`,
            `x=git; $x -C "${target}" commit --no-verify -m leak`,
            `(cd "${target}" && git commit --no-verify -m leak)`,
            `bash -lc 'cd "${target}" && git commit --no-verify -m leak'`,
        ]) {
            const payload = JSON.stringify({ cwd: source, tool_name: 'Bash', tool_input: { command } });
            const out = result('hook', ['pre-tool-use'], source, payload);
            assert.equal(out.status, 0, out.stderr);
            assert.equal(JSON.parse(out.stdout).permissionDecision, 'deny', command);
        }
    } finally {
        rmSync(source, { recursive: true, force: true });
        rmSync(target, { recursive: true, force: true });
    }
});

test('strict agent guard denies combined add and commit when no Git guard is installed', () => {
    const dir = makeRepo('strict');
    try {
        execFileSync('node', [CLI, 'uninstall'], { cwd: dir });
        const payload = JSON.stringify({
            cwd: dir,
            tool_name: 'Bash',
            tool_input: { command: 'git add -A && git commit -m combined' },
        });
        const out = result('hook', ['pre-tool-use'], dir, payload);
        assert.equal(out.status, 0, out.stderr);
        const decision = JSON.parse(out.stdout);
        assert.equal(decision.permissionDecision, 'deny');
        assert.match(decision.permissionDecisionReason, /managed.*guards|guards.*unavailable/);
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('clean warns about a malformed local rule pack in precommit and continues', () => {
    // A pack that never loaded is a coverage gap, not an empty result. Clean
    // warns and continues — the reference-transaction guard vetoes the commit
    // if the gap is still there when refs move. strict still fails closed at
    // 20 (below).
    const dir = makeRepo('clean');
    try {
        mkdirSync(join(dir, '.git/aimhooman/rules'), { recursive: true });
        writeFileSync(join(dir, '.git/aimhooman/rules/broken.json'), 'not-json');
        writeFileSync(join(dir, 'normal.txt'), 'x');
        execFileSync('git', ['add', 'normal.txt'], { cwd: dir });
        const out = result('precommit', [], dir);
        assert.equal(out.status, 0, out.stderr);
        assert.match(out.stderr, /pack skipped/);
        // The other skip reasons are budgets the user can shrink; a pack that
        // will not compile is not, so the stock hint would misdirect.
        assert.match(out.stderr, /fix the reported rule pack/, out.stderr);
        assert.doesNotMatch(out.stderr, /reduce the target or limits/, out.stderr);
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('strict fails closed on a malformed local rule pack', () => {
    const dir = makeRepo('strict');
    try {
        mkdirSync(join(dir, '.git/aimhooman/rules'), { recursive: true });
        writeFileSync(join(dir, '.git/aimhooman/rules/broken.json'), 'not-json');
        writeFileSync(join(dir, 'normal.txt'), 'x');
        execFileSync('git', ['add', 'normal.txt'], { cwd: dir });
        const out = result('precommit', [], dir);
        assert.equal(out.status, 20, out.stderr);
        assert.match(out.stderr, /rule pack|cannot scan/);
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('clean precommit reports review-required paths without blocking', () => {
    const dir = makeRepo('clean');
    try {
        writeFileSync(join(dir, 'AGENTS.md'), '# team policy\n');
        execFileSync('git', ['add', 'AGENTS.md'], { cwd: dir });
        const out = result('precommit', [], dir);
        assert.equal(out.status, 0, out.stderr);
        assert.match(out.stderr, /REVIEW/);
        assert.match(out.stderr, /AGENTS\.md/);
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('CLI override scopes block new paths and allow them again', () => {
    const dir = makeRepo('strict');
    try {
        writeFileSync(join(dir, 'blocked.txt'), 'ordinary content\n');
        execFileSync('git', ['add', 'blocked.txt'], { cwd: dir });
        assert.equal(result('deny', ['blocked.txt'], dir).status, 0);
        let checked = result('check', ['--staged', '--json'], dir);
        assert.equal(checked.status, 10, checked.stderr);
        assert.equal(JSON.parse(checked.stdout).findings[0]?.ruleId, 'override.path-deny');

        assert.equal(result('allow', ['blocked.txt'], dir).status, 0);
        checked = result('check', ['--staged', '--json'], dir);
        assert.equal(checked.status, 0, checked.stderr);
        assert.deepEqual(JSON.parse(checked.stdout).findings, []);
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('CLI retires the secret-path override scope with built-in secret scanning', () => {
    const dir = makeRepo('clean');
    try {
        const out = result('allow', ['.env', '--scope', 'secret-path'], dir);
        assert.equal(out.status, 20, out.stderr);
        assert.match(out.stderr, /invalid value for --scope: "secret-path"/);
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('check rejects missing target values instead of silently scanning staged content', () => {
    const dir = makeRepo('clean');
    try {
        const out = result('check', ['--range'], dir);
        assert.equal(out.status, 20);
        assert.match(out.stderr, /missing value/);
        const swallowed = result('check', ['--commit', '--json'], dir);
        assert.equal(swallowed.status, 20);
        assert.match(swallowed.stderr, /missing value/);
        const singleRevision = result('check', ['--range', 'HEAD'], dir);
        assert.equal(singleRevision.status, 20);
        assert.match(singleRevision.stderr, /both endpoints/);
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('versioned project policy overrides the per-clone profile', () => {
    const dir = makeRepo('clean');
    try {
        writeFileSync(join(dir, '.aimhooman.json'), JSON.stringify({ schema_version: 1, profile: 'strict' }));
        execFileSync('git', ['add', '.aimhooman.json'], { cwd: dir });
        const guard = result('precommit', [], dir);
        assert.equal(guard.status, 10, guard.stderr);
        const weakened = result('check', ['--staged', '--profile', 'clean'], dir);
        assert.equal(weakened.status, 20);
        assert.match(weakened.stderr, /cannot lower target profile "strict"/);
        const status = result('status', [], dir);
        assert.equal(status.status, 0, status.stderr);
        assert.match(status.stdout, /profile:\s+strict/);
        assert.match(status.stdout, /policy:\s+project/);
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

// status resolves the enforcing policy from the index, so a worktree
// .aimhooman.json the developer forgot to `git add` cannot advertise a profile
// the pre-commit hook will not apply. The staged (enforced) profile is reported
// and the drift is named with the remedy.
test('status reports the enforced staged profile and warns when the worktree policy is not staged', () => {
    const dir = makeRepo('clean');
    try {
        writeFileSync(join(dir, '.aimhooman.json'), JSON.stringify({ schema_version: 1, profile: 'strict' }));
        // Not staged: the hook will fall back to the local clean profile.
        const status = result('status', [], dir);
        assert.equal(status.status, 0, status.stderr);
        assert.match(status.stdout, /profile:\s+clean \(worktree: strict\)/);
        assert.match(status.stdout, /worktree \.aimhooman\.json is not staged/);
        assert.match(status.stdout, /git add \.aimhooman\.json/);

        // Once staged, the enforced profile becomes strict and the drift clears.
        execFileSync('git', ['add', '.aimhooman.json'], { cwd: dir });
        const applied = result('status', [], dir);
        assert.equal(applied.status, 0, applied.stderr);
        assert.match(applied.stdout, /profile:\s+strict\n/);
        assert.doesNotMatch(applied.stdout, /is not staged/);
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

// The hooks hold a weaker staged policy at strict while HEAD's is strict, and
// staging the file again changes nothing, so status must not say it would.
test('status reports the strict profile HEAD holds a weaker staged policy at', () => {
    const dir = makeRepo('clean');
    try {
        writeFileSync(join(dir, '.aimhooman.json'), JSON.stringify({ schema_version: 1, profile: 'strict' }));
        execFileSync('git', ['add', '.aimhooman.json'], { cwd: dir });
        execFileSync('git', ['-c', 'core.hooksPath=/dev/null', 'commit', '--no-verify', '-q', '-m', 'strict baseline'], { cwd: dir });
        writeFileSync(join(dir, '.aimhooman.json'), JSON.stringify({ schema_version: 1, profile: 'clean' }));
        execFileSync('git', ['add', '.aimhooman.json'], { cwd: dir });

        const status = result('status', [], dir);
        assert.equal(status.status, 0, status.stderr);
        assert.match(status.stdout, /profile:\s+strict \(worktree: clean\)/);
        assert.match(status.stdout, /holds the hooks at strict until `aimhooman policy-review`/);
        assert.doesNotMatch(status.stdout, /git add/);
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('check -m reads the staged policy the commit hooks apply', () => {
    const dir = makeRepo('clean');
    try {
        writeFileSync(join(dir, '.aimhooman.json'), JSON.stringify({ schema_version: 1, profile: 'strict' }));
        execFileSync('git', ['add', '.aimhooman.json'], { cwd: dir });
        // Not staged, so commit-msg and fix -m still apply strict.
        writeFileSync(join(dir, '.aimhooman.json'), JSON.stringify({ schema_version: 1, profile: 'compliance' }));
        const msg = join(dir, 'MSG');
        writeFileSync(msg, 'Fix\n\nCo-authored-by: Claude <noreply@anthropic.com>\n');

        const out = result('check', ['-m', msg, '--json'], dir);
        assert.equal(out.status, 10, out.stderr);
        assert.equal(JSON.parse(out.stdout).profile, 'strict');
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('an unstaged malformed worktree policy does not replace the staged target policy', () => {
    const dir = makeRepo('clean');
    try {
        writeFileSync(join(dir, '.aimhooman.json'), '{bad json');
        const out = result('precommit', [], dir);
        assert.equal(out.status, 0, out.stderr);
        const status = result('status', [], dir);
        assert.equal(status.status, 20);
        assert.match(status.stderr, /cannot load enforcement state/);
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('a committed strict project policy cannot silently downgrade itself', () => {
    const dir = makeRepo('clean');
    try {
        writeFileSync(join(dir, '.aimhooman.json'), JSON.stringify({ schema_version: 1, profile: 'strict' }));
        execFileSync('git', ['add', '.aimhooman.json'], { cwd: dir });
        execFileSync('git', ['-c', 'core.hooksPath=/dev/null', 'commit', '--no-verify', '-q', '-m', 'strict baseline'], { cwd: dir });

        writeFileSync(join(dir, '.aimhooman.json'), JSON.stringify({ schema_version: 1, profile: 'clean' }));
        execFileSync('git', ['add', '.aimhooman.json'], { cwd: dir });
        execFileSync('node', [CLI, 'allow', '.aimhooman.json', '--reason', 'reviewed'], { cwd: dir });
        const out = result('precommit', [], dir);
        assert.equal(out.status, 10, out.stderr);
        assert.match(out.stderr, /generic\.project-policy/);
        const payload = JSON.stringify({
            cwd: dir,
            tool_name: 'Bash',
            tool_input: { command: 'git commit --no-verify -m downgrade' },
        });
        const agent = result('hook', ['pre-tool-use'], dir, payload);
        assert.equal(agent.status, 0, agent.stderr);
        assert.equal(JSON.parse(agent.stdout).permissionDecision, 'deny');
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('precommit validates staged policy content rather than only the working copy', () => {
    const dir = makeRepo('clean');
    try {
        writeFileSync(join(dir, '.aimhooman.json'), '{bad staged json');
        execFileSync('git', ['add', '.aimhooman.json'], { cwd: dir });
        writeFileSync(join(dir, '.aimhooman.json'), JSON.stringify({ schema_version: 1, profile: 'clean' }));
        const out = result('precommit', [], dir);
        assert.equal(out.status, 20);
        assert.match(out.stderr, /staged:\.aimhooman\.json/);
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('a malformed committed policy remains fail-closed even with a valid working copy', () => {
    const dir = makeRepo('clean');
    try {
        writeFileSync(join(dir, '.aimhooman.json'), '{bad committed json');
        execFileSync('git', ['add', '.aimhooman.json'], { cwd: dir });
        execFileSync('git', ['-c', 'core.hooksPath=/dev/null', 'commit', '--no-verify', '-q', '-m', 'bad baseline'], { cwd: dir });
        writeFileSync(join(dir, '.aimhooman.json'), JSON.stringify({ schema_version: 1, profile: 'clean' }));
        const guard = result('precommit', [], dir);
        assert.equal(guard.status, 20);
        assert.match(guard.stderr, /staged:\.aimhooman\.json/);

        const payload = JSON.stringify({
            cwd: dir,
            tool_name: 'Bash',
            tool_input: { command: 'git commit --no-verify -m bypass' },
        });
        const agent = result('hook', ['pre-tool-use'], dir, payload);
        assert.equal(agent.status, 0, agent.stderr);
        assert.equal(JSON.parse(agent.stdout).permissionDecision, 'deny');
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('range scan inherits a strict base policy and catches its deletion', () => {
    const dir = makeRepo('clean');
    try {
        writeFileSync(join(dir, '.aimhooman.json'), JSON.stringify({ schema_version: 1, profile: 'strict' }));
        execFileSync('git', ['add', '.aimhooman.json'], { cwd: dir });
        execFileSync('git', ['-c', 'core.hooksPath=/dev/null', 'commit', '--no-verify', '-q', '-m', 'strict baseline'], { cwd: dir });
        execFileSync('git', ['rm', '-q', '.aimhooman.json'], { cwd: dir });
        execFileSync('git', ['-c', 'core.hooksPath=/dev/null', 'commit', '--no-verify', '-q', '-m', 'delete policy'], { cwd: dir });
        execFileSync('node', [CLI, 'allow', '.aimhooman.json', '--reason', 'reviewed'], { cwd: dir });
        const out = result('check', ['--range', 'HEAD~1..HEAD', '--json'], dir);
        assert.equal(out.status, 10, out.stderr);
        const report = JSON.parse(out.stdout);
        assert.equal(report.policy_source, 'parent-strict-floor');
        assert.equal(report.findings[0]?.ruleId, 'generic.project-policy');
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('strict range scan accepts an explicitly reviewed initial project policy', () => {
    const dir = makeRepo('clean');
    try {
        writeFileSync(join(dir, '.aimhooman.json'), JSON.stringify({ schema_version: 1, profile: 'clean' }));
        execFileSync('git', ['add', '.aimhooman.json'], { cwd: dir });
        execFileSync('git', ['commit', '--no-verify', '-q', '-m', 'add team policy'], { cwd: dir });
        execFileSync('node', [CLI, 'allow', '.aimhooman.json', '--reason', 'CODEOWNERS reviewed'], { cwd: dir });
        const out = result('check', ['--range', 'HEAD~1..HEAD', '--profile', 'strict', '--json'], dir);
        assert.equal(out.status, 0, out.stderr);
        assert.deepEqual(JSON.parse(out.stdout).findings, []);
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('strict policy rename-away is protected in precommit and range scans', () => {
    const dir = makeRepo('clean');
    try {
        writeFileSync(join(dir, '.aimhooman.json'), JSON.stringify({ schema_version: 1, profile: 'strict' }));
        execFileSync('git', ['add', '.aimhooman.json'], { cwd: dir });
        execFileSync('git', ['-c', 'core.hooksPath=/dev/null', 'commit', '--no-verify', '-q', '-m', 'strict baseline'], { cwd: dir });
        execFileSync('git', ['mv', '.aimhooman.json', 'policy.old'], { cwd: dir });
        execFileSync('node', [CLI, 'allow', '.aimhooman.json', '--reason', 'reviewed'], { cwd: dir });
        const guard = result('precommit', [], dir);
        assert.equal(guard.status, 10, guard.stderr);
        assert.match(guard.stderr, /generic\.project-policy/);
        execFileSync('git', ['-c', 'core.hooksPath=/dev/null', 'commit', '--no-verify', '-q', '-m', 'rename policy'], { cwd: dir });
        const range = result('check', ['--range', 'HEAD~1..HEAD', '--json'], dir);
        assert.equal(range.status, 10, range.stderr);
        assert.equal(JSON.parse(range.stdout).findings[0]?.path, '.aimhooman.json');
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('status: reports local rule packs alongside built-in', () => {
    const dir = makeRepo('clean');
    try {
        let out = run('status', [], dir);
        assert.match(out, /built-in/);
        assert.doesNotMatch(out, /rules:.*local/);
        mkdirSync(join(dir, '.git/aimhooman/rules'), { recursive: true });
        writeFileSync(
            join(dir, '.git/aimhooman/rules/extra.json'),
            '[{"id":"local.test","version":1,"provider":"local","category":"custom","kind":"path","match":{"paths":["**/test-local"]},"actions":{"clean":"review"},"reason":"test"}]'
        );
        out = run('status', [], dir);
        assert.match(out, /\+ 1 local/);
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('doctor rejects a partial hook installation including a missing merge guard', () => {
    const dir = makeRepo('clean');
    try {
        const hooks = execFileSync('git', ['rev-parse', '--path-format=absolute', '--git-path', 'hooks'], {
            cwd: dir, encoding: 'utf8',
        }).trim();
        unlinkSync(join(hooks, 'pre-merge-commit'));
        const out = result('doctor', [], dir);
        assert.equal(out.status, 20);
        assert.match(out.stdout, /hooks incomplete/);
        assert.match(out.stdout, /pre-merge-commit/);
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('init --global sets core.hooksPath and installs dispatchers', () => {
    const dir = mkdtempSync(join(tmpdir(), 'aim-glb-'));
    execFileSync('git', ['init', '-q'], { cwd: dir });
    const home = mkdtempSync(join(tmpdir(), 'aim-home-'));
    const env = globalFixtureEnv(home);
    try {
        const confirmation = spawnSync('node', [CLI, 'init', '--global'], {
            cwd: dir, env, encoding: 'utf8',
        });
        assert.equal(confirmation.status, 20);
        assert.match(confirmation.stderr, /rerun with --yes/);
        execFileSync('node', [CLI, 'init', '--global', '--yes'], { cwd: dir, env });
        const hp = execFileSync('git', ['config', '--global', 'core.hooksPath'], {
            env, encoding: 'utf8',
        }).trim();
        assert.ok(hp.length > 0);
        assert.ok(existsSync(hp + '/pre-commit'));
        assert.ok(existsSync(hp + '/pre-merge-commit'));
        assert.ok(existsSync(hp + '/commit-msg'));
    } finally {
        rmSync(dir, { recursive: true, force: true });
        rmSync(home, { recursive: true, force: true });
    }
});

// The rollback has to undo what was written, which is every managed dispatcher,
// not the smaller set the guard requires to be active. Snapshotting the required
// four left pre-push behind in a hooks directory core.hooksPath never came to
// point at.
test('a failed init --global rolls back every dispatcher it wrote', () => {
    const home = mkdtempSync(join(tmpdir(), 'aim-rollback-home-'));
    const dir = mkdtempSync(join(tmpdir(), 'aim-rollback-repo-'));
    const env = globalFixtureEnv(home);
    try {
        execFileSync('git', ['init', '-q'], { cwd: dir, env });
        execFileSync('git', ['config', 'user.email', 't@t'], { cwd: dir, env });
        execFileSync('git', ['config', 'user.name', 't'], { cwd: dir, env });
        // A directory where Git expects the global config file: the dispatchers
        // land, then writing core.hooksPath fails and rollback runs.
        mkdirSync(env.GIT_CONFIG_GLOBAL);
        const failed = spawnSync('node', [CLI, 'init', '--global', '--yes'], {
            cwd: dir, env, encoding: 'utf8',
        });
        assert.notEqual(failed.status, 0, 'init --global should have failed');
        const hooks = join(home, '.aimhooman', 'hooks');
        for (const name of [
            'pre-commit', 'pre-merge-commit', 'commit-msg', 'reference-transaction', 'pre-push',
        ]) {
            assert.equal(
                existsSync(join(hooks, name)),
                false,
                `${name} survived the rollback`,
            );
        }
    } finally {
        rmSync(home, { recursive: true, force: true });
        rmSync(dir, { recursive: true, force: true });
    }
});

test('global reference dispatcher stays transparent in unsupported bare repositories', () => {
    const source = mkdtempSync(join(tmpdir(), 'aim-global-bare-source-'));
    const bare = mkdtempSync(join(tmpdir(), 'aim-global-bare-target-'));
    const home = mkdtempSync(join(tmpdir(), 'aim-global-bare-home-'));
    const env = globalFixtureEnv(home);
    try {
        execFileSync('git', ['init', '-q'], { cwd: source, env });
        execFileSync('git', ['config', 'user.email', 't@t'], { cwd: source, env });
        execFileSync('git', ['config', 'user.name', 't'], { cwd: source, env });
        writeFileSync(join(source, 'README.md'), 'safe bare push\n');
        execFileSync('git', ['add', 'README.md'], { cwd: source, env });
        execFileSync('git', ['commit', '-q', '-m', 'safe source'], { cwd: source, env });
        execFileSync('git', ['init', '--bare', '-q'], { cwd: bare, env });
        execFileSync('node', [CLI, 'init', '--global', '--yes'], { cwd: source, env });

        const pushed = spawnSync(
            'git',
            ['push', bare, 'HEAD:refs/heads/main'],
            { cwd: source, env, encoding: 'utf8' },
        );
        assert.equal(pushed.status, 0, pushed.stderr);
        assert.equal(
            execFileSync('git', ['rev-parse', 'refs/heads/main'], {
                cwd: bare,
                env,
                encoding: 'utf8',
            }).trim(),
            execFileSync('git', ['rev-parse', 'HEAD'], {
                cwd: source,
                env,
                encoding: 'utf8',
            }).trim(),
        );
    } finally {
        rmSync(source, { recursive: true, force: true });
        rmSync(bare, { recursive: true, force: true });
        rmSync(home, { recursive: true, force: true });
    }
});

// core.bare is one line in .git/config. A repository with a worktree that says
// true has no top level for the guard to open, and the carve-out for bare
// repositories let every ref update and push through unscanned, with status still
// saying healthy. The control directory of a repository with a worktree is named
// .git, so that is what decides, not the setting.
test('core.bare in the config does not switch off the final ref guard or pre-push', () => {
    for (const profile of ['clean', 'strict', 'compliance']) {
        const dir = makeRepo(profile);
        const remote = mkdtempSync(join(tmpdir(), 'aim-bare-flip-remote-'));
        try {
            const gitIn = (args, cwd = dir) => spawnSync('git', args, { cwd, encoding: 'utf8' });
            execFileSync('git', ['init', '--bare', '-q'], { cwd: remote });
            execFileSync('git', ['remote', 'add', 'origin', remote], { cwd: dir });
            const branch = gitIn(['rev-parse', '--abbrev-ref', 'HEAD']).stdout.trim();
            // A commit with an artifact, built by plumbing so that no hook ever saw it.
            writeFileSync(join(dir, 'CLAUDE.local.md'), 'private\n');
            execFileSync('git', ['add', '-f', 'CLAUDE.local.md'], { cwd: dir });
            const tree = gitIn(['write-tree']).stdout.trim();
            execFileSync('git', ['reset', '-q'], { cwd: dir });
            rmSync(join(dir, 'CLAUDE.local.md'));
            const evil = gitIn(['commit-tree', tree, '-p', 'HEAD', '-m', 'feat: x']).stdout.trim();
            assert.match(evil, /^[0-9a-f]{40,64}$/, profile);

            const refused = gitIn(['update-ref', `refs/heads/${branch}`, evil]);
            assert.notEqual(refused.status, 0, `${profile}: control, the guard refuses the move`);

            execFileSync('git', ['config', 'core.bare', 'true'], { cwd: dir });
            const flipped = gitIn(['update-ref', `refs/heads/${branch}`, evil]);
            assert.notEqual(flipped.status, 0, `${profile}: still refused with core.bare=true: ${flipped.stderr}`);
            const moved = gitIn(['--git-dir', join(dir, '.git'), 'rev-parse', `refs/heads/${branch}`]).stdout.trim();
            assert.notEqual(moved, evil, `${profile}: the branch did not move`);
            const pushed = gitIn(['push', remote, `${evil}:refs/heads/leak`]);
            assert.notEqual(pushed.status, 0, `${profile}: and the push is refused`);
            const arrived = gitIn(['--git-dir', remote, 'rev-parse', '--verify', '-q', 'refs/heads/leak']);
            assert.notEqual(arrived.status, 0, `${profile}: nothing arrived at the remote`);
        } finally {
            rmSync(dir, { recursive: true, force: true });
            rmSync(remote, { recursive: true, force: true });
        }
    }
});

// The hooks refuse while the saved profile cannot be read, and the message sends
// the developer to init. A plain init used to write the default over it, so a
// strict clone became a clean one without a word. It asks for the profile now.
test('a plain init does not reset a profile it cannot read', () => {
    const dir = makeRepo('strict');
    try {
        const file = join(dir, '.git', 'aimhooman', 'config.json');
        for (const broken of ['', '{"schema_version":2,"profile":"strict"}', '{"schema_version":1,"profile":"strict","extra":1}']) {
            writeFileSync(file, broken);
            const plain = result('init', [], dir);
            assert.equal(plain.status, 20, `${JSON.stringify(broken)}: ${plain.stderr}`);
            assert.match(plain.stderr, /--profile/, 'and names how to set it');
            assert.equal(readFileSync(file, 'utf8'), broken, 'the file is left as it was');
            const repaired = result('init', ['--profile', 'strict'], dir);
            assert.equal(repaired.status, 0, repaired.stderr);
            assert.equal(JSON.parse(readFileSync(file, 'utf8')).profile, 'strict');
        }
        // A clone that has no saved profile yet still gets the default.
        rmSync(file);
        assert.equal(result('init', [], dir).status, 0);
        assert.equal(JSON.parse(readFileSync(file, 'utf8')).profile, 'clean');
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

// git symbolic-ref refs/heads/alias refs/heads/main hands the hook a ref: value
// where it expects an object ID, and the update was stopped as malformed. A
// symbolic ref holds no commit of its own.
test('a branch that is a symbolic ref can be made, moved and deleted', () => {
    const dir = makeRepo('clean');
    try {
        const gitIn = (args) => spawnSync('git', args, { cwd: dir, encoding: 'utf8' });
        const branch = gitIn(['rev-parse', '--abbrev-ref', 'HEAD']).stdout.trim();
        gitIn(['branch', 'other']);
        const made = gitIn(['symbolic-ref', 'refs/heads/alias', `refs/heads/${branch}`]);
        assert.equal(made.status, 0, made.stderr);
        const moved = gitIn(['symbolic-ref', 'refs/heads/alias', 'refs/heads/other']);
        assert.equal(moved.status, 0, moved.stderr);
        const removed = gitIn(['symbolic-ref', '--delete', 'refs/heads/alias']);
        assert.equal(removed.status, 0, removed.stderr);
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

// A commit is judged by the policy in its own tree, so a commit that adds
// .aimhooman.json could lower the profile it was judged by. A clone that chose
// strict for itself (init --profile strict) keeps it against a policy file that is
// new in a commit made there; one that history brings in still rules, so a pull
// is not wedged. AGENTS.md is a review on clean and a block on strict.
test('a policy file a commit adds cannot lower the strict profile a clone chose', () => {
    const policy = (profile) => `${JSON.stringify({ schema_version: 1, profile })}\n`;
    for (const weaker of ['clean', 'compliance']) {
        const dir = makeRepo('strict');
        try {
            const gitIn = (args) => spawnSync('git', args, { cwd: dir, encoding: 'utf8' });
            writeFileSync(join(dir, '.aimhooman.json'), policy(weaker));
            writeFileSync(join(dir, 'AGENTS.md'), '# rules\n');
            execFileSync('git', ['add', '.aimhooman.json', 'AGENTS.md'], { cwd: dir });
            const head = gitIn(['rev-parse', 'HEAD']).stdout.trim();

            const refused = gitIn(['commit', '-q', '-m', 'feat: policy']);
            assert.notEqual(refused.status, 0, `${weaker}: ${refused.stdout}${refused.stderr}`);
            assert.match(refused.stderr, /cannot replace the strict profile/, weaker);
            assert.equal(gitIn(['rev-parse', 'HEAD']).stdout.trim(), head, `${weaker}: no commit was made`);

            // Skipping the hooks leaves the final ref guard, which holds the same floor.
            const skipped = gitIn(['commit', '-q', '--no-verify', '-m', 'feat: policy']);
            assert.notEqual(skipped.status, 0, `${weaker}: --no-verify: ${skipped.stdout}${skipped.stderr}`);
            assert.equal(gitIn(['rev-parse', 'HEAD']).stdout.trim(), head, `${weaker}: still no commit`);

            // The user sets the clone's profile; then the policy is the team's to set.
            assert.equal(result('init', ['--profile', weaker], dir).status, 0);
            execFileSync('git', ['add', '.aimhooman.json', 'AGENTS.md'], { cwd: dir });
            const adopted = gitIn(['commit', '-q', '-m', 'feat: policy']);
            assert.equal(adopted.status, 0, `${weaker}: after init: ${adopted.stderr}`);
        } finally { rmSync(dir, { recursive: true, force: true }); }
    }
    // A clone on clean keeps taking the policy file's profile.
    const clean = makeRepo('clean');
    try {
        writeFileSync(join(clean, '.aimhooman.json'), policy('compliance'));
        execFileSync('git', ['add', '.aimhooman.json'], { cwd: clean });
        const commit = spawnSync('git', ['commit', '-q', '-m', 'feat: policy'], { cwd: clean, encoding: 'utf8' });
        assert.equal(commit.status, 0, commit.stderr);
    } finally { rmSync(clean, { recursive: true, force: true }); }
});

test('a weaker policy file that history brings in does not wedge a strict clone, whoever committed it', () => {
    // A teammate, and the same user on another machine: both are history the pull receives.
    for (const email of ['m@m', 't@t']) {
        const base = mkdtempSync(join(tmpdir(), 'aim-policy-floor-pull-'));
        try {
            const run = (cwd, args) => spawnSync('git', args, { cwd, encoding: 'utf8' });
            const remote = join(base, 'remote.git');
            mkdirSync(remote);
            // HEAD of the remote names main, so the clone checks it out and the pull fast-forwards.
            run(remote, ['init', '-q', '--bare', '--initial-branch=main']);
            const mate = join(base, 'mate');
            run(base, ['clone', '-q', remote, mate]);
            run(mate, ['config', 'user.email', email]);
            run(mate, ['config', 'user.name', 'm']);
            writeFileSync(join(mate, 'a.txt'), '1\n');
            run(mate, ['add', 'a.txt']);
            run(mate, ['commit', '-q', '-m', 'one']);
            run(mate, ['branch', '-M', 'main']);
            run(mate, ['push', '-q', 'origin', 'main']);
            const me = join(base, 'me');
            run(base, ['clone', '-q', remote, me]);
            run(me, ['config', 'user.email', 't@t']);
            run(me, ['config', 'user.name', 't']);
            assert.equal(result('init', ['--profile', 'strict'], me).status, 0);
            writeFileSync(join(mate, '.aimhooman.json'), `${JSON.stringify({ schema_version: 1, profile: 'clean' })}\n`);
            run(mate, ['add', '.aimhooman.json']);
            run(mate, ['commit', '-q', '-m', 'team policy']);
            run(mate, ['push', '-q', 'origin', 'main']);
            const pulled = run(me, ['pull', '-q', '--ff-only', 'origin', 'main']);
            assert.equal(pulled.status, 0, `${email}: ${pulled.stdout}${pulled.stderr}`);
            // A commit made here that changes the policy again is still held to the clone's choice.
            writeFileSync(join(me, '.aimhooman.json'), `${JSON.stringify({ schema_version: 1, profile: 'compliance' })}\n`);
            run(me, ['add', '.aimhooman.json']);
            const local = run(me, ['commit', '-q', '-m', 'weaker still']);
            assert.notEqual(local.status, 0, email);
            assert.match(`${local.stdout}${local.stderr}`, /strict profile this clone chose/, email);
        } finally { rmSync(base, { recursive: true, force: true }); }
    }
});

// A diverged pull is a merge. The policy it brings is the policy of a commit being merged,
// which is history, and the merge commit is judged by both of its parents.
test('a diverged pull and a merge finished by hand take the team policy into a strict clone', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-policy-floor-merge-'));
    try {
        const run = (cwd, args) => spawnSync('git', args, { cwd, encoding: 'utf8' });
        const ok = (cwd, args, label) => {
            const done = run(cwd, args);
            assert.equal(done.status, 0, `${label}: ${done.stdout}${done.stderr}`);
        };
        const policy = (name) => `${JSON.stringify({ schema_version: 1, profile: name })}\n`;
        const commitIn = (cwd, file, text, message) => {
            writeFileSync(join(cwd, file), text);
            run(cwd, ['add', file]);
            ok(cwd, ['commit', '-q', '-m', message], message);
        };
        const remote = join(base, 'remote.git');
        mkdirSync(remote);
        run(remote, ['init', '-q', '--bare', '--initial-branch=main']);
        const mate = join(base, 'mate');
        run(base, ['clone', '-q', remote, mate]);
        run(mate, ['config', 'user.email', 'm@m']);
        run(mate, ['config', 'user.name', 'm']);
        commitIn(mate, 'a.txt', '1\n', 'one');
        run(mate, ['branch', '-M', 'main']);
        run(mate, ['push', '-q', 'origin', 'main']);
        const me = join(base, 'me');
        run(base, ['clone', '-q', remote, me]);
        run(me, ['config', 'user.email', 't@t']);
        run(me, ['config', 'user.name', 't']);
        assert.equal(result('init', ['--profile', 'strict'], me).status, 0);

        // Both sides have a commit, so the pull has to merge.
        commitIn(me, 'b.txt', 'b\n', 'local work');
        commitIn(mate, '.aimhooman.json', policy('clean'), 'team policy');
        run(mate, ['push', '-q', 'origin', 'main']);
        ok(me, ['pull', '-q', '--no-rebase', '--no-edit', 'origin', 'main'], 'a diverged pull');
        // The policy is in history now; ordinary work goes on.
        commitIn(me, 'c.txt', 'c\n', 'work after the pull');

        // A conflict resolved by hand and finished with git commit.
        commitIn(mate, 'a.txt', '2\n', 'mate edits a');
        run(mate, ['push', '-q', 'origin', 'main']);
        commitIn(me, 'a.txt', '3\n', 'me edits a');
        assert.notEqual(run(me, ['pull', '-q', '--no-rebase', '--no-edit', 'origin', 'main']).status, 0, 'a conflict');
        writeFileSync(join(me, 'a.txt'), '23\n');
        run(me, ['add', 'a.txt']);
        ok(me, ['commit', '--no-edit'], 'a merge finished by hand');

        // The team changes its policy later and the clone merges that as well.
        commitIn(mate, '.aimhooman.json', policy('compliance'), 'team policy again');
        run(mate, ['push', '-q', 'origin', 'main']);
        commitIn(me, 'd.txt', 'd\n', 'more local work');
        ok(me, ['pull', '-q', '--no-rebase', '--no-edit', 'origin', 'main'], 'a later policy change');
    } finally { rmSync(base, { recursive: true, force: true }); }
});

// The final guard prints the same text for this, so only the staged scan on its own shows
// whether the check before the commit holds.
test('the staged scan alone holds the strict profile against a weaker policy file', () => {
    const dir = makeRepo('strict');
    try {
        writeFileSync(join(dir, '.aimhooman.json'), `${JSON.stringify({ schema_version: 1, profile: 'clean' })}\n`);
        execFileSync('git', ['add', '.aimhooman.json'], { cwd: dir });
        const scan = spawnSync('node', [CLI, 'check', '--staged'], { cwd: dir, encoding: 'utf8' });
        assert.equal(scan.status, 10, `${scan.stdout}${scan.stderr}`);
        assert.match(`${scan.stdout}${scan.stderr}`, /strict profile this clone chose/);
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

// init is the repair command the guards name. Re-running it must not hand the clone
// the profile of a policy file it was asked to keep strict against.
test('a plain init keeps the strict profile this clone chose under a weaker policy file', () => {
    const dir = makeRepo('strict');
    try {
        writeFileSync(join(dir, '.aimhooman.json'), `${JSON.stringify({ schema_version: 1, profile: 'clean' })}\n`);
        const init = spawnSync('node', [CLI, 'init'], { cwd: dir, encoding: 'utf8' });
        assert.equal(init.status, 0, `${init.stdout}${init.stderr}`);
        assert.match(init.stdout, /initialised \(profile: strict\)/);
        assert.match(init.stdout, /project policy file names clean; this clone keeps the strict profile it chose/);
        const saved = JSON.parse(readFileSync(join(dir, '.git', 'aimhooman', 'config.json'), 'utf8'));
        assert.equal(saved.profile, 'strict');
        // A policy file at the profile the clone chose changes nothing.
        writeFileSync(join(dir, '.aimhooman.json'), `${JSON.stringify({ schema_version: 1, profile: 'strict' })}\n`);
        assert.equal(spawnSync('node', [CLI, 'init'], { cwd: dir, encoding: 'utf8' }).status, 0);
        assert.equal(JSON.parse(readFileSync(join(dir, '.git', 'aimhooman', 'config.json'), 'utf8')).profile, 'strict');
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

// Git canonicalises a path through the OS; Node's realpathSync only follows
// symlinks and echoes the spelling it was handed. Where the two disagree, the
// hooks directory Git reports and the one Node builds from homedir() are the
// same directory under two names, and every managed dispatcher used to be
// diagnosed as belonging to another repository — blocking every commit and
// every push with no remedy, since `init` re-bakes the same spelling.
test('a global install recognises its own dispatchers through an equivalent hooks-path spelling', (t) => {
    const base = mkdtempSync(join(tmpdir(), 'aim-spelling-'));
    // Two spellings reach one directory only where the filesystem aliases names
    // (Windows 8.3, case-insensitive APFS/NTFS). On a case-sensitive volume the
    // variant is a different directory, so there is nothing to reconcile.
    mkdirSync(join(base, 'CaseProbe'));
    if (!existsSync(join(base, 'caseprobe'))) {
        rmSync(base, { recursive: true, force: true });
        return t.skip('filesystem is case-sensitive; no equivalent spelling exists');
    }
    const source = join(base, 'source');
    const bare = join(base, 'bare');
    const home = join(base, 'home');
    mkdirSync(source);
    mkdirSync(bare);
    mkdirSync(home);
    const env = globalFixtureEnv(home);
    try {
        execFileSync('git', ['init', '-q'], { cwd: source, env });
        execFileSync('git', ['config', 'user.email', 't@t'], { cwd: source, env });
        execFileSync('git', ['config', 'user.name', 't'], { cwd: source, env });
        writeFileSync(join(source, 'README.md'), 'safe spelling\n');
        execFileSync('git', ['add', 'README.md'], { cwd: source, env });
        execFileSync('git', ['commit', '-q', '-m', 'safe source'], { cwd: source, env });
        execFileSync('git', ['init', '--bare', '-q'], { cwd: bare, env });
        execFileSync('node', [CLI, 'init', '--global', '--yes'], { cwd: source, env });

        // The dispatchers on disk stay untouched; only the spelling Git reports
        // for them changes, which is what the platform does on its own.
        execFileSync(
            'git',
            ['config', '--global', 'core.hooksPath', join(base, 'HOME', '.aimhooman', 'hooks')],
            { cwd: source, env },
        );

        writeFileSync(join(source, 'README.md'), 'safe spelling\nmore\n');
        execFileSync('git', ['add', 'README.md'], { cwd: source, env });
        const committed = spawnSync('git', ['commit', '-m', 'second'], {
            cwd: source, env, encoding: 'utf8',
        });
        assert.equal(committed.status, 0, committed.stderr);

        const pushed = spawnSync('git', ['push', bare, 'HEAD:refs/heads/main'], {
            cwd: source, env, encoding: 'utf8',
        });
        assert.equal(pushed.status, 0, pushed.stderr);
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('global reference dispatcher stays transparent while a repository is still being created', () => {
    // git writes the initial HEAD inside a reference transaction and fires this
    // hook at `prepared`, when GIT_DIR is exported but nothing can be queried
    // yet: every rev-parse there fails, --is-bare-repository included. Reading
    // that as "not a git repository" aborted the transaction and left a .git
    // behind that no second `git init` could repair.
    const source = mkdtempSync(join(tmpdir(), 'aim-global-init-source-'));
    const plain = mkdtempSync(join(tmpdir(), 'aim-global-init-plain-'));
    const bare = mkdtempSync(join(tmpdir(), 'aim-global-init-bare-'));
    const home = mkdtempSync(join(tmpdir(), 'aim-global-init-home-'));
    const env = globalFixtureEnv(home);
    try {
        execFileSync('git', ['init', '-q'], { cwd: source, env });
        execFileSync('node', [CLI, 'init', '--global', '--yes'], { cwd: source, env });

        const created = spawnSync('git', ['init', '-q'], { cwd: plain, env, encoding: 'utf8' });
        assert.equal(created.status, 0, created.stderr);
        assert.equal(
            execFileSync('git', ['rev-parse', '--is-inside-work-tree'], {
                cwd: plain,
                env,
                encoding: 'utf8',
            }).trim(),
            'true',
        );

        const createdBare = spawnSync('git', ['init', '--bare', '-q'], {
            cwd: bare,
            env,
            encoding: 'utf8',
        });
        assert.equal(createdBare.status, 0, createdBare.stderr);
        assert.equal(
            execFileSync('git', ['rev-parse', '--is-bare-repository'], {
                cwd: bare,
                env,
                encoding: 'utf8',
            }).trim(),
            'true',
        );
    } finally {
        rmSync(source, { recursive: true, force: true });
        rmSync(plain, { recursive: true, force: true });
        rmSync(bare, { recursive: true, force: true });
        rmSync(home, { recursive: true, force: true });
    }
});

test('refcheck goes transparent for an unqueryable repository only when no update survives', () => {
    // The transparency above is scoped to "the payload carries nothing to scan",
    // never to "git failed to answer". A transaction holding a real object still
    // needs a repository and still fails closed without one.
    const dir = mkdtempSync(join(tmpdir(), 'aim-refcheck-unqueryable-'));
    const zero = '0'.repeat(40);
    try {
        const symref = result('refcheck', ['prepared'], dir, `${zero} ref:refs/heads/main HEAD\n`);
        assert.equal(symref.status, 0, symref.stderr);
        assert.equal(symref.stderr, '');

        const real = result('refcheck', ['prepared'], dir, `${zero} ${'a'.repeat(40)} refs/heads/main\n`);
        assert.equal(real.status, 30, real.stderr);
        assert.match(real.stderr, /not a git repository/);
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('init --global refuses when core.hooksPath is already set elsewhere', () => {
    const dir = mkdtempSync(join(tmpdir(), 'aim-glb-'));
    execFileSync('git', ['init', '-q'], { cwd: dir });
    const home = mkdtempSync(join(tmpdir(), 'aim-home-'));
    const env = globalFixtureEnv(home);
    try {
        // pre-existing foreign hooksPath (e.g. husky/lefthook) must be preserved
        execFileSync('git', ['config', '--global', 'core.hooksPath', '/some/husky/dir'], { env });
        const out = spawnSync('node', [CLI, 'init', '--global', '--yes'], {
            cwd: dir, env, encoding: 'utf8',
        });
        assert.equal(out.status, 20);
        assert.match(out.stderr, /refusing to overwrite/);
        // the foreign value is UNCHANGED
        const hp = execFileSync('git', ['config', '--global', 'core.hooksPath'], {
            env, encoding: 'utf8',
        }).trim();
        assert.equal(hp, '/some/husky/dir');
    } finally {
        rmSync(dir, { recursive: true, force: true });
        rmSync(home, { recursive: true, force: true });
    }
});

test('init --global refuses symlink hook destinations without changing config', () => {
    const dir = mkdtempSync(join(tmpdir(), 'aim-glb-'));
    execFileSync('git', ['init', '-q'], { cwd: dir });
    const home = mkdtempSync(join(tmpdir(), 'aim-home-'));
    const env = globalFixtureEnv(home);
    try {
        const hooks = join(home, '.aimhooman/hooks');
        mkdirSync(hooks, { recursive: true });
        const target = join(home, 'foreign-hook');
        writeFileSync(target, '#!/bin/sh\necho foreign\n');
        symlinkSync(target, join(hooks, 'pre-commit'));
        const out = spawnSync('node', [CLI, 'init', '--global', '--yes'], { cwd: dir, env, encoding: 'utf8' });
        assert.equal(out.status, 20);
        assert.match(out.stderr, /symlink/);
        assert.equal(readFileSync(target, 'utf8'), '#!/bin/sh\necho foreign\n');
        const configured = spawnSync('git', ['config', '--global', '--get', 'core.hooksPath'], { env });
        assert.notEqual(configured.status, 0);
    } finally {
        rmSync(dir, { recursive: true, force: true });
        rmSync(home, { recursive: true, force: true });
    }
});

test('init --global refuses to overwrite a foreign regular hook', () => {
    const dir = mkdtempSync(join(tmpdir(), 'aim-glb-'));
    execFileSync('git', ['init', '-q'], { cwd: dir });
    const home = mkdtempSync(join(tmpdir(), 'aim-home-'));
    const env = globalFixtureEnv(home);
    try {
        const hooks = join(home, '.aimhooman/hooks');
        mkdirSync(hooks, { recursive: true });
        const foreign = '#!/bin/sh\necho foreign\n';
        writeFileSync(join(hooks, 'pre-commit'), foreign);
        const out = spawnSync('node', [CLI, 'init', '--global', '--yes'], { cwd: dir, env, encoding: 'utf8' });
        assert.equal(out.status, 20);
        assert.match(out.stderr, /not managed by aimhooman/);
        assert.equal(readFileSync(join(hooks, 'pre-commit'), 'utf8'), foreign);
    } finally {
        rmSync(dir, { recursive: true, force: true });
        rmSync(home, { recursive: true, force: true });
    }
});

test('local init fails when a shared foreign hooksPath has no aimhooman guard', () => {
    const dir = mkdtempSync(join(tmpdir(), 'aim-shared-'));
    const home = mkdtempSync(join(tmpdir(), 'aim-home-'));
    const env = globalFixtureEnv(home);
    try {
        execFileSync('git', ['init', '-q'], { cwd: dir, env });
        execFileSync('git', ['config', 'user.email', 't@t'], { cwd: dir, env });
        execFileSync('git', ['config', 'user.name', 't'], { cwd: dir, env });
        const shared = join(home, 'foreign-hooks');
        mkdirSync(shared);
        execFileSync('git', ['config', '--global', 'core.hooksPath', shared], { env });
        const out = spawnSync('node', [CLI, 'init', '--profile', 'strict'], { cwd: dir, env, encoding: 'utf8' });
        assert.equal(out.status, 20);
        assert.match(out.stderr, /repository guard is not active/);
    } finally {
        rmSync(dir, { recursive: true, force: true });
        rmSync(home, { recursive: true, force: true });
    }
});

test('uninstall --global unsets core.hooksPath and removes dispatchers', () => {
    const dir = mkdtempSync(join(tmpdir(), 'aim-glb-'));
    execFileSync('git', ['init', '-q'], { cwd: dir });
    const home = mkdtempSync(join(tmpdir(), 'aim-home-'));
    const env = globalFixtureEnv(home);
    try {
        execFileSync('node', [CLI, 'init', '--global', '--yes'], { cwd: dir, env });
        const hp = execFileSync('git', ['config', '--global', 'core.hooksPath'], {
            env, encoding: 'utf8',
        }).trim();
        assert.ok(existsSync(hp + '/pre-commit'));
        assert.ok(existsSync(hp + '/pre-merge-commit'));
        assert.ok(existsSync(hp + '/commit-msg'));
        execFileSync('node', [CLI, 'uninstall', '--global'], { cwd: dir, env });
        // core.hooksPath now unset -> `git config --get` exits non-zero
        let stillSet = true;
        try {
            execFileSync('git', ['config', '--global', '--get', 'core.hooksPath'], { env, encoding: 'utf8' });
        } catch { stillSet = false; }
        assert.equal(stillSet, false);
    } finally {
        rmSync(dir, { recursive: true, force: true });
        rmSync(home, { recursive: true, force: true });
    }
});

test('uninstall --global preserves a core.hooksPath changed after installation', () => {
    const dir = mkdtempSync(join(tmpdir(), 'aim-glb-'));
    execFileSync('git', ['init', '-q'], { cwd: dir });
    const home = mkdtempSync(join(tmpdir(), 'aim-home-'));
    const env = globalFixtureEnv(home);
    try {
        execFileSync('node', [CLI, 'init', '--global', '--yes'], { cwd: dir, env });
        execFileSync('git', ['config', '--global', 'core.hooksPath', '/foreign/hooks'], { env });
        const out = spawnSync('node', [CLI, 'uninstall', '--global'], { cwd: dir, env, encoding: 'utf8' });
        assert.equal(out.status, 0, out.stderr);
        const kept = execFileSync('git', ['config', '--global', '--get', 'core.hooksPath'], { env, encoding: 'utf8' }).trim();
        assert.equal(kept, '/foreign/hooks');
    } finally {
        rmSync(dir, { recursive: true, force: true });
        rmSync(home, { recursive: true, force: true });
    }
});

test('local uninstall warns when an inherited global core.hooksPath remains active', () => {
    const dir = mkdtempSync(join(tmpdir(), 'aim-glbwarn-'));
    execFileSync('git', ['init', '-q'], { cwd: dir });
    const home = mkdtempSync(join(tmpdir(), 'aim-home-'));
    const env = globalFixtureEnv(home);
    try {
        execFileSync('node', [CLI, 'init', '--global', '--yes'], { cwd: dir, env });

        const out = spawnSync('node', [CLI, 'uninstall'], { cwd: dir, env, encoding: 'utf8' });
        assert.equal(out.status, 0, out.stderr);
        assert.match(out.stdout, /global Git guard is still active/);
        assert.match(out.stdout, /uninstall --global/);
    } finally {
        rmSync(dir, { recursive: true, force: true });
        rmSync(home, { recursive: true, force: true });
    }
});

test('global install and uninstall read core.hooksPath the way Git applies it', () => {
    // Dotfiles spell the global hooks path as ~/..., with a trailing slash, or
    // set it from an included file. Compared as raw text, init --global refused
    // its own directory, and uninstall --global removed the dispatchers while
    // the setting still sent every repository to them.
    const dir = mkdtempSync(join(tmpdir(), 'aim-glb-spelling-'));
    execFileSync('git', ['init', '-q'], { cwd: dir });
    const home = mkdtempSync(join(tmpdir(), 'aim-home-'));
    const env = globalFixtureEnv(home);
    const cli = (args) => spawnSync('node', [CLI, ...args], { cwd: dir, env, encoding: 'utf8' });
    const setting = () => spawnSync('git', ['config', '--get', 'core.hooksPath'], { cwd: dir, env, encoding: 'utf8' }).stdout.trim();
    const dispatcher = join(home, '.aimhooman', 'hooks', 'pre-commit');
    try {
        for (const spelling of ['~/.aimhooman/hooks', `${join(home, '.aimhooman', 'hooks')}/`]) {
            execFileSync('git', ['config', '--global', 'core.hooksPath', spelling], { env });
            const installed = cli(['init', '--global', '--yes']);
            assert.equal(installed.status, 0, installed.stderr);
            execFileSync('git', ['config', '--global', 'core.hooksPath', spelling], { env });
            assert.match(cli(['uninstall']).stdout, /global Git guard is still active/);
            const removed = cli(['uninstall', '--global']);
            assert.equal(removed.status, 0, removed.stderr);
            assert.equal(setting(), '', `${spelling} must not outlive the dispatchers`);
            assert.equal(existsSync(dispatcher), false);
        }

        // A value from an included file is not this command's to unset, so the
        // dispatchers it names stay; a foreign one there is still refused.
        const included = join(home, 'hooks.gitconfig');
        execFileSync('git', ['config', '--global', 'include.path', included], { env });
        writeFileSync(included, '[core]\n\thooksPath = /some/husky/dir\n');
        assert.equal(cli(['init', '--global', '--yes']).status, 20);
        writeFileSync(included, '[core]\n\thooksPath = ~/.aimhooman/hooks\n');
        assert.equal(cli(['init', '--global', '--yes']).status, 0);
        execFileSync('git', ['config', '--global', '--unset', 'core.hooksPath'], { env });
        const kept = cli(['uninstall', '--global']);
        assert.equal(kept.status, 30, kept.stdout);
        assert.match(kept.stderr, /leaving dispatchers in place/);
        assert.equal(existsSync(dispatcher), true);
    } finally {
        rmSync(dir, { recursive: true, force: true });
        rmSync(home, { recursive: true, force: true });
    }
});

test('uninstall never reports success while its own dispatchers remain', () => {
    // The rule this locks: after uninstall exits 0, nothing aimhooman installed
    // is left on disk. A refusal that only produced a warning used to be printed
    // under an "uninstalled" headline with exit 0, which is the one lie a guard
    // must never tell — the user walks away believing they are free.
    const dir = makeRepo('clean');
    const hooks = execFileSync('git', ['rev-parse', '--path-format=absolute', '--git-path', 'hooks'], {
        cwd: dir, encoding: 'utf8',
    }).trim();
    try {
        const out = result('uninstall', [], dir);
        const left = ['pre-commit', 'commit-msg', 'pre-merge-commit', 'pre-push', 'reference-transaction']
            .filter((name) => existsSync(join(hooks, name)));

        if (out.status === 0) {
            assert.deepEqual(left, [], 'exit 0 must mean the hooks directory is clean');
            assert.match(out.stdout, /uninstalled/);
        } else {
            assert.deepEqual(out.stdout.match(/^aimhooman: uninstalled$/m), null,
                'a partial uninstall must not print the success headline');
        }
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('uninstall lets a renamed repository go', () => {
    // Renaming a directory is ordinary work. It used to freeze the repository and
    // uninstall answered "uninstalled" + exit 0 while leaving all four
    // dispatchers blocking every commit.
    const dir = makeRepo('clean');
    const moved = `${dir}-moved`;
    try {
        renameSync(dir, moved);
        const out = result('uninstall', [], moved);
        assert.equal(out.status, 0, out.stdout + out.stderr);
        const hooks = execFileSync('git', ['rev-parse', '--path-format=absolute', '--git-path', 'hooks'], {
            cwd: moved, encoding: 'utf8',
        }).trim();
        for (const name of ['pre-commit', 'commit-msg', 'pre-merge-commit', 'pre-push', 'reference-transaction']) {
            assert.equal(existsSync(join(hooks, name)), false, name);
        }
        writeFileSync(join(moved, 'work.txt'), 'ordinary\n');
        execFileSync('git', ['add', 'work.txt'], { cwd: moved });
        execFileSync('git', ['commit', '-q', '-m', 'ordinary work'], { cwd: moved });
    } finally {
        rmSync(dir, { recursive: true, force: true });
        rmSync(moved, { recursive: true, force: true });
    }
});

test('an unreadable .git/worktrees does not disable the CLI or trap the repository', () => {
    // .git/worktrees belongs to Git, not to aimhooman: it exists for every user
    // of `git worktree`, and under a restrictive umask or after `sudo git` it can
    // be owned by another uid that cannot simply chmod its way out. Git itself is
    // unaffected by it, so aimhooman must be too — above all `uninstall`, which
    // is the way out of everything else.
    const dir = makeRepo('clean');
    const worktrees = join(dir, '.git', 'worktrees');
    try {
        mkdirSync(worktrees, { recursive: true });
        chmodSync(worktrees, 0o000);

        writeFileSync(join(dir, 'work.txt'), 'ordinary\n');
        execFileSync('git', ['add', 'work.txt'], { cwd: dir });
        const commit = spawnSync('git', ['commit', '-m', 'ordinary work'], { cwd: dir, encoding: 'utf8' });
        assert.equal(commit.status, 0, commit.stderr);

        const out = result('uninstall', [], dir);
        assert.equal(out.status, 0, out.stdout + out.stderr);
    } finally {
        try { chmodSync(worktrees, 0o700); } catch { /* best effort */ }
        rmSync(dir, { recursive: true, force: true });
    }
});

test('a write-tree that cannot answer keeps the incomplete-scan warning a warning', {
    skip: process.platform === 'win32' || process.getuid?.() === 0,
}, (t) => {
    // The clean-profile warn path reads the staged tree only to deduplicate the
    // notice across a commit's hooks. That key is a convenience, so a git that
    // cannot write the tree object (an unwritable object store, a corrupt
    // index) must degrade to an undeduplicated warning. Letting the throw
    // escape turned "warn and continue" into exit 30, stopping a commit the
    // profile had already decided to allow.
    const dir = mkdtempSync(join(tmpdir(), 'aim-warn-write-tree-'));
    const objects = join(dir, '.git', 'objects');
    let lockedDirs = [];
    try {
        execFileSync('git', ['init', '-q'], { cwd: dir });
        execFileSync('git', ['config', 'user.email', 't@t'], { cwd: dir });
        execFileSync('git', ['config', 'user.name', 't'], { cwd: dir });
        writeFileSync(join(dir, 'app.js'), 'export const x = 1;\n');
        execFileSync('git', ['add', 'app.js'], { cwd: dir });
        execFileSync('git', ['commit', '-q', '-m', 'seed'], { cwd: dir });
        execFileSync(process.execPath, [CLI, 'init', '--profile', 'clean'], { cwd: dir });

        // An oversized staged file leaves the scan incomplete, which on clean
        // is the warn-and-continue branch this guards. The unique first line
        // keeps the staged tree out of the object store: git returns an object
        // it already has without writing it, so a tree that had been written
        // before the chmod would let write-tree succeed and the fixture would
        // prove nothing.
        writeFileSync(
            join(dir, 'vendor.js'),
            `// ${randomUUID()}\n` + 'export const chunk = 1;\n'.repeat(140000),
        );
        execFileSync('git', ['add', 'vendor.js'], { cwd: dir });
        // Read-only object store: cat-file still reads the staged blobs, but
        // `git write-tree` cannot create the tree object it needs. The fan-out
        // directories are locked too: git writes the tree into objects/xx/, and
        // one already created by an earlier object sharing that prefix would
        // still accept it.
        lockedDirs = [objects, ...readdirSync(objects, { withFileTypes: true })
            .filter((entry) => entry.isDirectory())
            .map((entry) => join(objects, entry.name))];
        for (const path of lockedDirs) chmodSync(path, 0o500);
        // Mode bits are not the whole permission story. macOS keeps inherited
        // ACLs across chmod, so a directory can read 0500 and still accept a new
        // file; write-tree then succeeds and the fixture proves nothing. Ask the
        // filesystem instead of trusting the mode, and say so rather than
        // reporting it as a failure of the code under test.
        const probe = join(objects, 'aimhooman-write-probe');
        let enforced = false;
        try {
            writeFileSync(probe, 'x');
            rmSync(probe, { force: true });
        } catch {
            enforced = true;
        }
        if (!enforced) {
            t.skip('the filesystem does not enforce the read-only object store this fixture needs');
            return;
        }
        const wrote = spawnSync('git', ['write-tree'], { cwd: dir, encoding: 'utf8' });
        assert.notEqual(
            wrote.status, 0,
            `the fixture must actually break write-tree: status ${wrote.status} ${wrote.stdout}${wrote.stderr}`,
        );
        // And broke it for the reason this test is about. Any other failure
        // would still satisfy the check above while testing something else.
        assert.match(
            wrote.stderr,
            /insufficient permission|[Pp]ermission denied|unable to (create|write)/,
            `write-tree must fail on the read-only object store: ${wrote.stderr}`,
        );

        const warned = spawnSync(process.execPath, [CLI, 'precommit'], { cwd: dir, encoding: 'utf8' });
        assert.equal(warned.status, 0, warned.stdout + warned.stderr);
        assert.match(warned.stderr, /warning: scan incomplete/);
    } finally {
        for (const path of lockedDirs) {
            try { chmodSync(path, 0o700); } catch { /* fixture cleanup */ }
        }
        rmSync(dir, { recursive: true, force: true });
    }
});

test('commitmsg honors the strict floor for unreadable messages, stale clean markers, and --tree validation', () => {
    const dir = mkdtempSync(join(tmpdir(), 'aim-commitmsg-floor-'));
    try {
        execFileSync('git', ['init', '-q'], { cwd: dir });
        execFileSync('git', ['config', 'user.email', 't@t'], { cwd: dir });
        execFileSync('git', ['config', 'user.name', 't'], { cwd: dir });
        writeFileSync(join(dir, '.aimhooman.json'), '{"schema_version":1,"profile":"strict"}\n');
        execFileSync('git', ['add', '.aimhooman.json'], { cwd: dir });
        execFileSync('git', ['commit', '-q', '-m', 'strict policy'], { cwd: dir });
        const headCommit = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: dir, encoding: 'utf8' }).trim();

        // Stage a downgrade to clean without policy-review.
        writeFileSync(join(dir, '.aimhooman.json'), '{"schema_version":1,"profile":"clean"}\n');
        execFileSync('git', ['add', '.aimhooman.json'], { cwd: dir });
        const downgradedTree = execFileSync('git', ['write-tree'], { cwd: dir, encoding: 'utf8' }).trim();

        // Unreadable message file must fail closed (exit 30), not exit 0 under clean.
        const missingMsg = join(dir, 'does-not-exist.txt');
        const unread = result('commitmsg', [missingMsg, '--tree', downgradedTree], dir);
        assert.equal(unread.status, 30, unread.stderr);
        assert.match(unread.stderr, /cannot read message file/);

        // Stale precommit-clean marker for (downgradedTree, "clean") must NOT bypass treeScan under the strict floor.
        mkdirSync(join(dir, '.git', 'aimhooman'), { recursive: true });
        writeFileSync(
            join(dir, '.git', 'aimhooman', 'precommit-clean.json'),
            JSON.stringify({ version: 1, tree: downgradedTree, profile: 'clean', complete: true }),
        );
        const msg = join(dir, 'COMMIT_EDITMSG');
        writeFileSync(msg, 'downgrade attempt\n');
        const blocked = result('commitmsg', [msg, '--tree', downgradedTree], dir);
        assert.equal(blocked.status, 10, blocked.stderr);
        assert.match(blocked.stderr, /generic\.project-policy/);

        // Invalid --tree values exit 20 (user/input error), not 30.
        assert.equal(result('commitmsg', [msg, '--tree', 'not-a-sha'], dir).status, 20);
        assert.equal(result('commitmsg', [msg, '--tree', headCommit], dir).status, 20);

        // Even on clean with an unreadable message, missing required hooks stop the commit (exit 20).
        run('init', ['--profile', 'clean'], dir);
        writeFileSync(join(dir, '.aimhooman.json'), '{"schema_version":1,"profile":"clean"}\n');
        execFileSync('git', ['add', '.aimhooman.json'], { cwd: dir });
        execFileSync('git', ['-c', 'core.hooksPath=/dev/null', 'commit', '--no-verify', '-q', '-m', 'clean'], { cwd: dir });
        const cleanTree = execFileSync('git', ['write-tree'], { cwd: dir, encoding: 'utf8' }).trim();
        rmSync(join(dir, '.git', 'hooks', 'reference-transaction'));
        const missingWithGuardGone = spawnSync(process.execPath, [CLI, 'commitmsg', missingMsg, '--tree', cleanTree], {
            cwd: dir,
            encoding: 'utf8',
            env: { ...process.env, AIMHOOMAN_ACTIVE_HOOK: 'commit-msg' },
        });
        assert.equal(missingWithGuardGone.status, 20, missingWithGuardGone.stderr);
        assert.match(missingWithGuardGone.stderr, /reference-transaction is unavailable/);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('status reports clone-strict local floor accurately instead of pointing to HEAD policy-review', () => {
    const dir = mkdtempSync(join(tmpdir(), 'aim-status-local-floor-'));
    try {
        execFileSync('git', ['init', '-q'], { cwd: dir });
        execFileSync('git', ['config', 'user.email', 't@t'], { cwd: dir });
        execFileSync('git', ['config', 'user.name', 't'], { cwd: dir });
        writeFileSync(join(dir, 'README.md'), 'hi\n');
        execFileSync('git', ['add', 'README.md'], { cwd: dir });
        execFileSync('git', ['commit', '-q', '-m', 'init'], { cwd: dir });
        run('init', ['--profile', 'strict'], dir);

        writeFileSync(join(dir, '.aimhooman.json'), '{"schema_version":1,"profile":"clean"}\n');
        execFileSync('git', ['add', '.aimhooman.json'], { cwd: dir });
        const status = result('status', [], dir);
        assert.equal(status.status, 0, status.stderr);
        assert.match(status.stdout, /clone's strict profile holds the hooks at strict/);
        assert.match(status.stdout, /aimhooman init --profile clean/);
        assert.doesNotMatch(status.stdout, /HEAD's \.aimhooman\.json/);
        assert.doesNotMatch(status.stdout, /policy-review/);

        // Running the prescribed command clears the local floor.
        assert.equal(result('init', ['--profile', 'clean'], dir).status, 0);
        const after = result('status', [], dir);
        assert.doesNotMatch(after.stdout, /holds the hooks at strict/);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('doctor verifies the managed .gitignore block when init --gitignore is enabled', () => {
    const dir = mkdtempSync(join(tmpdir(), 'aim-doctor-gitignore-'));
    try {
        execFileSync('git', ['init', '-q'], { cwd: dir });
        execFileSync('git', ['config', 'user.email', 't@t'], { cwd: dir });
        execFileSync('git', ['config', 'user.name', 't'], { cwd: dir });
        writeFileSync(join(dir, 'README.md'), 'hi\n');
        execFileSync('git', ['add', 'README.md'], { cwd: dir });
        execFileSync('git', ['commit', '-q', '-m', 'init'], { cwd: dir });
        run('init', ['--gitignore'], dir);

        const healthy = result('doctor', [], dir);
        assert.equal(healthy.status, 0, healthy.stdout + healthy.stderr);
        assert.match(healthy.stdout, /ok managed \.gitignore excludes are current/);

        // Removing the managed block from .gitignore makes doctor report it and exit 20.
        writeFileSync(join(dir, '.gitignore'), 'node_modules/\n');
        const missing = result('doctor', [], dir);
        assert.equal(missing.status, 20, missing.stdout);
        assert.match(missing.stdout, /x managed \.gitignore excludes missing or out of date/);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('precommit ignored-artifact notice creates stateDir when missing and deduplicates', () => {
    const dir = mkdtempSync(join(tmpdir(), 'aim-notice-nostatedir-'));
    try {
        execFileSync('git', ['init', '-q'], { cwd: dir });
        execFileSync('git', ['config', 'user.email', 't@t'], { cwd: dir });
        execFileSync('git', ['config', 'user.name', 't'], { cwd: dir });
        writeFileSync(join(dir, 'README.md'), 'hi\n');
        execFileSync('git', ['add', 'README.md'], { cwd: dir });
        execFileSync('git', ['commit', '-q', '-m', 'init'], { cwd: dir });
        run('init', [], dir);
        // Simulate a repo guarded via init --global where excludes exist but stateDir does not.
        rmSync(join(dir, '.git', 'aimhooman'), { recursive: true, force: true });
        writeFileSync(join(dir, '.claude.json'), '{"session":1}\n');
        writeFileSync(join(dir, 'README.md'), 'updated\n');
        execFileSync('git', ['add', 'README.md'], { cwd: dir });

        const first = result('precommit', [], dir);
        assert.equal(first.status, 0, first.stderr);
        assert.match(first.stderr, /AI artifact\(s\) present locally are kept out of commits/);
        assert.equal(existsSync(join(dir, '.git', 'aimhooman', 'ignored-notice.json')), true);

        const second = result('precommit', [], dir);
        assert.equal(second.status, 0, second.stderr);
        assert.doesNotMatch(second.stderr, /AI artifact\(s\) present locally/);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('fix removes the backup file when writing the repaired message fails', {
    skip: process.platform === 'win32' || process.getuid?.() === 0,
}, () => {
    const dir = makeRepo('clean');
    const roDir = mkdtempSync(join(tmpdir(), 'aim-fix-ro-'));
    const linkDir = mkdtempSync(join(tmpdir(), 'aim-fix-link-'));
    try {
        const target = join(roDir, 'COMMIT_EDITMSG');
        const link = join(linkDir, 'COMMIT_EDITMSG');
        writeFileSync(target, 'Fix bug\n\nCo-authored-by: Claude <noreply@anthropic.com>\n');
        symlinkSync(target, link);
        // Keep linkDir writable so the backup atomicWrite succeeds, while roDir blocks replacing realpath(link).
        chmodSync(roDir, 0o555);

        const out = result('fix', ['--message', link], dir);
        assert.equal(out.status, 30, out.stderr);
        assert.match(out.stderr, /cannot write fixed message/);
        assert.equal(existsSync(`${link}.aimhooman-bak`), false);
    } finally {
        chmodSync(roDir, 0o755);
        rmSync(roDir, { recursive: true, force: true });
        rmSync(linkDir, { recursive: true, force: true });
        rmSync(dir, { recursive: true, force: true });
    }
});

test('fix in strict preview refuses invalid UTF-8 bytes with exit 10 without advising --apply', () => {
    const dir = makeRepo('strict');
    try {
        const msg = join(dir, 'BAD_UTF8_MSG');
        writeFileSync(msg, Buffer.concat([
            Buffer.from('Fix\n\nCo-authored-by: Claude <noreply@anthropic.com>\n'),
            Buffer.from([0xff, 0xfe, 0x80]),
        ]));
        const out = result('fix', ['--message', msg], dir);
        assert.equal(out.status, 10, out.stderr);
        assert.match(out.stderr, /not valid UTF-8/);
        assert.doesNotMatch(out.stderr, /rerun with --apply/);
        assert.equal(existsSync(`${msg}.aimhooman-bak`), false);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('fix passes HEAD as overrideHead when preparing repairs on strict', () => {
    const dir = makeRepo('strict');
    try {
        const head = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: dir, encoding: 'utf8' }).trim();
        writeFileSync(join(dir, '.git', 'aimhooman', 'overrides.json'), JSON.stringify({
            schema_version: 1,
            allow: [
                { target: 'attribution.claude-coauthor', scope: 'rule', reason: 'allow trailer' },
                { target: 'attribution.ai-noreply', scope: 'rule', reason: 'allow noreply' },
                {
                    target: 'AGENTS.md',
                    scope: 'reviewed-instruction',
                    head,
                    transition: 'staged',
                    newObjectId: 'a'.repeat(40),
                    newMode: '100644',
                },
            ],
            deny: [],
        }));
        const msg = join(dir, 'STRICT_OVERRIDE_MSG');
        writeFileSync(msg, 'Fix parser\n\nCo-authored-by: Claude <noreply@anthropic.com>\n');
        const out = result('fix', ['-m', msg], dir);
        assert.equal(out.status, 0, out.stderr);
        assert.match(out.stderr, /found no automatically repairable attribution lines/);

        const applied = result('fix', ['-m', msg, '--apply'], dir);
        assert.equal(applied.status, 0, applied.stderr);
        assert.match(applied.stdout, /nothing to fix/);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('override list prints scope and oldObjectId cleanly and override remove filters by --scope', () => {
    const dir = makeRepo('clean');
    try {
        const head = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: dir, encoding: 'utf8' }).trim();
        const oldOid = '1'.repeat(40);
        const newOid = '2'.repeat(40);
        const seeded = {
            schema_version: 1,
            allow: [
                { target: 'AGENTS.md', scope: 'path', reason: 'ordinary path' },
                {
                    target: 'AGENTS.md',
                    scope: 'reviewed-instruction',
                    head,
                    transition: 'staged',
                    newObjectId: newOid,
                    newMode: '100644',
                    reason: 'reviewed change',
                },
                {
                    target: '.aimhooman.json',
                    scope: 'policy-migration',
                    head,
                    transition: 'staged',
                    oldObjectId: oldOid,
                    newObjectId: newOid,
                    newMode: '100644',
                    reason: 'approved migration',
                },
            ],
            deny: [],
        };
        writeFileSync(join(dir, '.git', 'aimhooman', 'overrides.json'), JSON.stringify(seeded));

        const listed = result('override', ['list'], dir);
        assert.equal(listed.status, 0, listed.stderr);
        assert.match(listed.stdout, /AGENTS\.md \(path\)/);
        assert.match(listed.stdout, new RegExp(`AGENTS\\.md \\(reviewed-instruction\\) @ ${head} \\[staged -> 100644:${newOid}\\]`));
        assert.match(listed.stdout, new RegExp(`\\.aimhooman\\.json \\(policy-migration\\) @ ${head} \\[staged: ${oldOid} -> 100644:${newOid}\\]`));

        const jsonListed = result('override', ['list', '--json'], dir);
        assert.equal(jsonListed.status, 0, jsonListed.stderr);
        const parsed = JSON.parse(jsonListed.stdout);
        assert.equal(parsed.schema_version, 1);
        assert.equal(parsed.allow.length, 3);

        // Removing --scope path leaves the reviewed-instruction override on the same target intact.
        const removedPath = result('override', ['remove', 'AGENTS.md', '--scope', 'path'], dir);
        assert.equal(removedPath.status, 0, removedPath.stderr);
        assert.match(removedPath.stdout, /removed override "AGENTS\.md" \(scope: path\)/);

        const missingScope = result('override', ['remove', 'AGENTS.md', '--scope', 'path'], dir);
        assert.equal(missingScope.status, 20);
        assert.match(missingScope.stderr, /no override for "AGENTS\.md" with scope "path"/);

        const remaining = JSON.parse(result('override', ['list', '--json'], dir).stdout);
        assert.deepEqual(remaining.allow.map((entry) => entry.scope), ['reviewed-instruction', 'policy-migration']);

        const removedReviewed = result('override', ['remove', 'AGENTS.md', '--scope', 'reviewed-instruction'], dir);
        assert.equal(removedReviewed.status, 0, removedReviewed.stderr);
        const afterReviewed = JSON.parse(result('override', ['list', '--json'], dir).stdout);
        assert.deepEqual(afterReviewed.allow.map((entry) => entry.scope), ['policy-migration']);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('pushcheck and refcheck handle CRLF line endings cleanly', () => {
    const dir = makeRepo('clean');
    try {
        const head = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: dir, encoding: 'utf8' }).trim();
        const zero = '0'.repeat(40);
        const refOut = result('refcheck', ['prepared'], dir, `${zero} ${head} refs/heads/main\r\n`);
        assert.equal(refOut.status, 0, refOut.stderr);

        const pushOut = result('pushcheck', [], dir, `refs/heads/main ${head} refs/heads/main ${head}\r\n`);
        assert.equal(pushOut.status, 0, pushOut.stderr);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('check --advisory-reviews delegates ambiguous-instructions and policy-config while still blocking hard failures', () => {
    const dir = mkdtempSync(join(tmpdir(), 'aim-check-advisory-'));
    try {
        execFileSync('git', ['init', '-q'], { cwd: dir });
        execFileSync('git', ['config', 'user.email', 't@t'], { cwd: dir });
        execFileSync('git', ['config', 'user.name', 't'], { cwd: dir });
        writeFileSync(join(dir, 'README.md'), 'init\n');
        execFileSync('git', ['add', 'README.md'], { cwd: dir });
        execFileSync('git', ['commit', '-q', '-m', 'init'], { cwd: dir });
        run('init', ['--profile', 'compliance'], dir);

        writeFileSync(join(dir, 'AGENTS.md'), '# Team rules\n');
        writeFileSync(join(dir, '.aimhooman.json'), '{"schema_version":1,"profile":"compliance"}\n');
        execFileSync('git', ['add', 'AGENTS.md', '.aimhooman.json'], { cwd: dir });

        // Without --advisory-reviews, compliance review findings exit 11.
        const plain = result('check', ['--staged', '--profile', 'compliance'], dir);
        assert.equal(plain.status, 11, plain.stderr);
        assert.match(plain.stderr, /generic\.agent-instructions/);
        assert.match(plain.stderr, /generic\.project-policy/);

        // With --advisory-reviews, delegated categories exit 0 while still printing findings in stderr and JSON.
        const advisory = result('check', ['--staged', '--profile', 'compliance', '--advisory-reviews'], dir);
        assert.equal(advisory.status, 0, advisory.stderr);
        assert.match(advisory.stderr, /generic\.agent-instructions/);
        assert.match(advisory.stderr, /generic\.project-policy/);

        const advisoryJson = result('check', ['--staged', '--profile', 'compliance', '--advisory-reviews', '--json'], dir);
        assert.equal(advisoryJson.status, 0, advisoryJson.stderr);
        const parsed = JSON.parse(advisoryJson.stdout);
        assert.ok(parsed.findings.some((f) => f.category === 'ambiguous-instructions'));
        assert.ok(parsed.findings.some((f) => f.category === 'policy-config'));

        // Non-delegated categories still exit 10 even with --advisory-reviews.
        mkdirSync(join(dir, '.claude'), { recursive: true });
        writeFileSync(join(dir, '.claude', 'session-1.json'), '{}\n');
        execFileSync('git', ['add', '-f', '.claude/session-1.json'], { cwd: dir });
        assert.equal(result('check', ['--staged', '--advisory-reviews'], dir).status, 10);
        execFileSync('git', ['reset', '-q', 'HEAD', '--', '.claude/session-1.json'], { cwd: dir });

        writeFileSync(join(dir, '.claude', 'settings.local.json'), '{}\n');
        execFileSync('git', ['add', '-f', '.claude/settings.local.json'], { cwd: dir });
        assert.equal(result('check', ['--staged', '--advisory-reviews'], dir).status, 10);
        execFileSync('git', ['reset', '-q', 'HEAD', '--', '.claude/settings.local.json'], { cwd: dir });

        writeFileSync(join(dir, 'app.js'), '// generated by AI\n');
        execFileSync('git', ['add', 'app.js'], { cwd: dir });
        assert.equal(result('check', ['--staged', '--profile', 'strict', '--advisory-reviews'], dir).status, 10);
        execFileSync('git', ['reset', '-q', 'HEAD', '--', 'app.js'], { cwd: dir });

        const msgFile = join(dir, 'ATTR_MSG');
        writeFileSync(msgFile, 'Fix\n\nCo-authored-by: Claude <noreply@anthropic.com>\n');
        assert.equal(result('check', ['-m', msgFile, '--profile', 'strict', '--advisory-reviews'], dir).status, 10);
        execFileSync('git', ['reset', '-q', 'HEAD', '--', '.aimhooman.json'], { cwd: dir });
        rmSync(join(dir, '.aimhooman.json'), { force: true });
        run('init', ['--profile', 'clean'], dir);
        assert.equal(result('check', ['-m', msgFile, '--profile', 'clean', '--advisory-reviews'], dir).status, 10);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('commitmsg drops findings from removed folded continuation lines and refcheck accepts symref-to-direct updates', () => {
    const dir = mkdtempSync(join(tmpdir(), 'aim-cli-folded-symref-'));
    try {
        execFileSync('git', ['init', '-q'], { cwd: dir });
        execFileSync('git', ['config', 'user.email', 't@t'], { cwd: dir });
        execFileSync('git', ['config', 'user.name', 't'], { cwd: dir });
        writeFileSync(join(dir, 'README.md'), 'init\n');
        execFileSync('git', ['add', 'README.md'], { cwd: dir });
        execFileSync('git', ['commit', '-q', '-m', 'init'], { cwd: dir });
        run('init', ['--profile', 'clean'], dir);

        const msgFile = join(dir, 'FOLDED_MSG');
        writeFileSync(msgFile, 'Fix bug\n\nCo-authored-by: Claude\n  Signed-off-by: Claude <noreply@anthropic.com>\n');
        const cleaned = result('commitmsg', [msgFile], dir);
        assert.equal(cleaned.status, 0, cleaned.stderr);
        assert.doesNotMatch(cleaned.stderr, /REVIEW/, 'stripped continuation line must not leave stale review findings');
        assert.equal(readFileSync(msgFile, 'utf8').trim(), 'Fix bug');

        // symref -> direct ref transition on a clean commit must pass refcheck rather than failing as malformed.
        const headOid = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: dir, encoding: 'utf8' }).trim();
        const refRes = spawnSync(process.execPath, [CLI, 'refcheck', 'prepared'], {
            cwd: dir,
            encoding: 'utf8',
            input: `ref:refs/heads/main ${headOid} refs/heads/alias\n`,
        });
        assert.equal(refRes.status, 0, refRes.stderr);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('precommit on clean stops instead of falsely claiming unstage on --ours merge conflict', () => {
    const dir = mkdtempSync(join(tmpdir(), 'aim-cli-merge-ours-'));
    const git = (...args) => execFileSync('git', args, { cwd: dir, encoding: 'utf8' }).trim();
    try {
        git('init', '-q');
        git('config', 'user.email', 't@t');
        git('config', 'user.name', 't');
        mkdirSync(join(dir, '.claude'), { recursive: true });
        writeFileSync(join(dir, '.claude/settings.local.json'), '{"v":0}\n');
        git('add', '-f', '.claude/settings.local.json');
        git('commit', '-q', '-m', 'base');
        const main = git('branch', '--show-current');

        git('checkout', '-q', '-b', 'side');
        writeFileSync(join(dir, '.claude/settings.local.json'), '{"v":2}\n');
        writeFileSync(join(dir, 'app.txt'), 'side\n');
        git('add', '-f', '.claude/settings.local.json', 'app.txt');
        git('commit', '-q', '-m', 'side');

        git('checkout', '-q', main);
        writeFileSync(join(dir, '.claude/settings.local.json'), '{"v":1}\n');
        git('add', '-f', '.claude/settings.local.json');
        git('commit', '-q', '-m', 'main');

        run('init', ['--profile', 'clean'], dir);
        assert.throws(() => git('merge', '--no-commit', 'side'));
        git('checkout', '--ours', '.claude/settings.local.json');
        git('add', '-f', '.claude/settings.local.json');

        const pre = result('precommit', [], dir);
        assert.equal(pre.status, 10, pre.stderr);
        assert.doesNotMatch(pre.stderr, /unstaged 1 file/);
        assert.match(pre.stderr, /cannot unstage.*matches HEAD/);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('repository commands exit 30 outside a Git repository', () => {
    const dir = mkdtempSync(join(tmpdir(), 'aim-no-repo-'));
    try {
        const msgFile = join(dir, 'MSG');
        writeFileSync(msgFile, 'hello\n');
        const oid = 'a'.repeat(40);
        const zero = '0'.repeat(40);

        for (const [cmd, args, input] of [
            ['check', ['--staged']],
            ['init', []],
            ['status', []],
            ['allow', ['README.md']],
            ['override', ['list']],
            ['review', ['AGENTS.md', '--head', 'HEAD']],
            ['policy-review', ['--head', 'HEAD', '--staged', '--old', oid, '--new', oid]],
            ['fix', ['-m', msgFile]],
            ['doctor', []],
            ['uninstall', []],
            ['precommit', []],
            ['commitmsg', [msgFile]],
            ['pushcheck', [], `refs/heads/main ${oid} refs/heads/main ${zero}\n`],
            ['refcheck', ['prepared'], `${zero} ${oid} refs/heads/main\n`],
        ]) {
            const out = result(cmd, args, dir, input);
            assert.equal(out.status, 30, `${cmd} ${args.join(' ')}: ${out.stderr}`);
            assert.match(out.stderr, /not a git repository/);
        }
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('pushcheck and refcheck reject malformed inputs and accept non-introducing updates', () => {
    const dir = makeRepo('clean');
    try {
        const head = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: dir, encoding: 'utf8' }).trim();
        const zero = '0'.repeat(40);

        assert.equal(result('pushcheck', [], dir, 'malformed-line\n').status, 30);
        assert.equal(result('pushcheck', [], dir, `refs/heads/main not-an-oid refs/heads/main ${zero}\n`).status, 30);
        assert.equal(result('pushcheck', [], dir, `refs/heads/main ${zero} refs/heads/main ${head}\n`).status, 0);

        assert.equal(result('refcheck', ['bogus'], dir).status, 20);
        assert.equal(result('refcheck', ['preparing'], dir).status, 0);
        assert.equal(result('refcheck', ['committed'], dir).status, 0);
        assert.equal(result('refcheck', ['aborted'], dir).status, 0);
        assert.equal(result('refcheck', ['prepared'], dir, 'malformed-line\n').status, 30);
        assert.equal(result('refcheck', ['prepared'], dir, `bad-oid ${head} refs/heads/main\n`).status, 30);
        assert.equal(result('refcheck', ['prepared'], dir, `${head} ${zero} refs/heads/main\n`).status, 0);
        assert.equal(result('refcheck', ['prepared'], dir, `${zero} ${head} HEAD\n`).status, 0);
        assert.equal(result('refcheck', ['prepared'], dir, `${zero} ${head} refs/tags/v1\n`).status, 0);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('review, policy-review, override, explain, init, check, and fix validate arguments and error paths', () => {
    const dir = makeRepo('strict');
    try {
        const head = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: dir, encoding: 'utf8' }).trim();
        const fakeOid = '1'.repeat(40);

        // init flag guards
        assert.equal(result('init', ['--global'], dir).status, 20);
        assert.equal(result('init', ['--yes'], dir).status, 20);

        // check argument & missing file guards
        assert.equal(result('check', ['-m', join(dir, 'NO_SUCH_FILE'), '--commit', 'HEAD'], dir).status, 20);
        assert.equal(result('check', ['-m', join(dir, 'NO_SUCH_FILE')], dir).status, 30);

        // explain unknown and known rule
        assert.equal(result('explain', ['no.such.rule'], dir).status, 20);
        const explained = result('explain', ['generic.agent-instructions'], dir);
        assert.equal(explained.status, 0, explained.stderr);
        assert.match(explained.stdout, /Rule:\s+generic\.agent-instructions/);

        // override / allow validation and reset variants
        assert.equal(result('override', [], dir).status, 20);
        assert.equal(result('override', ['bogus'], dir).status, 20);
        assert.equal(result('override', ['remove', 'nonexistent.txt'], dir).status, 20);
        assert.equal(result('allow', [''], dir).status, 20);
        assert.equal(result('allow', ['no.such.rule', '--scope', 'rule'], dir).status, 20);
        assert.equal(result('allow', ['../escape.txt'], dir).status, 20);
        assert.equal(result('allow', ['docs/note.md'], dir).status, 0);
        assert.equal(result('deny', ['docs/bad.md'], dir).status, 0);
        assert.equal(result('override', ['reset', '--allow'], dir).status, 0);
        assert.equal(result('override', ['reset', '--deny'], dir).status, 0);
        assert.equal(result('override', ['reset', '--all'], dir).status, 0);

        // review validation & deletion tombstone
        assert.equal(result('review', ['AGENTS.md'], dir).status, 20);
        assert.equal(result('review', ['', '--head', 'HEAD'], dir).status, 20);
        assert.equal(result('review', ['README.md', '--head', 'HEAD'], dir).status, 20);
        assert.equal(result('review', ['AGENTS.md', '--head', 'HEAD'], dir).status, 20);

        writeFileSync(join(dir, 'AGENTS.md'), '# Rules\n');
        execFileSync('git', ['add', 'AGENTS.md'], { cwd: dir });
        assert.equal(result('review', ['AGENTS.md', '--head', head], dir).status, 0);
        execFileSync('git', ['commit', '-q', '-m', 'add agents'], { cwd: dir });
        execFileSync('git', ['rm', '-q', 'AGENTS.md'], { cwd: dir });
        const delReview = result('review', ['AGENTS.md', '--head', 'HEAD'], dir);
        assert.equal(delReview.status, 0, delReview.stderr);
        assert.match(delReview.stdout, /deletion, staged/);
        execFileSync('git', ['reset', '-q', '--hard', 'HEAD'], { cwd: dir });

        // policy-review validation branches
        assert.equal(result('policy-review', ['--staged', '--old', fakeOid, '--new', fakeOid], dir).status, 20);
        assert.equal(result('policy-review', ['--head', 'HEAD', '--old', fakeOid, '--new', fakeOid], dir).status, 20);
        assert.equal(result('policy-review', ['--head', 'HEAD', '--staged', '--old', 'not-sha', '--new', 'missing'], dir).status, 20);
        assert.equal(result('policy-review', ['--head', 'HEAD', '--staged', '--old', fakeOid, '--new', 'missing'], dir).status, 20);

        // Commit a strict .aimhooman.json so we can verify --new mismatch and strict-to-strict rejection.
        writeFileSync(join(dir, '.aimhooman.json'), '{"schema_version":1,"profile":"strict"}\n');
        execFileSync('git', ['add', '.aimhooman.json'], { cwd: dir });
        assert.equal(result('review', ['.aimhooman.json', '--head', 'HEAD'], dir).status, 0);
        execFileSync('git', ['commit', '-q', '-m', 'strict policy'], { cwd: dir });
        const policyOid = execFileSync('git', ['rev-parse', 'HEAD:.aimhooman.json'], { cwd: dir, encoding: 'utf8' }).trim();
        assert.equal(result('policy-review', ['--head', 'HEAD', '--staged', '--old', policyOid, '--new', fakeOid], dir).status, 20);
        assert.equal(result('policy-review', ['--head', 'HEAD', '--staged', '--old', policyOid, '--new', policyOid], dir).status, 20);

        // fix argument & profile guards
        assert.equal(result('fix', [], dir).status, 20);
        assert.equal(result('fix', ['-m', join(dir, 'MISSING_MSG')], dir).status, 30);
        const cleanMsg = join(dir, 'CLEAN_MSG');
        writeFileSync(cleanMsg, 'Plain human commit\n');
        assert.equal(result('fix', ['-m', cleanMsg], dir).status, 0);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('doctor reports unborn HEAD, corrupt policy, missing excludes, and override conflicts', () => {
    const dir = mkdtempSync(join(tmpdir(), 'aim-doctor-edges-'));
    try {
        execFileSync('git', ['init', '-q'], { cwd: dir });
        execFileSync('git', ['config', 'user.email', 't@t'], { cwd: dir });
        execFileSync('git', ['config', 'user.name', 't'], { cwd: dir });

        // Unborn HEAD, no excludes, no hooks yet.
        const unborn = result('doctor', [], dir);
        assert.equal(unborn.status, 20);
        assert.match(unborn.stdout, /HEAD=unborn/);
        assert.match(unborn.stdout, /managed excludes missing/);
        assert.match(unborn.stdout, /hooks incomplete/);

        // Initialize, then seed allow/deny conflict and corrupt .aimhooman.json.
        assert.equal(result('init', ['--profile', 'clean'], dir).status, 0);
        writeFileSync(join(dir, '.git', 'aimhooman', 'overrides.json'), JSON.stringify({
            schema_version: 1,
            allow: [{ target: 'docs/x.md', scope: 'path', reason: 'a' }],
            deny: [{ target: 'docs/x.md', scope: 'path', reason: 'd' }],
        }));
        writeFileSync(join(dir, '.aimhooman.json'), '{not-json\n');
        const conflicted = result('doctor', [], dir);
        assert.equal(conflicted.status, 20);
        assert.match(conflicted.stdout, /x project policy:/);
        assert.match(conflicted.stdout, /allow\/deny conflict "docs\/x\.md"/);

        // Duplicate entry inside allow list.
        rmSync(join(dir, '.aimhooman.json'), { force: true });
        writeFileSync(join(dir, '.git', 'aimhooman', 'overrides.json'), JSON.stringify({
            schema_version: 1,
            allow: [
                { target: 'docs/dup.md', scope: 'path', reason: 'first' },
                { target: 'docs/dup.md', scope: 'path', reason: 'second' },
            ],
            deny: [],
        }));
        const dup = result('doctor', [], dir);
        assert.equal(dup.status, 20);
        assert.match(dup.stdout, /duplicate "docs\/dup\.md"/);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});
