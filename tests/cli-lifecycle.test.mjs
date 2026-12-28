import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
    chmodSync,
    existsSync,
    mkdirSync,
    mkdtempSync,
    readdirSync,
    readFileSync,
    rmSync,
    statSync,
    symlinkSync,
    writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { inspectExclude, managedPatterns, patternsForRules } from '../src/exclude.mjs';
import { loadRules } from '../src/rules.mjs';

const CLI = fileURLToPath(new URL('../bin/aimhooman.mjs', import.meta.url));
const ATTRIBUTION = 'Fix the parser\n\nCo-authored-by: Claude <noreply@anthropic.com>\n';

function createRepo(profile = null) {
    const root = mkdtempSync(join(tmpdir(), 'aim-lifecycle-repo-'));
    const home = mkdtempSync(join(tmpdir(), 'aim-lifecycle-home-'));
    const env = {
        ...process.env,
        HOME: home,
        XDG_CONFIG_HOME: join(home, '.config'),
        GIT_CONFIG_NOSYSTEM: '1',
        GIT_TERMINAL_PROMPT: '0',
    };
    const repo = { root, home, env };
    git(repo, ['init', '-q']);
    git(repo, ['config', 'user.email', 'test@example.invalid']);
    git(repo, ['config', 'user.name', 'Test User']);
    writeFileSync(join(root, 'README.md'), 'fixture\n');
    git(repo, ['add', 'README.md']);
    git(repo, ['commit', '--no-verify', '-q', '-m', 'Initial fixture']);
    if (profile) {
        const initialized = run(repo, ['init', '--profile', profile]);
        assert.equal(initialized.status, 0, initialized.stderr);
    }
    return repo;
}

function cleanup(...repos) {
    for (const repo of repos) {
        if (!repo) continue;
        rmSync(repo.root, { recursive: true, force: true });
        rmSync(repo.home, { recursive: true, force: true });
    }
}

function git(repo, args, options = {}) {
    return execFileSync('git', args, {
        cwd: repo.root,
        env: repo.env,
        encoding: 'utf8',
        stdio: options.stdio,
    }).trim();
}

function run(repo, args, options = {}) {
    return spawnSync(process.execPath, [CLI, ...args], {
        cwd: repo.root,
        env: repo.env,
        encoding: 'utf8',
        input: options.input,
    });
}

function gitPath(repo, name) {
    return git(repo, ['rev-parse', '--path-format=absolute', '--git-path', name]);
}

function stateDir(repo) {
    return gitPath(repo, 'aimhooman');
}

function writePolicy(repo, profile) {
    writeFileSync(
        join(repo.root, '.aimhooman.json'),
        JSON.stringify({ schema_version: 1, profile }) + '\n',
    );
}

function jsonOutput(result) {
    assert.ok(result.stdout, result.stderr);
    return JSON.parse(result.stdout);
}

test('main commands reject unknown options before doing work', async (t) => {
    const repo = createRepo('clean');
    const message = join(repo.root, 'COMMIT_MESSAGE');
    writeFileSync(message, 'Normal message\n');
    try {
        const cases = [
            ['check', '--unknown'],
            ['audit', '--unknown'],
            ['scan', '--unknown'],
            ['precommit', '--unknown'],
            ['commitmsg', message, '--unknown'],
            ['init', '--unknown'],
            ['status', '--unknown'],
            ['explain', 'claude.session-state', '--unknown'],
            ['allow', 'README.md', '--unknown'],
            ['deny', 'README.md', '--unknown'],
            ['override', 'list', '--unknown'],
            ['review', 'AGENTS.md', '--head', 'HEAD', '--unknown'],
            ['policy-review', '--unknown'],
            ['fix', '--message', message, '--unknown'],
            ['doctor', '--unknown'],
            ['uninstall', '--unknown'],
            ['version', '--unknown'],
        ];
        for (const args of cases) {
            await t.test(args[0], () => {
                const result = run(repo, args);
                assert.equal(result.status, 20, `${args.join(' ')}\n${result.stderr}`);
                assert.match(result.stderr, /unknown option/);
            });
        }

        const unknownCommand = run(repo, ['does-not-exist']);
        assert.equal(unknownCommand.status, 20);
        assert.match(unknownCommand.stderr, /unknown command/);
    } finally {
        cleanup(repo);
    }
});

test('repeatable-looking singleton flags and conflicting modes are rejected', async (t) => {
    const repo = createRepo('clean');
    const message = join(repo.root, 'COMMIT_MESSAGE');
    writeFileSync(message, 'Normal message\n');
    try {
        const repeated = [
            ['check', '--json', '--json'],
            ['check', '--profile', 'clean', '--profile', 'strict'],
            ['init', '--profile', 'clean', '--profile', 'strict'],
            ['allow', 'README.md', '--reason', 'one', '--reason', 'two'],
            ['deny', 'README.md', '--reason', 'one', '--reason', 'two'],
            ['override', 'list', '--json', '--json'],
            ['review', 'AGENTS.md', '--head', 'HEAD', '--head', 'HEAD'],
            ['policy-review', '--head', 'HEAD', '--head', 'HEAD'],
            ['fix', '--message', message, '--message', message],
            ['uninstall', '--purge-state', '--purge-state'],
        ];
        for (const args of repeated) {
            await t.test(`repeated: ${args[0]} ${args[1]}`, () => {
                const result = run(repo, args);
                assert.equal(result.status, 20, `${args.join(' ')}\n${result.stderr}`);
                assert.match(result.stderr, /may only be used once/);
            });
        }

        const conflicts = [
            ['check', '--staged', '--tracked'],
            ['audit', '--staged'],
            ['scan', '--commit', 'HEAD'],
            ['init', '--global', '--profile', 'clean'],
            ['init', '--global', '--gitignore'],
            ['override', 'reset', '--allow', '--deny'],
            ['policy-review', '--staged', '--transition', 'HEAD'],
            ['uninstall', '--global', '--purge-state'],
        ];
        for (const args of conflicts) {
            await t.test(`conflict: ${args[0]} ${args[1]}`, () => {
                const result = run(repo, args);
                assert.equal(result.status, 20, `${args.join(' ')}\n${result.stderr}`);
                assert.match(result.stderr, /options conflict/);
            });
        }
    } finally {
        cleanup(repo);
    }
});

test('init output names the local ignore note and the undo command', () => {
    // The summary used to stop at state/excludes/hooks, leaving
    // both the new ignore behavior and the way back out unspoken.
    const repo = createRepo();
    try {
        const initialized = run(repo, ['init', '--profile', 'clean']);
        assert.equal(initialized.status, 0, initialized.stderr);
        assert.match(initialized.stdout, /initialised \(profile: clean\)/);
        assert.match(initialized.stdout, /excludes:\s+/);
        assert.match(initialized.stdout, /note:\s+known AI artifacts are now ignored locally; see them with 'git status --ignored'/);
        assert.match(initialized.stdout, /undo:\s+aimhooman uninstall/);
    } finally {
        cleanup(repo);
    }
});

test('init --gitignore writes the managed block into .gitignore and .git/info/exclude', () => {
    const repo = createRepo();
    try {
        const gitignore = join(repo.root, '.gitignore');
        writeFileSync(gitignore, 'node_modules/\n');
        const initialized = run(repo, ['init', '--gitignore']);
        assert.equal(initialized.status, 0, initialized.stderr);
        assert.match(initialized.stdout, /wrote AI-artifact ignores to \.gitignore — commit it to share them with every clone/);
        assert.match(initialized.stdout, /case-sensitive/);

        // Both files carry the same catalog-derived block; the user's own
        // .gitignore lines are left alone beside it.
        const patterns = patternsForRules(loadRules());
        assert.deepEqual(inspectExclude(gitignore, patterns), { installed: true, current: true, missing: [] });
        assert.deepEqual(inspectExclude(gitPath(repo, 'info/exclude'), patterns), { installed: true, current: true, missing: [] });
        // The `!` re-includes stay in the block but never become pathspecs.
        assert.deepEqual(managedPatterns(gitignore), patterns.filter((pattern) => !pattern.startsWith('!')));
        assert.match(readFileSync(gitignore, 'utf8'), /^node_modules\/$/m);

        // The file predates us, so the record says we did not create it.
        const config = JSON.parse(readFileSync(join(stateDir(repo), 'config.json'), 'utf8'));
        assert.deepEqual(config.gitignore, { enabled: true, created: false });
    } finally {
        cleanup(repo);
    }
});

test('init --gitignore records created when it introduces the .gitignore', () => {
    const repo = createRepo();
    try {
        assert.equal(existsSync(join(repo.root, '.gitignore')), false);
        const initialized = run(repo, ['init', '--gitignore']);
        assert.equal(initialized.status, 0, initialized.stderr);
        const config = JSON.parse(readFileSync(join(stateDir(repo), 'config.json'), 'utf8'));
        assert.deepEqual(config.gitignore, { enabled: true, created: true });
    } finally {
        cleanup(repo);
    }
});

test('re-init refreshes the .gitignore block idempotently and a plain re-init keeps it', () => {
    const repo = createRepo();
    const gitignore = join(repo.root, '.gitignore');
    const config = () => JSON.parse(readFileSync(join(stateDir(repo), 'config.json'), 'utf8'));
    try {
        const initialized = run(repo, ['init', '--gitignore']);
        assert.equal(initialized.status, 0, initialized.stderr);
        const first = readFileSync(gitignore, 'utf8');

        const again = run(repo, ['init', '--gitignore']);
        assert.equal(again.status, 0, again.stderr);
        assert.equal(readFileSync(gitignore, 'utf8'), first);

        // User lines around the block survive a refresh; the block is written
        // once, in canonical form (user lines above, block last).
        writeFileSync(gitignore, `top-line/\n${first}bottom-line/\n`);
        const refreshed = run(repo, ['init', '--gitignore']);
        assert.equal(refreshed.status, 0, refreshed.stderr);
        const after = readFileSync(gitignore, 'utf8');
        assert.match(after, /^top-line\/$/m);
        assert.match(after, /^bottom-line\/$/m);
        assert.equal(after.match(/>>> aimhooman managed excludes/g).length, 1);
        assert.deepEqual(config().gitignore, { enabled: true, created: true });

        // A plain re-init refreshes per the stored record; it must not drop the
        // block a teammate may already have committed.
        const plain = run(repo, ['init']);
        assert.equal(plain.status, 0, plain.stderr);
        assert.equal(readFileSync(gitignore, 'utf8'), after);
        assert.deepEqual(config().gitignore, { enabled: true, created: true });
    } finally {
        cleanup(repo);
    }
});

test('a failed init --gitignore restores or removes the .gitignore it touched', () => {
    // The failure injection mirrors the exclude rollback tests: malformed
    // managed markers in .git/info/exclude throw on the core exclude write,
    // which runs after the .gitignore block was written.
    const createdRepo = createRepo();
    const existingRepo = createRepo();
    try {
        for (const [repo, prior] of [[createdRepo, null], [existingRepo, 'user-pattern/\n']]) {
            const gitignore = join(repo.root, '.gitignore');
            const exclude = gitPath(repo, 'info/exclude');
            if (prior !== null) writeFileSync(gitignore, prior);
            mkdirSync(dirname(exclude), { recursive: true });
            writeFileSync(exclude, '# >>> aimhooman managed excludes (do not edit by hand)\nmissing end marker\n');

            const failed = run(repo, ['init', '--gitignore']);
            assert.equal(failed.status, 30, failed.stderr);
            assert.match(failed.stderr, /prior files were restored/);
            assert.match(failed.stderr, /markers are malformed/);
            if (prior === null) {
                assert.equal(existsSync(gitignore), false, 'the .gitignore aimhooman created must be removed');
            } else {
                assert.equal(readFileSync(gitignore, 'utf8'), prior);
            }
            assert.match(readFileSync(exclude, 'utf8'), /missing end marker/);
            assert.equal(existsSync(join(stateDir(repo), 'config.json')), false);
        }
    } finally {
        cleanup(createdRepo, existingRepo);
    }
});

test('uninstall strips the .gitignore block and deletes the file only when aimhooman created it', () => {
    const created = createRepo();
    const appended = createRepo();
    const existing = createRepo();
    const plain = createRepo('clean');
    try {
        // created=true and the file only ever held our block: it goes with it.
        let initialized = run(created, ['init', '--gitignore']);
        assert.equal(initialized.status, 0, initialized.stderr);
        let uninstalled = run(created, ['uninstall']);
        assert.equal(uninstalled.status, 0, uninstalled.stdout + uninstalled.stderr);
        assert.equal(existsSync(join(created.root, '.gitignore')), false);

        // created=true, but the user added a line after install: the file stays.
        initialized = run(appended, ['init', '--gitignore']);
        assert.equal(initialized.status, 0, initialized.stderr);
        const appendedGitignore = join(appended.root, '.gitignore');
        writeFileSync(appendedGitignore, readFileSync(appendedGitignore, 'utf8') + 'their-own/\n');
        uninstalled = run(appended, ['uninstall']);
        assert.equal(uninstalled.status, 0, uninstalled.stdout + uninstalled.stderr);
        assert.equal(readFileSync(appendedGitignore, 'utf8'), 'their-own/\n');

        // created=false: a user-authored file keeps every line but the block.
        const gitignore = join(existing.root, '.gitignore');
        writeFileSync(gitignore, 'node_modules/\n');
        initialized = run(existing, ['init', '--gitignore']);
        assert.equal(initialized.status, 0, initialized.stderr);
        uninstalled = run(existing, ['uninstall']);
        assert.equal(uninstalled.status, 0, uninstalled.stdout + uninstalled.stderr);
        assert.equal(readFileSync(gitignore, 'utf8'), 'node_modules/\n');

        // No opt-in recorded: uninstall leaves the worktree .gitignore alone.
        writeFileSync(join(plain.root, '.gitignore'), 'user-only/\n');
        uninstalled = run(plain, ['uninstall']);
        assert.equal(uninstalled.status, 0, uninstalled.stdout + uninstalled.stderr);
        assert.equal(readFileSync(join(plain.root, '.gitignore'), 'utf8'), 'user-only/\n');
    } finally {
        cleanup(created, appended, existing, plain);
    }
});

test('status reports the .gitignore block state when the opt-in is recorded', () => {
    const repo = createRepo();
    try {
        let status = run(repo, ['status']);
        assert.equal(status.status, 0, status.stderr);
        assert.doesNotMatch(status.stdout, /^gitignore:/m);

        const initialized = run(repo, ['init', '--gitignore']);
        assert.equal(initialized.status, 0, initialized.stderr);
        status = run(repo, ['status']);
        assert.equal(status.status, 0, status.stderr);
        assert.match(status.stdout, /gitignore:\s+current/);

        // Drop one pattern from the block by hand: reported out of date.
        const gitignore = join(repo.root, '.gitignore');
        const patterns = patternsForRules(loadRules());
        writeFileSync(gitignore, readFileSync(gitignore, 'utf8').replace(`${patterns[0]}\n`, ''));
        status = run(repo, ['status']);
        assert.equal(status.status, 0, status.stderr);
        assert.match(status.stdout, /gitignore:\s+out of date \(run: aimhooman init\)/);
    } finally {
        cleanup(repo);
    }
});

test('a misspelled global uninstall flag leaves repository enforcement intact', () => {
    const repo = createRepo('strict');
    try {
        const hooks = gitPath(repo, 'hooks');
        const before = {
            precommit: readFileSync(join(hooks, 'pre-commit')),
            premerge: readFileSync(join(hooks, 'pre-merge-commit')),
            commitmsg: readFileSync(join(hooks, 'commit-msg')),
            config: readFileSync(join(stateDir(repo), 'config.json')),
            exclude: readFileSync(gitPath(repo, 'info/exclude')),
        };

        const result = run(repo, ['uninstall', '--gloabl']);
        assert.equal(result.status, 20, result.stderr);
        assert.match(result.stderr, /unknown option "--gloabl"/);
        assert.deepEqual(readFileSync(join(hooks, 'pre-commit')), before.precommit);
        assert.deepEqual(readFileSync(join(hooks, 'pre-merge-commit')), before.premerge);
        assert.deepEqual(readFileSync(join(hooks, 'commit-msg')), before.commitmsg);
        assert.deepEqual(readFileSync(join(stateDir(repo), 'config.json')), before.config);
        assert.deepEqual(readFileSync(gitPath(repo, 'info/exclude')), before.exclude);

        const status = run(repo, ['status']);
        assert.equal(status.status, 0, status.stderr);
        assert.match(status.stdout, /hooks:\s+commit-msg, pre-commit, pre-merge-commit, pre-push, reference-transaction/);
    } finally {
        cleanup(repo);
    }
});

test('uninstall --purge-state removes the shared state directory; plain uninstall keeps it', () => {
    const repo = createRepo('strict');
    try {
        // init created the shared state directory under the common git dir.
        assert.equal(existsSync(stateDir(repo)), true);

        // Plain uninstall keeps the state directory for local policy continuity.
        const keep = run(repo, ['uninstall']);
        assert.equal(keep.status, 0, keep.stderr);
        assert.match(keep.stdout, /state kept/);
        assert.equal(existsSync(stateDir(repo)), true);

        // Reinstall, then purge: the shared state directory itself is gone.
        const reinstalled = run(repo, ['init', '--profile', 'strict']);
        assert.equal(reinstalled.status, 0, reinstalled.stderr);
        assert.equal(existsSync(stateDir(repo)), true);

        const purge = run(repo, ['uninstall', '--purge-state']);
        assert.equal(purge.status, 0, purge.stderr);
        assert.match(purge.stdout, /state purged/);
        assert.equal(existsSync(stateDir(repo)), false);
    } finally {
        cleanup(repo);
    }
});

test('a damaged exclude marker cannot swallow the uninstall report', {
    skip: process.platform === 'win32' || process.getuid?.() === 0,
}, () => {
    // uninstall does the irreversible work first — remove the dispatchers,
    // restore any chained originals — then clears the managed excludes, and only
    // then reports. Removing one of the two markers by hand made that clear
    // throw, and the throw unwound past the whole report, including the check
    // that exists because a surviving dispatcher printed under "uninstalled"
    // reads as done. A read-only hooks directory keeps every dispatcher alive,
    // so the user must be told they are still guarded.
    const repo = createRepo('clean');
    const hooks = gitPath(repo, 'hooks');
    try {
        const exclude = gitPath(repo, 'info/exclude');
        writeFileSync(exclude, readFileSync(exclude, 'utf8')
            .split('\n')
            .filter((line) => !line.startsWith('# >>> aimhooman managed excludes'))
            .join('\n'));
        chmodSync(hooks, 0o500);

        const uninstalled = run(repo, ['uninstall']);
        assert.equal(uninstalled.status, 30, uninstalled.stdout + uninstalled.stderr);
        assert.match(uninstalled.stderr, /NOT uninstalled; leaving dispatchers in place/);
        assert.match(uninstalled.stderr, /reference-transaction/);
        assert.match(uninstalled.stderr, /These still guard every commit/);
        // The excludes failure is reported beside the removal report, not instead
        // of it, and it still names what went wrong.
        assert.match(uninstalled.stderr, /exclude block left in/);
        assert.match(uninstalled.stderr, /markers are malformed/);
    } finally {
        chmodSync(hooks, 0o700);
        cleanup(repo);
    }
});

test('a non-regular exclude file still fails the uninstall loudly', {
    skip: process.platform === 'win32',
}, () => {
    // The excludes read is the enforcement point for the symlink guard. Catching
    // its throw must surface the message, never swallow it into a silent exit 0.
    const repo = createRepo('clean');
    try {
        const exclude = gitPath(repo, 'info/exclude');
        const elsewhere = join(repo.root, 'exclude-elsewhere');
        writeFileSync(elsewhere, '');
        rmSync(exclude);
        symlinkSync(elsewhere, exclude);

        const uninstalled = run(repo, ['uninstall']);
        assert.equal(uninstalled.status, 30, uninstalled.stdout + uninstalled.stderr);
        assert.match(uninstalled.stderr, /must be a regular file/);
    } finally {
        cleanup(repo);
    }
});

test('an override that no path can match is not reported as recorded', () => {
    const repo = createRepo('clean');
    try {
        for (const command of ['allow', 'deny']) {
            for (const path of [join(repo.root, 'AGENTS.md'), '../AGENTS.md', 'docs/../AGENTS.md']) {
                const result = run(repo, [command, path]);
                assert.equal(result.status, 20, `${command} ${path}: ${result.stdout}`);
                assert.match(result.stderr, /named from the root of the repository/);
            }
        }
        const overrides = jsonOutput(run(repo, ['override', 'list', '--json']));
        assert.deepEqual([overrides.allow, overrides.deny], [[], []]);
    } finally {
        cleanup(repo);
    }
});

test('override list, replacement, removal, reset, and path normalization are stable', () => {
    const repo = createRepo('clean');
    try {
        let result = run(repo, ['allow', './nested/AGENTS.md', '--reason', 'team file']);
        assert.equal(result.status, 0, result.stderr);
        result = run(repo, ['override', 'list', '--json']);
        let overrides = jsonOutput(result);
        assert.equal(overrides.schema_version, 1);
        assert.deepEqual(overrides.allow.map((entry) => entry.target), ['nested/AGENTS.md']);
        assert.deepEqual(overrides.deny, []);

        result = run(repo, ['deny', './nested/AGENTS.md', '--reason', 'local file']);
        assert.equal(result.status, 0, result.stderr);
        overrides = jsonOutput(run(repo, ['override', 'list', '--json']));
        assert.deepEqual(overrides.allow, []);
        assert.deepEqual(overrides.deny.map((entry) => entry.target), ['nested/AGENTS.md']);

        result = run(repo, ['allow', 'attribution.claude-coauthor']);
        assert.equal(result.status, 0, result.stderr);
        result = run(repo, ['override', 'remove', './nested/AGENTS.md']);
        assert.equal(result.status, 0, result.stderr);
        overrides = jsonOutput(run(repo, ['override', 'list', '--json']));
        assert.deepEqual(overrides.allow.map((entry) => entry.target), ['attribution.claude-coauthor']);
        assert.deepEqual(overrides.deny, []);

        result = run(repo, ['deny', 'README.md']);
        assert.equal(result.status, 0, result.stderr);
        result = run(repo, ['override', 'reset', '--allow']);
        assert.equal(result.status, 0, result.stderr);
        overrides = jsonOutput(run(repo, ['override', 'list', '--json']));
        assert.deepEqual(overrides.allow, []);
        assert.deepEqual(overrides.deny.map((entry) => entry.target), ['README.md']);

        result = run(repo, ['override', 'reset']);
        assert.equal(result.status, 0, result.stderr);
        overrides = jsonOutput(run(repo, ['override', 'list', '--json']));
        assert.deepEqual(overrides.allow, []);
        assert.deepEqual(overrides.deny, []);

        result = run(repo, ['override', 'remove', 'missing']);
        assert.equal(result.status, 20);
        assert.match(result.stderr, /no override/);
    } finally {
        cleanup(repo);
    }
});

test('legacy override scopes are inferred and doctor compares effective scope', () => {
    const repo = createRepo('clean');
    const file = join(stateDir(repo), 'overrides.json');
    try {
        writeFileSync(file, JSON.stringify({
            allow: [{ target: 'generic.agent-instructions' }],
            deny: [],
        }));
        const replaced = run(repo, ['deny', 'generic.agent-instructions']);
        assert.equal(replaced.status, 0, replaced.stderr);
        let overrides = jsonOutput(run(repo, ['override', 'list', '--json']));
        assert.deepEqual(overrides.allow, []);
        assert.equal(overrides.deny.length, 1);
        assert.equal(overrides.deny[0].scope, 'rule');

        writeFileSync(file, JSON.stringify({
            schema_version: 1,
            allow: [{ target: 'generic.agent-instructions', scope: 'rule' }],
            deny: [{ target: 'generic.agent-instructions', scope: 'path' }],
        }));
        const distinct = run(repo, ['doctor']);
        assert.equal(distinct.status, 0, distinct.stdout + distinct.stderr);

        writeFileSync(file, JSON.stringify({
            allow: [{ target: 'generic.agent-instructions' }],
            deny: [{ target: 'generic.agent-instructions', scope: 'rule' }],
        }));
        const conflict = run(repo, ['doctor']);
        assert.equal(conflict.status, 20, conflict.stdout + conflict.stderr);
        assert.match(conflict.stdout, /allow\/deny conflict "generic\.agent-instructions"/);
    } finally {
        cleanup(repo);
    }
});

test('instruction review acknowledgments are bound to both path and current HEAD', () => {
    const repo = createRepo('strict');
    try {
        writeFileSync(join(repo.root, 'AGENTS.md'), '# Shared instructions\n');
        git(repo, ['add', 'AGENTS.md']);
        const reviewed = run(repo, ['review', './AGENTS.md', '--head', 'HEAD', '--reason', 'maintainer review']);
        assert.equal(reviewed.status, 0, reviewed.stderr);

        let checked = run(repo, ['check', '--staged', '--json']);
        assert.equal(checked.status, 0, checked.stderr);
        assert.deepEqual(jsonOutput(checked).findings, []);

        mkdirSync(join(repo.root, 'nested'));
        writeFileSync(join(repo.root, 'nested/AGENTS.md'), '# Different instructions\n');
        git(repo, ['add', 'nested/AGENTS.md']);
        checked = run(repo, ['check', '--staged', '--json']);
        assert.equal(checked.status, 10, checked.stderr);
        assert.deepEqual(
            jsonOutput(checked).findings.map((finding) => finding.path),
            ['nested/AGENTS.md'],
        );

        git(repo, ['reset', '-q']);
        writeFileSync(join(repo.root, 'next.txt'), 'advance HEAD\n');
        git(repo, ['add', 'next.txt']);
        git(repo, ['commit', '--no-verify', '-q', '-m', 'Advance fixture']);
        git(repo, ['add', 'AGENTS.md']);
        checked = run(repo, ['check', '--staged', '--json']);
        assert.equal(checked.status, 10, checked.stderr);
        assert.deepEqual(
            jsonOutput(checked).findings.map((finding) => finding.path),
            ['AGENTS.md'],
        );
    } finally {
        cleanup(repo);
    }
});

test('review of the first commit of a branch names the empty history through HEAD and nothing else', () => {
    const repo = createRepo('strict');
    try {
        const initial = git(repo, ['rev-parse', 'HEAD']);
        const trunk = git(repo, ['symbolic-ref', '--short', 'HEAD']);
        git(repo, ['checkout', '-q', '--orphan', 'fresh']);
        git(repo, ['rm', '-q', '-rf', '--cached', '.']);
        writeFileSync(join(repo.root, 'AGENTS.md'), '# Shared instructions\n');
        git(repo, ['add', 'AGENTS.md']);
        const stagedOid = git(repo, ['rev-parse', ':AGENTS.md']);
        // HEAD names no commit on this branch, and only the review of the staged change can name it.
        for (const args of [
            ['review', 'AGENTS.md', '--head', 'fresh'],
            ['review', 'AGENTS.md', '--head', 'HEAD', '--commit', initial],
        ]) {
            const refused = run(repo, args);
            assert.equal(refused.status, 20, `${args.join(' ')}\n${refused.stderr}`);
            assert.match(refused.stderr, /does not resolve to a commit/);
        }
        const reviewed = run(repo, ['review', 'AGENTS.md', '--head', 'HEAD', '--reason', 'first commit']);
        assert.equal(reviewed.status, 0, reviewed.stderr);
        const recorded = jsonOutput(run(repo, ['override', 'list', '--json'])).allow
            .find((entry) => entry.target === 'AGENTS.md');
        assert.equal(recorded.head, '0'.repeat(initial.length));
        assert.equal(recorded.transition, 'staged');
        assert.equal(recorded.newObjectId, stagedOid);
        // Nothing staged for the path, and a branch with a commit names that commit, as before.
        git(repo, ['rm', '-q', '--cached', 'AGENTS.md']);
        const missing = run(repo, ['review', 'AGENTS.md', '--head', 'HEAD']);
        assert.equal(missing.status, 20, missing.stderr);
        assert.match(missing.stderr, /missing from the selected Git snapshot/);
        git(repo, ['checkout', '-q', '-f', trunk]);
        git(repo, ['add', 'AGENTS.md']);
        const onMain = run(repo, ['review', 'AGENTS.md', '--head', 'HEAD']);
        assert.equal(onMain.status, 0, onMain.stderr);
        assert.ok(jsonOutput(run(repo, ['override', 'list', '--json'])).allow.some((entry) => entry.head === initial));
    } finally {
        cleanup(repo);
    }
});

test('instruction review binds the exact staged blob and rejects absent, changed, copied, and conflicted targets', () => {
    const repo = createRepo('strict');
    try {
        let reviewed = run(repo, ['review', 'AGENTS.md', '--head', 'HEAD']);
        assert.equal(reviewed.status, 20, reviewed.stderr);
        assert.match(reviewed.stderr, /missing from the selected Git snapshot/);

        const original = '# Shared instructions\n';
        writeFileSync(join(repo.root, 'AGENTS.md'), original);
        git(repo, ['add', 'AGENTS.md']);
        const stagedOid = git(repo, ['rev-parse', ':AGENTS.md']);
        reviewed = run(repo, ['review', 'AGENTS.md', '--head', 'HEAD']);
        assert.equal(reviewed.status, 0, reviewed.stderr);
        const overrides = jsonOutput(run(repo, ['override', 'list', '--json']));
        assert.ok(overrides.allow.some((entry) => (
            entry.target === 'AGENTS.md' && entry.newObjectId === stagedOid
        )));

        // An unstaged worktree edit does not change the immutable staged blob.
        writeFileSync(join(repo.root, 'AGENTS.md'), '# Worktree-only edit\n');
        let checked = run(repo, ['check', '--staged', '--json']);
        assert.equal(checked.status, 0, checked.stderr);

        // Staging the edit changes the blob and invalidates the acknowledgment.
        git(repo, ['add', 'AGENTS.md']);
        checked = run(repo, ['check', '--staged', '--json']);
        assert.equal(checked.status, 10, checked.stderr);

        writeFileSync(join(repo.root, 'AGENTS.md'), original);
        git(repo, ['add', 'AGENTS.md']);
        mkdirSync(join(repo.root, 'nested'));
        writeFileSync(join(repo.root, 'nested/AGENTS.md'), original);
        git(repo, ['add', 'nested/AGENTS.md']);
        checked = run(repo, ['check', '--staged', '--json']);
        assert.equal(checked.status, 10, checked.stderr);
        assert.ok(jsonOutput(checked).findings.some((finding) => finding.path === 'nested/AGENTS.md'));

        git(repo, ['reset', '-q']);
        const hashBlob = (content) => execFileSync('git', ['hash-object', '-w', '--stdin'], {
            cwd: repo.root,
            env: repo.env,
            input: content,
            encoding: 'utf8',
        }).trim();
        // Stage one is the exact blob already reviewed above. Even when that
        // path rule is suppressed, an unresolved index is never complete.
        const base = stagedOid;
        const ours = hashBlob('ours\n');
        const theirs = hashBlob('theirs\n');
        execFileSync('git', ['update-index', '--index-info'], {
            cwd: repo.root,
            env: repo.env,
            input: `100644 ${base} 1\tAGENTS.md\n100644 ${ours} 2\tAGENTS.md\n100644 ${theirs} 3\tAGENTS.md\n`,
        });
        reviewed = run(repo, ['review', 'AGENTS.md', '--head', 'HEAD']);
        assert.equal(reviewed.status, 30, reviewed.stderr);
        assert.match(reviewed.stderr, /unmerged|stage-zero/);

        checked = run(repo, ['check', '--staged', '--json']);
        assert.equal(checked.status, 10, checked.stderr);
        let report = jsonOutput(checked);
        assert.equal(report.complete, false);
        assert.equal(report.stats.entries, 3);
        assert.ok(report.findings.some((finding) => (
            finding.ruleId === 'generic.agent-instructions' && finding.objectId === ours
        )));
        assert.match(checked.stderr, /all conflict stages were scanned/);

        mkdirSync(join(stateDir(repo), 'rules'), { recursive: true });
        writeFileSync(join(stateDir(repo), 'rules/local.json'), JSON.stringify([{
            id: 'local.blocked-content', version: 1, provider: 'local', category: 'custom', kind: 'code',
            match: { content: ['BLOCKED-CONTENT'] },
            actions: { clean: 'block', strict: 'block', compliance: 'block' },
            reason: 'blocked content',
        }]));
        const blocked = hashBlob('BLOCKED-CONTENT\n');
        execFileSync('git', ['update-index', '--index-info'], {
            cwd: repo.root,
            env: repo.env,
            input: `100644 ${base} 1\tAGENTS.md\n100644 ${ours} 2\tAGENTS.md\n100644 ${blocked} 3\tAGENTS.md\n`,
        });
        checked = run(repo, ['check', '--staged', '--json']);
        assert.equal(checked.status, 10, checked.stderr);
        report = jsonOutput(checked);
        assert.equal(report.complete, false);
        assert.equal(report.stats.entries, 3);
        assert.ok(report.findings.some((finding) => (
            finding.objectId === blocked && finding.matchedRuleIds.includes('local.blocked-content')
        )));
    } finally {
        cleanup(repo);
    }
});

test('instruction review records an exact staged tombstone for a deletion', () => {
    const repo = createRepo('strict');
    try {
        writeFileSync(join(repo.root, 'AGENTS.md'), '# tracked instructions\n');
        git(repo, ['add', 'AGENTS.md']);
        git(repo, [
            '-c', 'core.hooksPath=/dev/null', 'commit', '--no-verify', '-q',
            '-m', 'add instructions',
        ]);
        git(repo, ['rm', '-q', 'AGENTS.md']);

        let checked = run(repo, ['check', '--staged', '--json']);
        assert.equal(checked.status, 10, checked.stderr);

        const reviewed = run(repo, [
            'review', 'AGENTS.md', '--head', 'HEAD', '--reason', 'approved deletion',
        ]);
        assert.equal(reviewed.status, 0, reviewed.stderr);
        const overrides = jsonOutput(run(repo, ['override', 'list', '--json']));
        assert.ok(overrides.allow.some((entry) => (
            entry.target === 'AGENTS.md'
            && entry.scope === 'reviewed-instruction'
            && entry.transition === 'staged'
            && entry.newObjectId === null
        )));

        checked = run(repo, ['check', '--staged', '--json']);
        assert.equal(checked.status, 0, checked.stderr);
        assert.deepEqual(jsonOutput(checked).findings, []);
    } finally {
        cleanup(repo);
    }
});

test('instruction reviews reject symlinks and bind the regular-file mode', {
    skip: process.platform === 'win32',
}, () => {
    const repo = createRepo('strict');
    try {
        const target = join(repo.root, 'target.md');
        const instructions = join(repo.root, 'AGENTS.md');
        writeFileSync(target, '# linked instructions\n');
        symlinkSync('target.md', instructions);
        git(repo, ['add', 'target.md', 'AGENTS.md']);

        let reviewed = run(repo, ['review', 'AGENTS.md', '--head', 'HEAD']);
        assert.equal(reviewed.status, 20, reviewed.stderr);
        assert.match(reviewed.stderr, /regular-file|mode|symlink/i);
        let checked = run(repo, ['check', '--staged', '--json']);
        assert.equal(checked.status, 10, checked.stderr);

        // Changing the symlink target without changing the AGENTS index entry
        // must not make that symlink reviewable.
        writeFileSync(target, '# changed outside the protected path\n');
        reviewed = run(repo, ['review', 'AGENTS.md', '--head', 'HEAD']);
        assert.equal(reviewed.status, 20, reviewed.stderr);
        checked = run(repo, ['check', '--staged', '--json']);
        assert.equal(checked.status, 10, checked.stderr);

        git(repo, ['reset', '-q']);
        rmSync(instructions);
        // A regular file can deliberately have the same blob bytes as the
        // symlink payload. The Git mode is what keeps those identities apart.
        writeFileSync(instructions, 'target.md');
        git(repo, ['add', 'AGENTS.md']);
        const regularOid = git(repo, ['rev-parse', ':AGENTS.md']);
        reviewed = run(repo, ['review', 'AGENTS.md', '--head', 'HEAD']);
        assert.equal(reviewed.status, 0, reviewed.stderr);
        checked = run(repo, ['check', '--staged', '--json']);
        assert.equal(checked.status, 0, checked.stderr);

        rmSync(instructions);
        symlinkSync('target.md', instructions);
        git(repo, ['add', 'AGENTS.md']);
        assert.equal(git(repo, ['rev-parse', ':AGENTS.md']), regularOid);
        assert.match(git(repo, ['ls-files', '--stage', '--', 'AGENTS.md']), /^120000 /);

        checked = run(repo, ['check', '--staged', '--json']);
        assert.equal(checked.status, 10, checked.stderr);
        assert.ok(jsonOutput(checked).findings.some((finding) => (
            finding.ruleId === 'generic.agent-instructions'
        )));
    } finally {
        cleanup(repo);
    }
});

test('ordinary allow entries cannot approve a protected strict policy downgrade', () => {
    const repo = createRepo('clean');
    try {
        writePolicy(repo, 'strict');
        git(repo, ['add', '.aimhooman.json']);
        git(repo, ['-c', 'core.hooksPath=/dev/null', 'commit', '--no-verify', '-q', '-m', 'Add strict policy']);
        writePolicy(repo, 'compliance');
        git(repo, ['add', '.aimhooman.json']);
        const allowed = run(repo, ['allow', '.aimhooman.json', '--reason', 'ordinary path allow']);
        assert.equal(allowed.status, 0, allowed.stderr);

        const checked = run(repo, ['check', '--staged', '--json']);
        assert.equal(checked.status, 10, checked.stderr);
        const report = jsonOutput(checked);
        assert.equal(report.profile, 'strict');
        assert.equal(report.policy_source, 'head-strict-floor');
        assert.ok(report.findings.some((finding) => finding.ruleId === 'generic.project-policy'));
    } finally {
        cleanup(repo);
    }
});

test('staged policy review is bound to head, transition, and policy object IDs', () => {
    const repo = createRepo('clean');
    try {
        writePolicy(repo, 'strict');
        git(repo, ['add', '.aimhooman.json']);
        git(repo, ['-c', 'core.hooksPath=/dev/null', 'commit', '--no-verify', '-q', '-m', 'Add strict policy']);
        const reviewedHead = git(repo, ['rev-parse', 'HEAD']);
        const oldObject = git(repo, ['rev-parse', 'HEAD:.aimhooman.json']);

        writePolicy(repo, 'compliance');
        git(repo, ['add', '.aimhooman.json']);
        const newObject = git(repo, ['rev-parse', ':.aimhooman.json']);
        const reviewed = run(repo, [
            'policy-review', '--head', 'HEAD', '--staged',
            '--old', oldObject, '--new', newObject, '--reason', 'intentional migration',
        ]);
        assert.equal(reviewed.status, 0, reviewed.stderr);

        let checked = run(repo, ['check', '--staged', '--json']);
        assert.equal(checked.status, 11, checked.stderr);
        let report = jsonOutput(checked);
        assert.equal(report.profile, 'compliance');
        assert.equal(report.policy_source, 'staged-policy');
        assert.ok(report.findings.every((finding) => finding.decision !== 'block'));

        const overrides = jsonOutput(run(repo, ['override', 'list', '--json']));
        const migration = overrides.allow.find((entry) => entry.scope === 'policy-migration');
        assert.equal(migration.head, reviewedHead);
        assert.equal(migration.transition, 'staged');
        assert.equal(migration.oldObjectId, oldObject);
        assert.equal(migration.newObjectId, newObject);
        assert.equal(migration.newMode, '100644');

        // A symlink can have the same blob object ID as the reviewed regular
        // policy. Its mode is part of the acknowledgment and policy parsing
        // rejects it before any local fallback can weaken enforcement.
        git(repo, ['update-index', '--cacheinfo', '120000', newObject, '.aimhooman.json']);
        checked = run(repo, ['check', '--staged', '--json']);
        assert.notEqual(checked.status, 0, checked.stderr);
        assert.match(checked.stderr, /regular Git file.*120000/);
        const precommit = run(repo, ['precommit']);
        assert.notEqual(precommit.status, 0, precommit.stderr);
        assert.match(precommit.stderr, /regular Git file.*120000/);
        // core.symlinks=false on Git for Windows preserves the existing 120000
        // index entry when the worktree contains the symlink payload as a plain
        // file. Restore the reviewed regular-file entry explicitly instead of
        // depending on checkout-platform symlink behavior.
        git(repo, ['update-index', '--cacheinfo', `100644,${newObject},.aimhooman.json`]);
        checked = run(repo, ['check', '--staged', '--json']);
        assert.equal(checked.status, 11, checked.stderr);

        const message = join(repo.root, 'reviewed-policy-message.txt');
        writeFileSync(message, 'Subject\n\nCo-authored-by: Claude <noreply@anthropic.com>\n');
        const messageCheck = run(repo, ['commitmsg', message]);
        assert.equal(messageCheck.status, 0, messageCheck.stderr);
        assert.match(readFileSync(message, 'utf8'), /Co-authored-by: Claude/);

        writePolicy(repo, 'clean');
        git(repo, ['add', '.aimhooman.json']);
        checked = run(repo, ['check', '--staged', '--json']);
        assert.equal(checked.status, 10, checked.stderr);
        report = jsonOutput(checked);
        assert.equal(report.profile, 'strict');
        assert.equal(report.policy_source, 'head-strict-floor');

        git(repo, ['restore', '--source=HEAD', '--staged', '--worktree', '.aimhooman.json']);
        writeFileSync(join(repo.root, 'advance.txt'), 'new head\n');
        git(repo, ['add', 'advance.txt']);
        git(repo, ['-c', 'core.hooksPath=/dev/null', 'commit', '--no-verify', '-q', '-m', 'Advance strict baseline']);
        writePolicy(repo, 'clean');
        git(repo, ['add', '.aimhooman.json']);
        checked = run(repo, ['check', '--staged', '--json']);
        assert.equal(checked.status, 10, checked.stderr);
        report = jsonOutput(checked);
        assert.equal(report.profile, 'strict');
        assert.equal(report.policy_source, 'head-strict-floor');
    } finally {
        cleanup(repo);
    }
});

// A policy this version cannot read, as a pull delivers it: committed without
// this clone's hooks.
function commitUnreadablePolicy(repo, text) {
    writeFileSync(join(repo.root, '.aimhooman.json'), text);
    git(repo, ['add', '.aimhooman.json']);
    git(repo, ['-c', 'core.hooksPath=/dev/null', 'commit', '--no-verify', '-q', '-m', 'Policy edited elsewhere']);
    return git(repo, ['rev-parse', 'HEAD:.aimhooman.json']);
}

function commitWithHooks(repo, args) {
    return spawnSync('git', ['commit', '-q', ...args], { cwd: repo.root, env: repo.env, encoding: 'utf8' });
}

test('an unreadable policy in HEAD can be repaired without uninstalling the guard', () => {
    const strictRepo = createRepo('clean');
    const cleanRepo = createRepo('clean');
    try {
        // Restoring strict weakens nothing: it takes only the path review every
        // strict policy change takes.
        commitUnreadablePolicy(strictRepo, '{\n  "schema_version": 1,\n  "profile": "clean",\n}\n');
        writePolicy(strictRepo, 'strict');
        git(strictRepo, ['add', '.aimhooman.json']);
        const pathReview = run(strictRepo, ['review', '.aimhooman.json', '--head', 'HEAD', '--reason', 'restore a readable policy']);
        assert.equal(pathReview.status, 0, pathReview.stderr);
        let committed = commitWithHooks(strictRepo, ['-m', 'Repair policy as strict']);
        assert.equal(committed.status, 0, committed.stderr);

        // The unreadable file might have said strict, so anything weaker needs
        // the bound review the error names, with both object IDs.
        const oldObject = commitUnreadablePolicy(cleanRepo, '{"schema_version": 2, "profile": "clean"}\n');
        writePolicy(cleanRepo, 'clean');
        git(cleanRepo, ['add', '.aimhooman.json']);
        const newObject = git(cleanRepo, ['rev-parse', ':.aimhooman.json']);
        const checked = run(cleanRepo, ['check', '--staged', '--json']);
        assert.equal(checked.status, 10, checked.stderr);
        const finding = jsonOutput(checked).findings
            .find((candidate) => candidate.ruleId === 'generic.project-policy' && candidate.decision === 'block');
        assert.ok(finding, checked.stdout);
        assert.ok(
            finding.remediation.some((line) => line.includes(`--old ${oldObject}`) && line.includes(`--new ${newObject}`)),
            finding.remediation.join('\n'),
        );
        const reviewed = run(cleanRepo, [
            'policy-review', '--head', 'HEAD', '--staged',
            '--old', oldObject, '--new', newObject, '--reason', 'repair unreadable policy',
        ]);
        assert.equal(reviewed.status, 0, reviewed.stderr);
        committed = commitWithHooks(cleanRepo, ['-m', 'Repair policy as clean']);
        assert.equal(committed.status, 0, committed.stderr);
    } finally {
        cleanup(strictRepo, cleanRepo);
    }
});

test('the final ref guard lets a commit carry an unreadable policy forward unchanged', () => {
    const repo = createRepo('clean');
    try {
        commitUnreadablePolicy(repo, '{"schema_version": 2, "profile": "clean"}\n');
        writeFileSync(join(repo.root, 'notes.txt'), 'unrelated\n');
        git(repo, ['add', 'notes.txt']);
        // --no-verify leaves the reference-transaction guard as the only check;
        // the policy file did not change, so there is no downgrade to veto.
        const committed = commitWithHooks(repo, ['--no-verify', '-m', 'Unrelated change']);
        assert.equal(committed.status, 0, committed.stderr);
        assert.doesNotMatch(committed.stderr, /cannot be downgraded/);

        // The file might have said strict, so what such a commit brings is
        // still judged as strict.
        writeFileSync(join(repo.root, 'CLAUDE.md'), '# Agent notes\n');
        git(repo, ['add', 'CLAUDE.md']);
        const blocked = commitWithHooks(repo, ['--no-verify', '-m', 'Add agent notes']);
        assert.notEqual(blocked.status, 0, 'an unreadable policy carried forward still floors to strict');
        assert.match(blocked.stderr, /CLAUDE\.md/);
    } finally {
        cleanup(repo);
    }
});

test('fix follows clean, compliance, and strict write policies', () => {
    const clean = createRepo('clean');
    const compliance = createRepo('compliance');
    const strict = createRepo('strict');
    try {
        const cleanMessage = join(clean.root, 'CLEAN_MESSAGE');
        writeFileSync(cleanMessage, ATTRIBUTION);
        let result = run(clean, ['fix', '--message', cleanMessage]);
        assert.equal(result.status, 0, result.stderr);
        assert.doesNotMatch(readFileSync(cleanMessage, 'utf8'), /Co-authored-by/);
        assert.equal(readFileSync(cleanMessage + '.aimhooman-bak', 'utf8'), ATTRIBUTION);

        const cleanApply = join(clean.root, 'CLEAN_APPLY_MESSAGE');
        writeFileSync(cleanApply, ATTRIBUTION);
        result = run(clean, ['fix', '--message', cleanApply, '--apply']);
        assert.equal(result.status, 20, result.stderr);
        assert.match(result.stderr, /--apply is only needed.*strict/);
        assert.equal(readFileSync(cleanApply, 'utf8'), ATTRIBUTION);
        assert.equal(existsSync(cleanApply + '.aimhooman-bak'), false);

        const complianceMessage = join(compliance.root, 'COMPLIANCE_MESSAGE');
        writeFileSync(complianceMessage, ATTRIBUTION);
        result = run(compliance, ['fix', '--message', complianceMessage]);
        assert.equal(result.status, 0, result.stderr);
        assert.match(result.stdout, /preserves attribution disclosures/);
        assert.equal(readFileSync(complianceMessage, 'utf8'), ATTRIBUTION);
        assert.equal(existsSync(complianceMessage + '.aimhooman-bak'), false);

        const strictMessage = join(strict.root, 'STRICT_MESSAGE');
        writeFileSync(strictMessage, ATTRIBUTION);
        result = run(strict, ['fix', '--message', strictMessage]);
        assert.equal(result.status, 11, result.stderr);
        assert.match(result.stderr, /rerun with --apply/);
        assert.equal(readFileSync(strictMessage, 'utf8'), ATTRIBUTION);
        assert.equal(existsSync(strictMessage + '.aimhooman-bak'), false);

        result = run(strict, ['fix', '--message', strictMessage, '--apply']);
        assert.equal(result.status, 0, result.stderr);
        assert.doesNotMatch(readFileSync(strictMessage, 'utf8'), /Co-authored-by/);
        assert.equal(readFileSync(strictMessage + '.aimhooman-bak', 'utf8'), ATTRIBUTION);
    } finally {
        cleanup(clean, compliance, strict);
    }
});

test('failed init restores hooks, state, excludes, content, and file modes', () => {
    const repo = createRepo();
    try {
        const hooks = gitPath(repo, 'hooks');
        const precommit = join(hooks, 'pre-commit');
        const commitmsg = join(hooks, 'commit-msg');
        const state = stateDir(repo);
        const config = join(state, 'config.json');
        const exclude = gitPath(repo, 'info/exclude');
        const foreignPrecommit = '#!/bin/sh\necho existing-precommit\n';
        const foreignCommitmsg = '#!/bin/sh\necho existing-commitmsg\n';
        const existingConfig = '{\n  "profile": "clean"\n}\n';
        const existingExclude = '# existing local exclude\n.cache/\n';

        mkdirSync(hooks, { recursive: true });
        mkdirSync(join(state, 'chained', 'commit-msg'), { recursive: true });
        writeFileSync(precommit, foreignPrecommit, { mode: 0o744 });
        writeFileSync(commitmsg, foreignCommitmsg, { mode: 0o754 });
        writeFileSync(config, existingConfig, { mode: 0o640 });
        mkdirSync(dirname(exclude), { recursive: true });
        writeFileSync(exclude, existingExclude, { mode: 0o644 });
        chmodSync(precommit, 0o744);
        chmodSync(commitmsg, 0o754);
        chmodSync(config, 0o640);

        const beforeModes = {
            precommit: statSync(precommit).mode & 0o777,
            commitmsg: statSync(commitmsg).mode & 0o777,
            config: statSync(config).mode & 0o777,
            exclude: statSync(exclude).mode & 0o777,
        };
        const result = run(repo, ['init', '--profile', 'strict']);
        assert.equal(result.status, 30, result.stderr);
        assert.match(result.stderr, /prior files were restored/);

        assert.equal(readFileSync(precommit, 'utf8'), foreignPrecommit);
        assert.equal(readFileSync(commitmsg, 'utf8'), foreignCommitmsg);
        assert.equal(readFileSync(config, 'utf8'), existingConfig);
        assert.equal(readFileSync(exclude, 'utf8'), existingExclude);
        assert.equal(statSync(precommit).mode & 0o777, beforeModes.precommit);
        assert.equal(statSync(commitmsg).mode & 0o777, beforeModes.commitmsg);
        assert.equal(statSync(config).mode & 0o777, beforeModes.config);
        assert.equal(statSync(exclude).mode & 0o777, beforeModes.exclude);
        assert.doesNotMatch(readFileSync(precommit, 'utf8'), /aimhooman-managed/);
        assert.doesNotMatch(readFileSync(commitmsg, 'utf8'), /aimhooman-managed/);
    } finally {
        cleanup(repo);
    }
});

test('repository lifecycle lock prevents overlapping init mutation', () => {
    const repo = createRepo();
    const lock = gitPath(repo, 'aimhooman-lifecycle.lock');
    try {
        writeFileSync(lock, JSON.stringify({ pid: process.pid, token: 'live-test-holder' }));
        const initialized = run(repo, ['init', '--profile', 'strict']);
        assert.equal(initialized.status, 30, initialized.stderr);
        assert.match(initialized.stderr, /cannot acquire state lock/);
        assert.equal(existsSync(join(stateDir(repo), 'config.json')), false);
        assert.equal(existsSync(gitPath(repo, 'hooks/pre-commit')), false);
    } finally {
        rmSync(lock, { force: true });
        cleanup(repo);
    }
});

test('lifecycle queue serializes init/init, init/uninstall, and failed/successful init pairs', async (t) => {
    const candidateForPid = (lock, pid) => {
        try {
            for (const name of readdirSync(`${lock}.queue`)) {
                if (!name.endsWith('.json')) continue;
                try {
                    const candidate = JSON.parse(
                        readFileSync(join(`${lock}.queue`, name), 'utf8'),
                    );
                    if (candidate.pid === pid
                        && candidate.choosing === false
                        && Number.isSafeInteger(candidate.ticket)) return candidate;
                } catch {
                    // A candidate may be between its two atomic publications.
                }
            }
            return null;
        } catch (error) {
            if (error?.code === 'ENOENT') return null;
            throw error;
        }
    };
    const waitForCandidate = async (lock, child) => {
        // Wall-clock budget: child startup (Node boot + module load + ticket
        // publication) varies across Node versions and under CI load, so a fixed
        // poll count flakes on the slowest supported runner (Node 22.8.0).
        //
        // Stop as soon as the child exits: a candidate can only appear while it
        // is alive, so waiting out the budget after it is gone reports a bare
        // timeout that hides the real fault (a crash or an early error exit
        // looks exactly like a slow start). Report the child's fate instead.
        //
        // The poll must yield to the event loop: child.exitCode and the stderr
        // listeners are only updated while it runs, so a blocking wait would
        // pin both at their initial values and make every failure look alike.
        const deadline = Date.now() + 30000;
        const started = Date.now();
        let candidate = candidateForPid(lock, child.pid);
        while (!candidate && Date.now() < deadline) {
            if (child.exitCode !== null || child.signalCode !== null) {
                // Re-check once: the child may have published and exited between
                // the last poll and this liveness check.
                candidate = candidateForPid(lock, child.pid);
                break;
            }
            await new Promise((resolve) => setTimeout(resolve, 2));
            candidate = candidateForPid(lock, child.pid);
        }
        assert.ok(candidate, `no lifecycle candidate from PID ${child.pid} after ${Date.now() - started}ms `
            + `(exit=${child.exitCode} signal=${child.signalCode}); `
            + 'a candidate appears only while the process is alive, so a non-null exit here means it '
            + `failed before publishing its ticket. Child stderr: ${JSON.stringify(child.capturedStderr || '')}`);
        return candidate;
    };
    const holdLifecycle = (repo) => {
        const lock = gitPath(repo, 'aimhooman-lifecycle.lock');
        writeFileSync(lock, 'legacy holder\n');
        return lock;
    };
    // Keep every child's output on the process object so a failed wait can name
    // what the child said before it died, instead of only that it never showed up.
    const recordOutput = (child) => {
        child.capturedStderr = '';
        child.stderr.on('data', (chunk) => { child.capturedStderr += chunk; });
        return child;
    };
    const launch = (repo, args) => recordOutput(spawn(process.execPath, [CLI, ...args], {
        cwd: repo.root,
        env: repo.env,
        stdio: ['ignore', 'pipe', 'pipe'],
    }));
    const launchFixer = (repo, lock, exclude) => {
        const script = join(repo.home, 'fix-exclude.mjs');
        writeFileSync(script, `
import { writeFileSync } from 'node:fs';
import { withLock } from ${JSON.stringify(new URL('../src/atomic-write.mjs', import.meta.url).href)};
const [lock, exclude] = process.argv.slice(2);
withLock(lock, () => writeFileSync(exclude, 'user pattern\\n'), { retries: 1000 });
`);
        return recordOutput(spawn(process.execPath, [script, lock, exclude], {
            cwd: repo.root,
            env: repo.env,
            stdio: ['ignore', 'pipe', 'pipe'],
        }));
    };
    const outcome = (child) => new Promise((resolve) => {
        let stdout = '';
        let stderr = '';
        child.stdout.on('data', (chunk) => { stdout += chunk; });
        child.stderr.on('data', (chunk) => { stderr += chunk; });
        child.on('close', (status) => resolve({ status, stdout, stderr }));
    });
    const settleChildren = async (lock, children, outcomes) => {
        rmSync(lock, { force: true });
        for (const child of children.filter(Boolean)) {
            if (child.exitCode === null && child.signalCode === null) child.kill();
        }
        await Promise.allSettled(outcomes.filter(Boolean));
    };
    const assertInstalled = (repo, profile) => {
        assert.equal(JSON.parse(readFileSync(join(stateDir(repo), 'config.json'))).profile, profile);
        for (const name of ['pre-commit', 'pre-merge-commit', 'commit-msg', 'pre-push', 'reference-transaction']) {
            assert.equal(existsSync(gitPath(repo, `hooks/${name}`)), true, name);
        }
        assert.match(readFileSync(repo.excludeFile || gitPath(repo, 'info/exclude'), 'utf8'), /aimhooman managed excludes/);
    };

    await t.test('concurrent init/init leaves one coherent installed state', async () => {
        const repo = createRepo();
        const lock = holdLifecycle(repo);
        let first;
        let second;
        let firstOutcome;
        let secondOutcome;
        try {
            first = launch(repo, ['init', '--profile', 'strict']);
            firstOutcome = outcome(first);
            const firstCandidate = await waitForCandidate(lock, first);
            second = launch(repo, ['init', '--profile', 'strict']);
            secondOutcome = outcome(second);
            const secondCandidate = await waitForCandidate(lock, second);
            assert.ok(firstCandidate.ticket < secondCandidate.ticket);
            assert.ok(candidateForPid(lock, first.pid), 'first init must still be queued');
            assert.ok(candidateForPid(lock, second.pid), 'second init must still be queued');
            rmSync(lock, { force: true });
            const [a, b] = await Promise.all([firstOutcome, secondOutcome]);
            assert.equal(a.status, 0, a.stderr);
            assert.equal(b.status, 0, b.stderr);
            assertInstalled(repo, 'strict');
        } finally {
            await settleChildren(lock, [first, second], [firstOutcome, secondOutcome]);
            cleanup(repo);
        }
    });

    await t.test('concurrent init/uninstall leaves one coherent uninstalled state', async () => {
        const repo = createRepo();
        const lock = holdLifecycle(repo);
        let initializing;
        let uninstalling;
        let initOutcome;
        let uninstallOutcome;
        try {
            initializing = launch(repo, ['init', '--profile', 'clean']);
            initOutcome = outcome(initializing);
            const initCandidate = await waitForCandidate(lock, initializing);
            uninstalling = launch(repo, ['uninstall']);
            uninstallOutcome = outcome(uninstalling);
            const uninstallCandidate = await waitForCandidate(lock, uninstalling);
            assert.ok(initCandidate.ticket < uninstallCandidate.ticket);
            assert.ok(candidateForPid(lock, initializing.pid), 'init must still be queued');
            assert.ok(candidateForPid(lock, uninstalling.pid), 'uninstall must still be queued');
            rmSync(lock, { force: true });
            const [a, b] = await Promise.all([initOutcome, uninstallOutcome]);
            assert.equal(a.status, 0, a.stderr);
            assert.equal(b.status, 0, b.stderr);
            for (const name of ['pre-commit', 'pre-merge-commit', 'commit-msg', 'pre-push', 'reference-transaction']) {
                assert.equal(existsSync(gitPath(repo, `hooks/${name}`)), false, name);
            }
            assert.equal(JSON.parse(readFileSync(join(stateDir(repo), 'config.json'))).profile, 'clean');
            assert.doesNotMatch(readFileSync(gitPath(repo, 'info/exclude'), 'utf8'), /aimhooman managed excludes/);
        } finally {
            await settleChildren(
                lock,
                [initializing, uninstalling],
                [initOutcome, uninstallOutcome],
            );
            cleanup(repo);
        }
    });

    await t.test('failed init rolls back before a queued init succeeds', async () => {
        const repo = createRepo();
        const lock = holdLifecycle(repo);
        const exclude = gitPath(repo, 'info/exclude');
        let first;
        let fixer;
        let second;
        let firstOutcome;
        let fixerOutcome;
        let secondOutcome;
        try {
            mkdirSync(dirname(exclude), { recursive: true });
            writeFileSync(exclude, '# >>> aimhooman managed excludes (do not edit by hand)\nmissing end\n');
            first = launch(repo, ['init', '--profile', 'strict']);
            firstOutcome = outcome(first);
            const firstCandidate = await waitForCandidate(lock, first);
            fixer = launchFixer(repo, lock, exclude);
            fixerOutcome = outcome(fixer);
            const fixerCandidate = await waitForCandidate(lock, fixer);
            second = launch(repo, ['init', '--profile', 'strict']);
            secondOutcome = outcome(second);
            const secondCandidate = await waitForCandidate(lock, second);
            assert.ok(firstCandidate.ticket < fixerCandidate.ticket);
            assert.ok(fixerCandidate.ticket < secondCandidate.ticket);
            assert.ok(candidateForPid(lock, first.pid), 'failing init must still be queued');
            assert.ok(candidateForPid(lock, fixer.pid), 'fixer must still be queued');
            assert.ok(candidateForPid(lock, second.pid), 'second init must still be queued');
            rmSync(lock, { force: true });
            const [failed, fixed, succeeded] = await Promise.all([
                firstOutcome,
                fixerOutcome,
                secondOutcome,
            ]);
            assert.notEqual(failed.status, 0, failed.stderr);
            assert.doesNotMatch(failed.stderr, /cannot acquire state lock/);
            assert.match(failed.stderr, /initialisation failed and prior files were restored/);
            assert.equal(fixed.status, 0, fixed.stderr);
            assert.equal(succeeded.status, 0, succeeded.stderr);
            assertInstalled(repo, 'strict');
            assert.match(readFileSync(exclude, 'utf8'), /user pattern/);
        } finally {
            await settleChildren(
                lock,
                [first, fixer, second],
                [firstOutcome, fixerOutcome, secondOutcome],
            );
            cleanup(repo);
        }
    });
});

test('late init failure preserves an existing managed dispatcher and chained predecessor', () => {
    const repo = createRepo();
    try {
        const hooks = gitPath(repo, 'hooks');
        const precommit = join(hooks, 'pre-commit');
        const chained = join(stateDir(repo), 'chained', 'pre-commit');
        const config = join(stateDir(repo), 'config.json');
        const exclude = gitPath(repo, 'info/exclude');
        const foreign = '#!/bin/sh\nprintf foreign-hook\\n\n';
        writeFileSync(precommit, foreign, { mode: 0o741 });
        chmodSync(precommit, 0o741);

        const initialized = run(repo, ['init', '--profile', 'clean']);
        assert.equal(initialized.status, 0, initialized.stderr);
        assert.equal(readFileSync(chained, 'utf8'), foreign);
        // Windows does not expose POSIX chmod bits through stat. Content and
        // rollback identity remain testable there; exact mode preservation is a
        // POSIX filesystem contract.
        if (process.platform !== 'win32') assert.equal(statSync(chained).mode & 0o777, 0o741);

        const malformedExclude = '# >>> aimhooman managed excludes (do not edit by hand)\nmissing end marker\n';
        writeFileSync(exclude, malformedExclude, { mode: 0o640 });
        chmodSync(exclude, 0o640);
        const before = {
            dispatcher: readFileSync(precommit),
            dispatcherMode: statSync(precommit).mode & 0o777,
            chained: readFileSync(chained),
            chainedMode: statSync(chained).mode & 0o777,
            config: readFileSync(config),
            configMode: statSync(config).mode & 0o777,
            exclude: readFileSync(exclude),
            excludeMode: statSync(exclude).mode & 0o777,
        };

        const failed = run(repo, ['init', '--profile', 'strict']);
        assert.equal(failed.status, 30, failed.stderr);
        assert.match(failed.stderr, /prior files were restored/);
        assert.deepEqual(readFileSync(precommit), before.dispatcher);
        assert.equal(statSync(precommit).mode & 0o777, before.dispatcherMode);
        assert.deepEqual(readFileSync(chained), before.chained);
        assert.equal(statSync(chained).mode & 0o777, before.chainedMode);
        assert.deepEqual(readFileSync(config), before.config);
        assert.equal(statSync(config).mode & 0o777, before.configMode);
        assert.deepEqual(readFileSync(exclude), before.exclude);
        assert.equal(statSync(exclude).mode & 0o777, before.excludeMode);
    } finally {
        cleanup(repo);
    }
});

test('a refused init leaves the hooks an earlier init installed in place', () => {
    const repo = createRepo();
    const outside = mkdtempSync(join(tmpdir(), 'aim-lifecycle-outside-hooks-'));
    try {
        const precommit = join(gitPath(repo, 'hooks'), 'pre-commit');
        const chained = join(stateDir(repo), 'chained', 'pre-commit');
        const original = '#!/bin/sh\nprintf original-hook\\n\n';
        writeFileSync(precommit, original, { mode: 0o755 });
        chmodSync(precommit, 0o755);
        const initialized = run(repo, ['init', '--profile', 'clean']);
        assert.equal(initialized.status, 0, initialized.stderr);
        const dispatcher = readFileSync(precommit);

        git(repo, ['config', '--local', 'core.hooksPath', outside]);
        const refused = run(repo, ['init', '--profile', 'clean']);
        assert.equal(refused.status, 20, refused.stderr);
        assert.match(refused.stderr, /hook installation incomplete/);
        assert.deepEqual(readFileSync(precommit), dispatcher, 'the refused init removed the dispatcher');
        assert.equal(readFileSync(chained, 'utf8'), original, 'the refused init removed the chained original');
    } finally {
        rmSync(outside, { recursive: true, force: true });
        cleanup(repo);
    }
});

test('init refuses to replace a hook written over its dispatcher while the chained original is kept', () => {
    const repo = createRepo();
    try {
        const precommit = join(gitPath(repo, 'hooks'), 'pre-commit');
        const chained = join(stateDir(repo), 'chained', 'pre-commit');
        const original = '#!/bin/sh\nprintf original-hook\\n\n';
        writeFileSync(precommit, original, { mode: 0o755 });
        chmodSync(precommit, 0o755);
        const initialized = run(repo, ['init', '--profile', 'clean']);
        assert.equal(initialized.status, 0, initialized.stderr);

        // Another hook manager writes its own hook over the dispatcher.
        const replacement = '#!/bin/sh\nprintf replacement-hook\\n\n';
        writeFileSync(precommit, replacement);
        const reinit = run(repo, ['init', '--profile', 'clean']);
        assert.equal(reinit.status, 20, reinit.stderr);
        assert.match(reinit.stderr, /was replaced after aimhooman chained the original/);
        assert.equal(readFileSync(precommit, 'utf8'), replacement, 'the replacement hook was lost');
        assert.equal(readFileSync(chained, 'utf8'), original, 'the chained original was lost');
    } finally {
        cleanup(repo);
    }
});

test('corrupt override state fails clearly at every enforcement entry point', async (t) => {
    const repo = createRepo('strict');
    const message = join(repo.root, 'COMMIT_MESSAGE');
    writeFileSync(message, 'Normal message\n');
    try {
        writeFileSync(join(stateDir(repo), 'overrides.json'), '{not valid json\n');
        const cases = [
            ['check', '--staged', '--json'],
            ['precommit'],
            ['commitmsg', message],
            ['status'],
            ['allow', 'README.md'],
            ['override', 'list'],
        ];
        for (const args of cases) {
            await t.test(args[0], () => {
                const result = run(repo, args);
                assert.equal(result.status, 20, `${args.join(' ')}\n${result.stderr}`);
                assert.match(result.stderr, /local overrides.*invalid JSON/i);
            });
        }

        const doctor = run(repo, ['doctor']);
        assert.equal(doctor.status, 20, doctor.stderr);
        assert.match(doctor.stdout, /x overrides:.*local overrides.*invalid JSON/i);
        assert.doesNotMatch(doctor.stdout, /aimhooman: healthy/);
    } finally {
        cleanup(repo);
    }
});

test('status and doctor print evidence for policy, hooks, rules, overrides, runtime, and state', () => {
    const repo = createRepo('strict');
    try {
        const status = run(repo, ['status']);
        assert.equal(status.status, 0, status.stderr);
        assert.match(status.stdout, /profile:\s+strict/);
        assert.match(status.stdout, /policy:\s+local \(local, object=none\)/);
        assert.match(status.stdout, /hook pre-commit: managed, executable, reachable/);
        assert.match(status.stdout, /hook pre-merge-commit: managed, executable, reachable/);
        assert.match(status.stdout, /hook commit-msg: managed, executable, reachable/);
        assert.match(status.stdout, /rules:\s+\d+ built-in/);
        assert.match(status.stdout, /overrides:\s+0 allow, 0 deny/);
        assert.match(status.stdout, /excludes:\s+current/);
        assert.match(status.stdout, /hooks path: local=unset, global=unset/);
        assert.match(status.stdout, /runtime:\s+Node \d+\.\d+\.\d+; git version/i);
        assert.match(status.stdout, new RegExp(`state:\\s+${escapeRegExp(resolve(stateDir(repo)))}`));

        const doctor = run(repo, ['doctor']);
        assert.equal(doctor.status, 0, doctor.stderr);
        assert.match(doctor.stdout, /ok policy loads \(worktree=strict\/local, staged=strict\/local, HEAD=strict\/local\)/);
        assert.match(doctor.stdout, /ok rule pack loads \(\d+ rules\)/);
        assert.match(doctor.stdout, /ok managed excludes are current/);
        assert.match(doctor.stdout, /ok overrides load \(0 allow, 0 deny\)/);
        assert.match(doctor.stdout, /ok pre-commit hook v\d+ is fingerprint-valid and reachable/);
        assert.match(doctor.stdout, /ok pre-merge-commit hook v\d+ is fingerprint-valid and reachable/);
        assert.match(doctor.stdout, /ok commit-msg hook v\d+ is fingerprint-valid and reachable/);
        assert.match(doctor.stdout, /ok host adapters present/);
        assert.match(doctor.stdout, /ok runtime Node \d+\.\d+\.\d+; git version/i);
        assert.match(doctor.stdout, new RegExp(`ok state directory ${escapeRegExp(resolve(stateDir(repo)))}`));
        assert.match(doctor.stdout, /aimhooman: healthy/);
    } finally {
        cleanup(repo);
    }
});

test('status and doctor name a dispatcher an earlier release wrote, and init refreshes it', () => {
    const repo = createRepo('clean');
    try {
        const hook = join(repo.root, '.git', 'hooks', 'pre-commit');
        const placeholder = '0'.repeat(64);
        const older = readFileSync(hook, 'utf8')
            .replace(/^# aimhooman-hook-fingerprint: .*$/m, `# aimhooman-hook-fingerprint: ${placeholder}`)
            .replace('# Managed by aimhooman. Remove with: aimhooman uninstall\n', '');
        writeFileSync(hook, older.replace(placeholder, createHash('sha256').update(older).digest('hex')), { mode: 0o755 });

        const status = run(repo, ['status']);
        assert.equal(status.status, 0, status.stderr);
        assert.match(status.stdout, /^hooks:\s+commit-msg, pre-commit, .* \(written by an earlier release; run: aimhooman init\)$/m);
        assert.match(status.stdout, /^hook pre-commit: managed, executable, reachable, written by an earlier release; run: aimhooman init$/m);
        assert.match(status.stdout, /^hook commit-msg: managed, executable, reachable$/m);

        const doctor = run(repo, ['doctor']);
        assert.equal(doctor.status, 20, doctor.stderr);
        assert.match(doctor.stdout, /^x pre-commit hook: written by an earlier release; run: aimhooman init \(/m);
        assert.match(doctor.stdout, /^ok commit-msg hook v\d+ is fingerprint-valid and reachable$/m);
        assert.doesNotMatch(doctor.stdout, /aimhooman: healthy/);

        assert.equal(run(repo, ['init']).status, 0);
        const refreshed = run(repo, ['doctor']);
        assert.equal(refreshed.status, 0, refreshed.stdout + refreshed.stderr);
        assert.match(refreshed.stdout, /aimhooman: healthy/);
    } finally {
        cleanup(repo);
    }
});

// A commit-msg dispatcher from an earlier release looks for fewer tools: it leaves a message
// this release would repair, and the final guard stops the commit. The refusal says which
// command brings the hooks up to date.
test('a commit the final guard stops names hooks an earlier release wrote', () => {
    const repo = createRepo('clean');
    try {
        writeFileSync(join(repo.root, 'a.txt'), 'a\n');
        git(repo, ['add', 'a.txt']);
        const message = 'Add a file\n\nCo-authored-by: Amp <amp@ampcode.com>';
        const hook = join(repo.root, '.git', 'hooks', 'commit-msg');
        const current = readFileSync(hook, 'utf8');
        const placeholder = '0'.repeat(64);
        const older = current
            .replace(/^# aimhooman-hook-fingerprint: .*$/m, `# aimhooman-hook-fingerprint: ${placeholder}`)
            .replace('ampcode|amp-thread|[^a-z]amp|', '');
        assert.notEqual(older.length, current.length, 'the dispatcher holds the anchors this test takes out');
        writeFileSync(hook, older.replace(placeholder, createHash('sha256').update(older).digest('hex')), { mode: 0o755 });

        const stopped = commitWithHooks(repo, ['-m', message]);
        assert.notEqual(stopped.status, 0);
        assert.match(stopped.stderr, /was rejected before refs changed/);
        assert.match(stopped.stderr, /hooks were written by an earlier release; run 'aimhooman init'/);

        assert.equal(run(repo, ['init']).status, 0);
        const repaired = commitWithHooks(repo, ['-m', message]);
        assert.equal(repaired.status, 0, repaired.stderr);
        assert.doesNotMatch(repaired.stderr, /earlier release/);
        assert.doesNotMatch(git(repo, ['log', '-1', '--format=%B']), /ampcode/);
    } finally {
        cleanup(repo);
    }
});

test('init requires Git 2.28 while accepting vendor suffixes, and doctor reports an old runtime', {
    skip: process.platform === 'win32',
}, () => {
    const oldRepo = createRepo();
    const supportedRepo = createRepo();
    try {
        const realGit = execFileSync('which', ['git'], { encoding: 'utf8' }).trim();
        const installFakeGit = (repo, version) => {
            const bin = join(repo.root, 'fake-bin');
            mkdirSync(bin, { recursive: true });
            const fake = join(bin, 'git');
            writeFileSync(
                fake,
                `#!/bin/sh\nif [ "$1" = "--version" ]; then\n  echo ${JSON.stringify(version)}\n  exit 0\nfi\nexec ${JSON.stringify(realGit)} "$@"\n`,
                { mode: 0o755 },
            );
            chmodSync(fake, 0o755);
            repo.env = { ...repo.env, PATH: `${bin}:${repo.env.PATH}` };
        };

        installFakeGit(oldRepo, 'git version 2.27.9.vendor.4');
        let result = run(oldRepo, ['init', '--profile', 'strict']);
        assert.equal(result.status, 20, result.stderr);
        assert.match(result.stderr, /Git 2\.28\.0 or newer/);
        assert.equal(existsSync(join(stateDir(oldRepo), 'config.json')), false);
        assert.equal(existsSync(gitPath(oldRepo, 'hooks/pre-commit')), false);

        result = run(oldRepo, ['init', '--global', '--yes']);
        assert.equal(result.status, 20, result.stderr);
        const globalPath = spawnSync('git', ['config', '--global', '--get', 'core.hooksPath'], {
            cwd: oldRepo.root,
            env: oldRepo.env,
            encoding: 'utf8',
        });
        assert.notEqual(globalPath.status, 0);

        installFakeGit(supportedRepo, 'git version 2.28.0.windows.1');
        result = run(supportedRepo, ['init', '--profile', 'strict']);
        assert.equal(result.status, 0, result.stderr);

        const fake = join(supportedRepo.root, 'fake-bin', 'git');
        writeFileSync(
            fake,
            `#!/bin/sh\nif [ "$1" = "--version" ]; then\n  echo "git version 2.27.0 (Vendor Git-99)"\n  exit 0\nfi\nexec ${JSON.stringify(realGit)} "$@"\n`,
            { mode: 0o755 },
        );
        chmodSync(fake, 0o755);
        result = run(supportedRepo, ['doctor']);
        assert.equal(result.status, 20, result.stderr);
        assert.match(result.stdout, /x runtime .*Git 2\.28\.0\+ required/);
    } finally {
        cleanup(oldRepo, supportedRepo);
    }
});

test('no diff setting hides a staged artifact from the hooks', () => {
    // git diff leaves out what these settings tell it to, and the worktree of an agent that
    // was added is a submodule to it.
    const settings = {
        'diff.ignoreSubmodules': [['diff.ignoreSubmodules', 'all']],
        'diff.external': [['diff.external', 'true'], ['diff.trustExitCode', 'true']],
        '.gitmodules': [],
    };
    for (const [name, config] of Object.entries(settings)) {
        const repo = createRepo('clean');
        try {
            const worktree = join(repo.root, '.claude/worktrees/one');
            mkdirSync(worktree, { recursive: true });
            git(repo, ['init', '-q', worktree]);
            git(repo, ['-C', worktree, '-c', 'user.name=t', '-c', 'user.email=t@t', 'commit', '-q', '--allow-empty', '-m', 'inner']);
            for (const [key, value] of config) git(repo, ['config', key, value]);
            if (name === '.gitmodules') writeFileSync(join(repo.root, '.gitmodules'), '[submodule "one"]\n\tpath = .claude/worktrees/one\n\turl = ./one\n\tignore = all\n');
            const stage = () => {
                writeFileSync(join(repo.root, 'app.js'), `${Math.random()}\n`);
                git(repo, ['add', '-f', '.'], { stdio: 'pipe' });
            };
            stage();
            git(repo, ['commit', '-q', '-m', 'Add the app'], { stdio: 'pipe' });
            assert.doesNotMatch(git(repo, ['ls-tree', '-r', '--name-only', 'HEAD']), /\.claude/, `${name}: unstaged by pre-commit`);
            stage();
            assert.throws(() => git(repo, ['commit', '-q', '--no-verify', '-m', 'Add more'], { stdio: 'pipe' }), /\.claude\/worktrees\/one/, `${name}: refused by the final guard`);
        } finally {
            cleanup(repo);
        }
    }
});

test('a user who cannot write to the state directory can still commit', {
    skip: process.platform === 'win32' || process.getuid?.() === 0,
}, () => {
    // The second user of a shared clone: init made .git/aimhooman theirs to read only.
    const repo = createRepo('clean');
    const state = join(repo.root, '.git', 'aimhooman');
    try {
        chmodSync(state, 0o500);
        for (const [message, kept] of [['Move the cursor', 'Move the cursor'], [ATTRIBUTION, ATTRIBUTION.split('\n')[0]]]) {
            writeFileSync(join(repo.root, 'app.js'), `${message}\n`);
            git(repo, ['add', 'app.js']);
            git(repo, ['commit', '-q', '-m', message]);
            assert.equal(git(repo, ['log', '-1', '--format=%B']).trim(), kept);
        }
        assert.deepEqual(readdirSync(join(repo.root, '.git')).filter((name) => /index-/.test(name)), []);
    } finally {
        chmodSync(state, 0o700);
        cleanup(repo);
    }
});

test('uninstall sweeps its lock queues, and only --purge-state takes the message backup', () => {
    const repo = createRepo('clean');
    try {
        // Opting into the committed .gitignore block gives the worktree file its
        // own lock queue; it must be swept like the ones under .git.
        const gitignoreInit = run(repo, ['init', '--gitignore']);
        assert.equal(gitignoreInit.status, 0, gitignoreInit.stderr);
        writeFileSync(join(repo.root, 'app.js'), 'export const value = 1;\n');
        git(repo, ['add', 'app.js']);
        git(repo, ['commit', '-m', ATTRIBUTION]);

        const common = git(repo, ['rev-parse', '--path-format=absolute', '--git-common-dir']);
        const bak = `${gitPath(repo, 'COMMIT_EDITMSG')}.aimhooman-bak`;
        const gitignoreQueue = join(repo.root, '.gitignore.aimhooman.lock.queue');
        const queues = [
            join(common, 'aimhooman-lifecycle.lock.queue'),
            join(common, 'info', 'exclude.aimhooman.lock.queue'),
            gitignoreQueue,
            join(gitPath(repo, 'hooks'), '.aimhooman-hooks.lock.queue'),
        ];
        assert.ok(existsSync(bak), 'the attribution strip should leave a backup to sweep');
        // Every release now sweeps its own emptied queue, so a normal run leaves
        // none behind. A crashed contender still can; plant the directories a
        // crash would leave so the uninstall sweep below has real work.
        assert.equal(existsSync(gitignoreQueue), false, 'a clean release must not leave a lock queue behind');
        for (const queue of queues) mkdirSync(queue, { recursive: true });

        // A plain uninstall keeps policy state, so it keeps the backup too: that
        // file is the only copy of the lines stripped from the last message.
        const plain = run(repo, ['uninstall']);
        assert.equal(plain.status, 0, plain.stderr);
        assert.ok(existsSync(bak), 'a plain uninstall must not delete the message backup');
        for (const queue of queues) {
            assert.equal(existsSync(queue), false, `${queue} survived uninstall`);
        }

        const reinstalled = run(repo, ['init']);
        assert.equal(reinstalled.status, 0, reinstalled.stderr);
        for (const queue of queues) mkdirSync(queue, { recursive: true });
        const purged = run(repo, ['uninstall', '--purge-state']);
        assert.equal(purged.status, 0, purged.stderr);
        assert.equal(existsSync(bak), false, '--purge-state must remove the message backup');
        for (const queue of queues) {
            assert.equal(existsSync(queue), false, `${queue} survived --purge-state`);
        }
    } finally {
        cleanup(repo);
    }
});

test('--purge-state removes a message backup left in a linked worktree', () => {
    const repo = createRepo('clean');
    const linkedBase = mkdtempSync(join(tmpdir(), 'aim-lifecycle-worktree-'));
    const linked = join(linkedBase, 'linked');
    try {
        git(repo, ['worktree', 'add', '-q', linked, '-b', 'feature']);
        writeFileSync(join(linked, 'app.js'), 'export const value = 1;\n');
        execFileSync('git', ['add', 'app.js'], { cwd: linked, env: repo.env });
        execFileSync('git', ['commit', '-m', ATTRIBUTION], { cwd: linked, env: repo.env });

        // Git writes the message file into the per-worktree git directory, so the
        // backup does not land in the common one the rest of the sweep uses.
        const common = git(repo, ['rev-parse', '--path-format=absolute', '--git-common-dir']);
        const bak = join(common, 'worktrees', 'linked', 'COMMIT_EDITMSG.aimhooman-bak');
        assert.ok(existsSync(bak), 'the linked worktree strip should leave a backup');
        // A commit killed while its message was judged leaves the index it read the tree with.
        const left = [common, dirname(bak)].map((dir) => join(dir, 'aimhooman-index-killed'));
        for (const dir of left) {
            mkdirSync(dir);
            writeFileSync(join(dir, 'index'), 'x');
        }

        // Uninstalling from the main worktree disarms the linked one too, so its
        // residue has to go with it or "state purged" is false.
        const purged = run(repo, ['uninstall', '--purge-state']);
        assert.equal(purged.status, 0, purged.stderr);
        assert.equal(existsSync(bak), false, 'the linked worktree backup survived --purge-state');
        for (const dir of left) assert.equal(existsSync(dir), false, `${dir} survived --purge-state`);
    } finally {
        rmSync(linkedBase, { recursive: true, force: true });
        cleanup(repo);
    }
});

test('a forced move or a recreation of the only branch scans every commit it brings', () => {
    // Git hands reference-transaction a zero old value for a forced update as
    // well as for a creation. The two commits are minted without hooks: the
    // first adds an artifact, the second only a note.
    const repo = createRepo('clean');
    try {
        const branch = git(repo, ['symbolic-ref', '--short', 'HEAD']);
        const base = git(repo, ['rev-parse', 'HEAD']);
        const index = join(repo.home, 'plumbing-index');
        const plumb = (args) => execFileSync('git', args, {
            cwd: repo.root,
            env: { ...repo.env, GIT_INDEX_FILE: index },
            encoding: 'utf8',
        }).trim();
        writeFileSync(join(repo.home, 'blob.json'), '{}\n');
        const blob = git(repo, ['hash-object', '-w', join(repo.home, 'blob.json')]);
        plumb(['read-tree', base]);
        plumb(['update-index', '--add', '--cacheinfo', `100644,${blob},.claude/settings.local.json`]);
        const artifact = git(repo, ['commit-tree', plumb(['write-tree']), '-p', base, '-m', 'Add settings']);
        plumb(['update-index', '--add', '--cacheinfo', `100644,${blob},notes.txt`]);
        const tip = git(repo, ['commit-tree', plumb(['write-tree']), '-p', artifact, '-m', 'Add notes']);

        const moved = spawnSync('git', ['update-ref', `refs/heads/${branch}`, tip], {
            cwd: repo.root, env: repo.env, encoding: 'utf8',
        });
        assert.notEqual(moved.status, 0, 'a forced move of the only branch must scan its commits');
        assert.match(moved.stderr, /claude\.local-settings/);
        assert.equal(git(repo, ['rev-parse', branch]), base);

        // A tag named after the missing branch must not stand in for it.
        git(repo, ['update-ref', `refs/tags/refs/heads/${branch}`, artifact]);
        git(repo, ['update-ref', '-d', `refs/heads/${branch}`]);
        const recreated = spawnSync('git', ['update-ref', `refs/heads/${branch}`, tip], {
            cwd: repo.root, env: repo.env, encoding: 'utf8',
        });
        assert.notEqual(recreated.status, 0, 'recreating the only branch must still scan its commits');
        assert.match(recreated.stderr, /claude\.local-settings/);

        // Nothing guards refs/remotes, so a branch created at a commit one holds
        // still has its tip checked.
        git(repo, ['update-ref', 'refs/remotes/origin/feature', artifact]);
        const fromRemote = spawnSync('git', ['update-ref', `refs/heads/${branch}`, artifact], {
            cwd: repo.root, env: repo.env, encoding: 'utf8',
        });
        assert.notEqual(fromRemote.status, 0, 'the tip of a first branch is always scanned');
        assert.match(fromRemote.stderr, /claude\.local-settings/);
    } finally {
        cleanup(repo);
    }
});

test('a Claude Code worktree staged as a gitlink is kept out of the commit', () => {
    // `claude --worktree` checks out under .claude/worktrees/<name>/; a forced
    // add records it in the parent as a gitlink (mode 160000).
    const repo = createRepo('clean');
    try {
        git(repo, ['worktree', 'add', '-q', '-b', 'feature-x', '.claude/worktrees/feature-x']);
        writeFileSync(join(repo.root, 'README.md'), 'fixture\nchanged\n');
        git(repo, ['add', 'README.md']);
        git(repo, ['add', '-f', '.claude/worktrees/feature-x']);
        assert.match(git(repo, ['ls-files', '-s', '.claude']), /^160000 /);

        const committed = spawnSync('git', ['commit', '-q', '-m', 'Update readme'], {
            cwd: repo.root,
            env: repo.env,
            encoding: 'utf8',
        });
        assert.equal(committed.status, 0, committed.stderr);
        assert.equal(git(repo, ['ls-tree', '-r', '--name-only', 'HEAD']), 'README.md');
    } finally {
        cleanup(repo);
    }
});

test('compliance keeps a review a notice through the final ref guard', () => {
    // pre-commit lets a review through on compliance; the reference-transaction
    // guard must not then veto the same commit.
    const repo = createRepo('compliance');
    try {
        writeFileSync(join(repo.root, 'AGENTS.md'), '# Agent instructions\n');
        git(repo, ['add', 'AGENTS.md']);
        const committed = spawnSync('git', ['commit', '-q', '-m', 'Add agent instructions'], {
            cwd: repo.root,
            env: repo.env,
            encoding: 'utf8',
        });
        assert.equal(committed.status, 0, committed.stderr);
        assert.match(committed.stderr, /REVIEW/);
        assert.equal(git(repo, ['ls-tree', '--name-only', 'HEAD', 'AGENTS.md']), 'AGENTS.md');
    } finally {
        cleanup(repo);
    }
});

test('a plain init keeps the profile this clone chose', () => {
    // The refusals that find a hook missing say to run aimhooman init; doing
    // so must not reset a strict repository to clean.
    const repo = createRepo('strict');
    try {
        const again = run(repo, ['init']);
        assert.equal(again.status, 0, again.stderr);
        const config = JSON.parse(readFileSync(join(repo.root, '.git', 'aimhooman', 'config.json'), 'utf8'));
        assert.equal(config.profile, 'strict');
    } finally {
        cleanup(repo);
    }
});

test('a message changed without hooks has its own review named', () => {
    // pre-commit named the tree's review for the first commit, not the new
    // message an --amend --no-verify gives it.
    const repo = createRepo('clean');
    const gitRun = (args) => spawnSync('git', args, { cwd: repo.root, env: repo.env, encoding: 'utf8' });
    const bot = 'Co-authored-by: helper[bot] <helper[bot]@users.noreply.github.com>';
    try {
        writeFileSync(join(repo.root, 'AGENTS.md'), '# Agent instructions\n');
        git(repo, ['add', 'AGENTS.md']);
        const plain = gitRun(['commit', '-q', '-m', 'Add agent instructions']);
        assert.equal(plain.status, 0, plain.stderr);
        const amended = gitRun(['commit', '-q', '--amend', '--no-verify', '-m', `Add agent instructions\n\n${bot}`]);
        assert.equal(amended.status, 0, amended.stderr);
        assert.match(amended.stderr, /^REVIEW +attribution\.bot-coauthor/m);
    } finally {
        cleanup(repo);
    }
});

test('a review that never passed pre-commit is named once, at the final ref guard', () => {
    // pre-commit is the hook that prints a review, and --no-verify or a
    // cherry-pick never runs it. The final guard lets the commit through on
    // compliance and still says what went through; a rebase or a push of the
    // same commits repeats nothing.
    const repo = createRepo('compliance');
    const remote = mkdtempSync(join(tmpdir(), 'aim-lifecycle-remote-'));
    const gitRun = (args) => spawnSync('git', args, { cwd: repo.root, env: repo.env, encoding: 'utf8' });
    const reviews = (result) => result.stderr.match(/^REVIEW .*\n\s+(\S+)/gm) || [];
    try {
        git(repo, ['init', '-q', '--bare', remote]);
        git(repo, ['remote', 'add', 'origin', remote]);
        writeFileSync(join(repo.root, 'AGENTS.md'), '# Agent instructions\n');
        git(repo, ['add', 'AGENTS.md']);
        const plain = gitRun(['commit', '-q', '-m', 'Add agent instructions']);
        assert.equal(plain.status, 0, plain.stderr);
        assert.equal(reviews(plain).length, 1, `pre-commit names it and the final guard does not repeat it: ${plain.stderr}`);

        writeFileSync(join(repo.root, 'CLAUDE.md'), '# Claude instructions\n');
        git(repo, ['add', 'CLAUDE.md']);
        const skipped = gitRun(['commit', '-q', '--no-verify', '-m', 'Add Claude instructions']);
        assert.equal(skipped.status, 0, skipped.stderr);
        assert.match(skipped.stderr, /^REVIEW +generic\.agent-instructions[^\n]*\n\s+CLAUDE\.md/m);

        const main = git(repo, ['branch', '--show-current']);
        git(repo, ['checkout', '-q', '-b', 'side', 'HEAD~2']);
        writeFileSync(join(repo.root, 'GEMINI.md'), '# Gemini instructions\n');
        git(repo, ['add', 'GEMINI.md']);
        git(repo, ['commit', '-q', '--no-verify', '-m', 'Add Gemini instructions']);
        git(repo, ['checkout', '-q', main]);
        const picked = gitRun(['cherry-pick', 'side']);
        assert.equal(picked.status, 0, picked.stderr);
        assert.match(picked.stderr, /^REVIEW +generic\.agent-instructions[^\n]*\n\s+GEMINI\.md/m);

        // Nor does git am.
        git(repo, ['checkout', '-q', '-b', 'mailed']);
        writeFileSync(join(repo.root, 'AGENTS.md'), '# Agent instructions, mailed\n');
        git(repo, ['add', 'AGENTS.md']);
        git(repo, ['commit', '-q', '--no-verify', '-m', 'Mail agent instructions']);
        const patch = git(repo, ['format-patch', '-1', '--stdout']);
        git(repo, ['checkout', '-q', main]);
        git(repo, ['branch', '-q', '-D', 'mailed']);
        const mailed = spawnSync('git', ['am', '-q'], { cwd: repo.root, env: repo.env, encoding: 'utf8', input: `${patch}\n` });
        assert.equal(mailed.status, 0, mailed.stderr);
        assert.match(mailed.stderr, /^REVIEW +generic\.agent-instructions[^\n]*\n\s+AGENTS\.md/m);

        // A fast-forward onto a branch that already holds the commit repeats nothing.
        git(repo, ['checkout', '-q', '-b', 'held']);
        const heldFile = 'held.txt';
        writeFileSync(join(repo.root, heldFile), 'held\n');
        git(repo, ['add', heldFile]);
        writeFileSync(join(repo.root, 'AGENTS.md'), '# Agent instructions, edited\n');
        git(repo, ['add', 'AGENTS.md']);
        git(repo, ['commit', '-q', '--no-verify', '-m', 'Edit agent instructions']);
        git(repo, ['checkout', '-q', main]);
        const forward = gitRun(['merge', '-q', '--ff-only', 'held']);
        assert.equal(forward.status, 0, forward.stderr);
        assert.equal(reviews(forward).length, 0, forward.stderr);

        git(repo, ['checkout', '-q', '-b', 'later', 'HEAD~1']);
        git(repo, ['commit', '-q', '--allow-empty', '-m', 'later work']);
        git(repo, ['checkout', '-q', main]);
        const rebased = gitRun(['rebase', '-q', 'later']);
        assert.equal(rebased.status, 0, rebased.stderr);
        assert.equal(reviews(rebased).length, 0, rebased.stderr);

        const pushed = gitRun(['push', '-q', 'origin', `HEAD:refs/heads/${main}`]);
        assert.equal(pushed.status, 0, pushed.stderr);
        assert.equal(reviews(pushed).length, 0, pushed.stderr);
    } finally {
        rmSync(remote, { recursive: true, force: true });
        cleanup(repo);
    }
});

function escapeRegExp(value) {
    return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

test('plain init keeping local strict over a clean team policy validates local rule packs strictly', () => {
    const repo = createRepo('strict');
    try {
        writePolicy(repo, 'clean');
        git(repo, ['add', '.aimhooman.json']);
        git(repo, ['-c', 'core.hooksPath=/dev/null', 'commit', '--no-verify', '-q', '-m', 'Add clean project policy']);

        mkdirSync(join(stateDir(repo), 'rules'), { recursive: true });
        writeFileSync(join(stateDir(repo), 'rules', 'broken.json'), '{not valid json');

        // Plain init keeps the clone's strict floor, so malformed local rules fail closed (20) rather than warning.
        const reinit = run(repo, ['init']);
        assert.equal(reinit.status, 20, reinit.stdout + reinit.stderr);
        assert.match(reinit.stderr, /cannot initialise policy/);
    } finally {
        cleanup(repo);
    }
});

test('doctor distinguishes reviewed overrides by newMode and still catches exact duplicates', () => {
    const repo = createRepo('clean');
    try {
        const head = git(repo, ['rev-parse', 'HEAD']);
        const newObjectId = 'a'.repeat(40);
        const baseEntry = {
            target: 'AGENTS.md',
            scope: 'reviewed-instruction',
            head,
            transition: 'staged',
            newObjectId,
        };
        writeFileSync(join(stateDir(repo), 'overrides.json'), JSON.stringify({
            schema_version: 1,
            allow: [
                { ...baseEntry, newMode: '100644' },
                { ...baseEntry, newMode: '100755' },
            ],
            deny: [],
        }));

        const distinct = run(repo, ['doctor']);
        assert.equal(distinct.status, 0, distinct.stdout + distinct.stderr);
        assert.match(distinct.stdout, /ok overrides load \(2 allow, 0 deny\)/);

        writeFileSync(join(stateDir(repo), 'overrides.json'), JSON.stringify({
            schema_version: 1,
            allow: [
                { ...baseEntry, newMode: '100644' },
                { ...baseEntry, newMode: '100644' },
            ],
            deny: [],
        }));
        const duplicate = run(repo, ['doctor']);
        assert.equal(duplicate.status, 20, duplicate.stdout + duplicate.stderr);
        assert.match(duplicate.stdout, /x overrides contain duplicate "AGENTS\.md"/);
    } finally {
        cleanup(repo);
    }
});

test('uninstall --purge-state preserves stateDir, message backups, and temp indexes when restore fails', () => {
    const repo = createRepo('clean');
    try {
        const common = git(repo, ['rev-parse', '--path-format=absolute', '--git-common-dir']);
        const hooks = gitPath(repo, 'hooks');
        const preCommit = join(hooks, 'pre-commit');
        const bak = join(common, 'COMMIT_EDITMSG.aimhooman-bak');
        const indexDir = join(common, 'aimhooman-index-leftover');

        writeFileSync(bak, ATTRIBUTION);
        mkdirSync(indexDir, { recursive: true });
        writeFileSync(join(indexDir, 'index'), 'x');
        // Replace the dispatcher with a foreign hook while keeping a chained backup so uninstall refuses to purge.
        writeFileSync(preCommit, '#!/bin/sh\necho foreign\n', { mode: 0o755 });
        const chainedDir = join(stateDir(repo), 'chained');
        mkdirSync(chainedDir, { recursive: true });
        writeFileSync(join(chainedDir, 'pre-commit'), '#!/bin/sh\necho chained\n', { mode: 0o755 });

        const out = run(repo, ['uninstall', '--purge-state']);
        assert.equal(out.status, 30, out.stdout + out.stderr);
        assert.match(out.stderr, /state NOT purged/);
        assert.ok(existsSync(stateDir(repo)), 'stateDir must remain on failed purge');
        assert.ok(existsSync(bak), 'message backup must remain when state is not purged');
        assert.ok(existsSync(indexDir), 'temp index dir must remain when state is not purged');
    } finally {
        cleanup(repo);
    }
});

test('init rollback leaves pre-existing config.json untouched on hook decline and restores .legacy hooks', () => {
    // Part 1: when hooks installation declines before saveConfig runs, existing config.json bytes stay untouched.
    const declinedRepo = createRepo();
    const sharedHooks = mkdtempSync(join(tmpdir(), 'aim-shared-hooks-'));
    try {
        const state = stateDir(declinedRepo);
        mkdirSync(state, { recursive: true });
        const rawConfig = '{"profile":"clean","gitignore":{"enabled":true,"created":true}}\n';
        const configPath = join(state, 'config.json');
        writeFileSync(configPath, rawConfig);
        git(declinedRepo, ['config', 'core.hooksPath', sharedHooks]);

        const declined = run(declinedRepo, ['init', '--profile', 'strict']);
        assert.equal(declined.status, 20, declined.stdout + declined.stderr);
        assert.equal(readFileSync(configPath, 'utf8'), rawConfig);
    } finally {
        rmSync(sharedHooks, { recursive: true, force: true });
        cleanup(declinedRepo);
    }

    // Part 2: when applyExclude fails after saveConfig runs, config.json (including gitignore) and .legacy hooks restore.
    const rollbackRepo = createRepo();
    try {
        const hooks = gitPath(rollbackRepo, 'hooks');
        const state = stateDir(rollbackRepo);
        mkdirSync(hooks, { recursive: true });
        mkdirSync(join(state, 'chained'), { recursive: true });
        const hookLegacy = join(hooks, 'pre-commit.legacy');
        const chainedLegacy = join(state, 'chained', 'pre-commit.legacy');
        const rawHookLegacy = '#!/bin/sh\necho hook-legacy\n';
        const rawChainedLegacy = '#!/bin/sh\necho chained-legacy\n';
        writeFileSync(hookLegacy, rawHookLegacy, { mode: 0o755 });
        writeFileSync(chainedLegacy, rawChainedLegacy, { mode: 0o755 });

        const rawConfig = '{"profile":"clean","gitignore":{"enabled":true,"created":false}}\n';
        const configPath = join(state, 'config.json');
        writeFileSync(configPath, rawConfig);

        // Corrupt managed markers in regular .git/info/exclude so snapshotFile, installHooks,
        // saveConfig, and .gitignore all succeed before applyExclude(repo.excludeFile) throws.
        const exclude = gitPath(rollbackRepo, 'info/exclude');
        mkdirSync(join(rollbackRepo.root, '.git', 'info'), { recursive: true });
        const brokenExclude = '# >>> aimhooman managed excludes (do not edit by hand)\n.claude.json\n';
        writeFileSync(exclude, brokenExclude);

        const failed = run(rollbackRepo, ['init', '--profile', 'strict']);
        assert.equal(failed.status, 30, failed.stdout + failed.stderr);
        assert.match(failed.stderr, /prior files were restored/);
        assert.equal(readFileSync(configPath, 'utf8'), rawConfig);
        assert.equal(readFileSync(exclude, 'utf8'), brokenExclude);
        assert.equal(readFileSync(hookLegacy, 'utf8'), rawHookLegacy);
        assert.equal(readFileSync(chainedLegacy, 'utf8'), rawChainedLegacy);
    } finally {
        cleanup(rollbackRepo);
    }
});

test('init --global rollback reads raw global config without writing included hooksPath into gitconfig', () => {
    const repo = createRepo();
    try {
        const globalConfig = join(repo.home, '.gitconfig');
        repo.env = { ...repo.env, USERPROFILE: repo.home, GIT_CONFIG_GLOBAL: globalConfig };
        const included = join(repo.home, 'included.gitconfig');
        const globalAimHooks = join(repo.home, '.aimhooman', 'hooks');
        writeFileSync(included, `[core]\n\thooksPath = ${globalAimHooks.replace(/\\/g, '/')}\n`);
        const rawGitconfig = `[include]\n\tpath = ${included.replace(/\\/g, '/')}\n`;
        writeFileSync(globalConfig, rawGitconfig);

        // Pre-create a stale lock file next to ~/.gitconfig so installGlobalHooks writes all 5
        // dispatchers and then `git config --global` fails, exercising the post-install rollback.
        writeFileSync(`${globalConfig}.lock`, 'held\n');
        const failed = run(repo, ['init', '--global', '--yes']);
        assert.equal(failed.status, 30, failed.stdout + failed.stderr);
        assert.doesNotMatch(failed.stderr, /rollback incomplete/);
        assert.equal(readFileSync(globalConfig, 'utf8'), rawGitconfig);
        assert.equal(existsSync(join(globalAimHooks, 'pre-commit')), false, 'global hooks rolled back');
    } finally {
        cleanup(repo);
    }
});

test('fix --apply restores a pre-existing backup and removes a newly created backup when target write fails', () => {
    if (process.platform === 'win32' || process.getuid?.() === 0) return;
    const repo = createRepo('strict');
    const roDir = join(repo.root, 'ro-target');
    const linkDir = join(repo.root, 'writable-link');
    try {
        mkdirSync(roDir, { recursive: true });
        mkdirSync(linkDir, { recursive: true });
        const target = join(roDir, 'MSG');
        const link = join(linkDir, 'MSG');
        const msg = 'feat: ship\n\nCo-authored-by: Claude <noreply@anthropic.com>\n';
        writeFileSync(target, msg);
        symlinkSync(target, link);
        chmodSync(roDir, 0o555);

        // Case 1: no prior backup -> failed target write removes the newly created backup.
        const first = run(repo, ['fix', '--message', link, '--apply']);
        assert.equal(first.status, 30, first.stdout + first.stderr);
        assert.equal(existsSync(`${link}.aimhooman-bak`), false);

        // Case 2: pre-existing backup -> failed target write restores the original backup bytes.
        writeFileSync(`${link}.aimhooman-bak`, 'prior backup content\n');
        const second = run(repo, ['fix', '--message', link, '--apply']);
        assert.equal(second.status, 30, second.stdout + second.stderr);
        assert.equal(readFileSync(`${link}.aimhooman-bak`, 'utf8'), 'prior backup content\n');
    } finally {
        try { chmodSync(roDir, 0o755); } catch { /* ignore */ }
        cleanup(repo);
    }
});
