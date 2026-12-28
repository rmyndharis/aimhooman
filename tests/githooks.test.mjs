import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
    existsSync,
    chmodSync,
    copyFileSync,
    mkdtempSync,
    mkdirSync,
    readFileSync,
    renameSync,
    rmSync,
    symlinkSync,
    statSync,
    writeFileSync,
    appendFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { pathToFileURL } from 'node:url';
import { basename, delimiter, dirname, isAbsolute, join } from 'node:path';
import {
    hookDiagnostics,
    hookFileExecutable,
    hookPathForShell,
    installGlobalHooks,
    installHooks,
    installedHooks,
    MESSAGE_ANCHOR_ERE,
    pathCommandReachable,
    remainingDispatchers,
    uninstallGlobalHooks,
    uninstallHooks,
} from '../src/githooks.mjs';
import { openRepo } from '../src/gitx.mjs';
import { saveConfig } from '../src/state.mjs';

const CLI = join(process.cwd(), 'bin/aimhooman.mjs');

function windowsCommands(name) {
    try {
        return execFileSync('where.exe', [name], { encoding: 'utf8' })
            .split(/\r?\n/)
            .filter(Boolean);
    } catch {
        return [];
    }
}

function resolveHookShell() {
    if (process.platform !== 'win32') return '/bin/sh';
    for (const gitPath of windowsCommands('git.exe')) {
        const gitDirectory = dirname(gitPath);
        const root = ['bin', 'cmd'].includes(basename(gitDirectory).toLowerCase())
            ? dirname(gitDirectory)
            : gitDirectory;
        for (const candidate of [join(root, 'bin', 'sh.exe'), join(root, 'usr', 'bin', 'sh.exe')]) {
            if (existsSync(candidate)) return candidate;
        }
    }
    const direct = windowsCommands('sh.exe').find((path) => existsSync(path));
    if (direct) return direct;
    throw new Error('Git for Windows sh.exe is required to execute generated hook tests');
}

const HOOK_SHELL = resolveHookShell();

function shellArgumentPath(path) {
    return process.platform === 'win32' ? path.replace(/\\/g, '/') : path;
}

function comparableHookPath(path) {
    const normalized = String(path).replace(/\\/g, '/');
    return process.platform === 'win32' ? normalized.toLowerCase() : normalized;
}

function git(cwd, args) {
    return execFileSync('git', args, { cwd, encoding: 'utf8' }).trim();
}

function makeRepo(base) {
    const root = join(base, 'repo');
    mkdirSync(root);
    git(root, ['init', '-q']);
    git(root, ['config', 'user.email', 'test@example.com']);
    git(root, ['config', 'user.name', 'Test']);
    writeFileSync(join(root, 'README.md'), 'initial\n');
    git(root, ['add', 'README.md']);
    git(root, ['commit', '-q', '-m', 'initial']);
    return root;
}

function isolatedGitConfig(base, fn) {
    const oldGlobal = process.env.GIT_CONFIG_GLOBAL;
    const oldNoSystem = process.env.GIT_CONFIG_NOSYSTEM;
    process.env.GIT_CONFIG_GLOBAL = join(base, 'global.gitconfig');
    process.env.GIT_CONFIG_NOSYSTEM = '1';
    try {
        return fn();
    } finally {
        if (oldGlobal === undefined) delete process.env.GIT_CONFIG_GLOBAL;
        else process.env.GIT_CONFIG_GLOBAL = oldGlobal;
        if (oldNoSystem === undefined) delete process.env.GIT_CONFIG_NOSYSTEM;
        else process.env.GIT_CONFIG_NOSYSTEM = oldNoSystem;
    }
}

test('linked worktree uses common hooks and preserves/restores an existing hook', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-hooks-worktree-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            const linked = join(base, 'linked');
            git(root, ['worktree', 'add', '-q', '-b', 'linked-test', linked]);

            const repo = openRepo(linked);
            const effective = git(linked, ['rev-parse', '--path-format=absolute', '--git-path', 'hooks']);
            const oldHook = '#!/bin/sh\necho existing\n';
            mkdirSync(effective, { recursive: true });
            writeFileSync(join(effective, 'pre-commit'), oldHook, { mode: 0o644 });
            chmodSync(join(effective, 'pre-commit'), 0o644);
            const originalMode = statSync(join(effective, 'pre-commit')).mode & 0o777;

            const installed = installHooks(repo, '/tmp/aimhooman-cli.mjs');
            assert.deepEqual(installed.installed, ['commit-msg', 'pre-commit', 'pre-merge-commit', 'pre-push', 'reference-transaction']);
            assert.deepEqual(installed.chained, ['pre-commit']);
            assert.equal(hookFileExecutable(statSync(join(effective, 'pre-commit'))), true);
            assert.ok(existsSync(join(root, '.git/hooks/pre-commit')));
            assert.equal(existsSync(join(repo.gitDir, 'hooks/pre-commit')), false);
            assert.equal(
                readFileSync(join(root, '.git/aimhooman/chained/pre-commit'), 'utf8'),
                oldHook
            );
            assert.equal(
                statSync(join(root, '.git/aimhooman/chained/pre-commit')).mode & 0o777,
                originalMode,
            );

            const uninstalled = uninstallHooks(repo);
            assert.deepEqual(uninstalled.removed, ['commit-msg', 'pre-commit', 'pre-merge-commit', 'pre-push', 'reference-transaction']);
            assert.deepEqual(uninstalled.restored, ['pre-commit']);
            assert.equal(readFileSync(join(effective, 'pre-commit'), 'utf8'), oldHook);
            assert.equal(
                hookFileExecutable(statSync(join(effective, 'pre-commit'))),
                process.platform === 'win32',
            );
            assert.equal(statSync(join(effective, 'pre-commit')).mode & 0o777, originalMode);
            assert.equal(existsSync(join(effective, 'commit-msg')), false);
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

// git prints --show-toplevel and --absolute-git-dir already resolved, but
// --git-common-dir comes back relative from a subdirectory, and resolving it
// against the caller's spelling put a symlinked spelling into stateDir. The
// chained path baked into the dispatchers then stopped matching the one
// recomputed for the diagnostic, and every hook read as belonging to another
// repository. A hooksPath inside .git takes the insideGitDir shortcut and never
// notices, so this needs one outside it.
test('a symlinked cwd spelling keeps hooks under an excluded core.hooksPath owned', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-hooks-spelling-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            mkdirSync(join(root, '.hooks'));
            mkdirSync(join(root, 'sub'));
            writeFileSync(join(root, '.gitignore'), '.hooks/\n');
            git(root, ['add', '.gitignore']);
            git(root, ['commit', '-q', '-m', 'exclude hooks path']);
            git(root, ['config', '--local', 'core.hooksPath', join(root, '.hooks')]);

            // git's own spelling of the root, so the fixture's spelling of tmp
            // (a firmlink on macOS) is not what is under test here.
            const canonical = git(root, ['rev-parse', '--show-toplevel']);
            installHooks(openRepo(canonical), CLI);
            const owned = installedHooks(openRepo(canonical));
            assert.ok(owned.includes('pre-commit'));

            // Only --git-common-dir comes back relative, and only from below the
            // root, so both probes have to run in a subdirectory.
            const linked = join(base, 'linked');
            symlinkSync(canonical, linked);
            assert.deepEqual(installedHooks(openRepo(join(canonical, 'sub'))), owned);
            assert.deepEqual(installedHooks(openRepo(join(linked, 'sub'))), owned);
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

// The ownership check reads the chained path back out of the dispatcher, and
// the ^CHAINED=(.*)$ it used stops at a newline or carriage return — JS excludes
// both from `.`. A repository path containing one made a dispatcher written
// seconds earlier read as belonging to another repository, so init refused. A
// hooks path inside .git takes the insideGitDir shortcut, so this needs one
// outside it. Windows forbids these characters in a path entirely.
test('hooks stay owned when the repository path contains a newline', (t) => {
    if (process.platform === 'win32') return t.skip('Windows paths cannot contain a newline');
    const base = mkdtempSync(join(tmpdir(), 'aim-hooks-newline-'));
    try {
        isolatedGitConfig(base, () => {
            const root = join(base, 're\npo');
            mkdirSync(root);
            git(root, ['init', '-q']);
            git(root, ['config', 'user.email', 'test@example.com']);
            git(root, ['config', 'user.name', 'Test']);
            mkdirSync(join(root, '.hooks'));
            writeFileSync(join(root, '.gitignore'), '.hooks/\n');
            writeFileSync(join(root, 'README.md'), 'initial\n');
            git(root, ['add', '.gitignore', 'README.md']);
            git(root, ['commit', '-q', '-m', 'initial']);
            git(root, ['config', '--local', 'core.hooksPath', join(root, '.hooks')]);

            const repo = openRepo(git(root, ['rev-parse', '--show-toplevel']));
            installHooks(repo, CLI);
            assert.ok(installedHooks(repo).includes('pre-commit'));
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('uninstall --purge-state keeps state when a chained predecessor backup is unrestored', () => {
    // Guards the data-loss path: a per-hook restore failure leaves the user's
    // original hook existing only in <stateDir>/chained, so --purge-state must
    // NOT wipe stateDir or the original is destroyed irrecoverably.
    const base = mkdtempSync(join(tmpdir(), 'aim-purge-guard-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            const hooks = join(root, '.git', 'hooks');
            mkdirSync(hooks, { recursive: true });
            const foreign = '#!/bin/sh\necho foreign\n';
            writeFileSync(join(hooks, 'pre-commit'), foreign, { mode: 0o755 });
            execFileSync(process.execPath, [CLI, 'init'], { cwd: root });
            const chainedPre = join(root, '.git', 'aimhooman', 'chained', 'pre-commit');
            assert.ok(existsSync(chainedPre), 'chained backup created on install');
            // Simulate the post-failure state: the live aimhooman dispatcher is
            // gone while the chained backup remains, so the only copy of the
            // user's original hook is that backup. uninstallHooks skips the
            // missing live hook, leaving the backup orphaned.
            rmSync(join(hooks, 'pre-commit'), { force: true });
            const result = spawnSync(process.execPath, [CLI, 'uninstall', '--purge-state'], {
                cwd: root, encoding: 'utf8',
            });
            assert.equal(result.status, 30);
            assert.match(result.stderr, /state NOT purged/);
            assert.match(result.stderr, /unrestored/);
            // The user's original hook (the chained backup) survives the purge.
            assert.ok(existsSync(chainedPre), 'chained backup preserved, not purged');
            assert.equal(readFileSync(chainedPre, 'utf8'), foreign);
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('installedHooks executable and reachable filters are load-bearing', () => {
    // A mutation dropping `&& hook.executable && hook.reachable` from
    // installedHooks would let a strict repo commit past a non-executable or
    // unreachable dispatcher (the strict PreToolUse guard treats a hook listed
    // by installedHooks as present). Pin both filters.
    const base = mkdtempSync(join(tmpdir(), 'aim-installed-filters-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            execFileSync(process.execPath, [CLI, 'init', '--profile', 'strict'], { cwd: root });
            assert.ok(installedHooks(openRepo(root)).includes('pre-commit'));
            // (a) POSIX honors execute bits; Windows treats a regular hook file
            // as executable because its filesystem does not preserve that mode.
            if (process.platform === 'win32') {
                assert.ok(installedHooks(openRepo(root)).includes('pre-commit'));
            } else {
                chmodSync(join(root, '.git', 'hooks', 'pre-commit'), 0o644);
                assert.ok(
                    !installedHooks(openRepo(root)).includes('pre-commit'),
                    'a non-executable dispatcher must not count as installed',
                );
            }
            // (b) a dispatcher whose embedded cliPath is unreachable is not installed
            const root2 = join(base, 'repo2');
            mkdirSync(root2);
            git(root2, ['init', '-q']);
            git(root2, ['config', 'user.email', 'test@example.com']);
            git(root2, ['config', 'user.name', 'Test']);
            writeFileSync(join(root2, 'README.md'), 'x\n');
            git(root2, ['add', 'README.md']);
            git(root2, ['commit', '-q', '-m', 'x']);
            installHooks(openRepo(root2), '/does/not/exist/aimhooman.mjs');
            assert.ok(
                !installedHooks(openRepo(root2)).includes('pre-commit'),
                'a dispatcher with an unreachable cliPath must not count as installed',
            );
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('install/uninstall honors a local-scope core.hooksPath once it is excluded', () => {
    // A team may set core.hooksPath at local scope to a worktree hooks dir.
    // A worktree hooks path is repository content in waiting (the next
    // `git add` would stage the dispatcher's machine-local paths), so install
    // refuses until the path is excluded — proving the team intends it to stay
    // local. Once excluded, install writes dispatchers there (not .git/hooks),
    // status finds them, and uninstall removes them.
    const base = mkdtempSync(join(tmpdir(), 'aim-local-hookspath-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            const custom = join(root, '.team-hooks');
            mkdirSync(custom, { recursive: true });
            git(root, ['config', '--local', 'core.hooksPath', custom]);

            // Before exclude: refused, treated as worktree content that Git will
            // track. No dispatcher written; the worktree stays clean.
            const refused = installHooks(openRepo(root), CLI);
            assert.equal(refused.shared, true, 'untracked worktree hooksPath is shared until excluded');
            assert.deepEqual(refused.installed, []);
            assert.equal(existsSync(join(custom, 'pre-commit')), false);
            assert.match(refused.warnings.join('\n'), /worktree/);

            // Exclude it, then install proceeds.
            appendFileSync(join(root, '.git', 'info', 'exclude'), '.team-hooks/\n');
            installHooks(openRepo(root), CLI);
            assert.ok(existsSync(join(custom, 'pre-commit')), 'dispatcher written to the excluded hooksPath');
            assert.equal(existsSync(join(root, '.git', 'hooks', 'pre-commit')), false);
            assert.ok(installedHooks(openRepo(root)).includes('pre-commit'));
            const uninstalled = uninstallHooks(openRepo(root));
            assert.deepEqual(uninstalled.removed, ['commit-msg', 'pre-commit', 'pre-merge-commit', 'pre-push', 'reference-transaction']);
            assert.equal(existsSync(join(custom, 'pre-commit')), false);
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

// B10-F2: an UNTRACKED worktree hooksPath (a freshly created `.husky` before the
// first commit) is repository content in waiting — the next `git add` would
// stage the dispatcher's machine-local absolute CLI/Node/PATH into history.
// aimhooman must refuse to install into it until the team excludes the path.
// The guard used to check only whether the path was already tracked, so an
// untracked `.husky` got a dispatcher and a later `git add -A && git commit`
// landed machine-local paths in the repo.
test('an untracked worktree hooksPath is refused until excluded', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-untracked-hookspath-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            const custom = join(root, '.husky');
            mkdirSync(custom, { recursive: true });
            git(root, ['config', '--local', 'core.hooksPath', custom]);

            // Refused: worktree content, not excluded. No dispatcher, clean tree.
            const refused = installHooks(openRepo(root), CLI);
            assert.equal(refused.shared, true, 'untracked worktree hooksPath is shared until excluded');
            assert.deepEqual(refused.installed, []);
            assert.equal(existsSync(join(custom, 'pre-commit')), false);
            assert.match(refused.warnings.join('\n'), /worktree/);
            assert.equal(git(root, ['status', '--short']), '', 'refusal must not dirty the worktree');

            // A subsequent `git add -A` must not stage any dispatcher, because none
            // was written; that is how machine-local paths reached the repo before.
            git(root, ['add', '-A']);
            assert.equal(git(root, ['status', '--short', '--untracked-files=all']), '');
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

const MANAGED_NAMES = ['commit-msg', 'pre-commit', 'pre-merge-commit', 'pre-push', 'reference-transaction'];

test('a renamed repository still owns the dispatchers inside its own .git', () => {
    // The dispatcher bakes absolute paths, so moving the repository changes the
    // baked CHAINED value. The SHA-256 fingerprint still proves the file is ours,
    // and no second repository can own a file under this .git, so a stale path
    // string must not overrule it. Renaming a directory is ordinary work.
    const base = mkdtempSync(join(tmpdir(), 'aim-hooks-moved-repo-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            installHooks(openRepo(root), CLI);
            const moved = join(base, 'moved');
            renameSync(root, moved);

            const repo = openRepo(moved);
            assert.deepEqual(installedHooks(repo), MANAGED_NAMES, 'a moved repo still recognises its own guard');

            // init must be able to re-pin: it is the remedy every message names.
            const reinstalled = installHooks(openRepo(moved), CLI);
            assert.deepEqual(reinstalled.installed, MANAGED_NAMES);
            assert.deepEqual(reinstalled.warnings, []);

            const rep = uninstallHooks(openRepo(moved));
            assert.deepEqual(rep.removed, MANAGED_NAMES, 'a moved repo can still let itself out');
            assert.deepEqual(rep.warnings, []);
            const hooks = git(moved, ['rev-parse', '--path-format=absolute', '--git-path', 'hooks']);
            for (const name of MANAGED_NAMES) {
                assert.equal(existsSync(join(hooks, name)), false, name);
            }
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('doctor reports dispatchers a moved repository left on its old path until init re-pins them', () => {
    // The guard keeps running after a move, but the chained hook and the
    // compile cache it names are still under the old path, so the user's own
    // hook silently stops.
    const base = mkdtempSync(join(tmpdir(), 'aim-hooks-moved-stale-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            const hooks = git(root, ['rev-parse', '--path-format=absolute', '--git-path', 'hooks']);
            writeFileSync(join(hooks, 'pre-commit'), '#!/bin/sh\necho "user hook ran"\n', { mode: 0o755 });
            execFileSync(process.execPath, [CLI, 'init'], { cwd: root });
            const moved = join(base, 'moved');
            renameSync(root, moved);

            assert.ok(hookDiagnostics(openRepo(moved)).every((hook) => hook.stale), 'every dispatcher names the old path');
            assert.deepEqual(installedHooks(openRepo(moved)), MANAGED_NAMES, 'a stale dispatcher still guards');
            const doctor = spawnSync(process.execPath, [CLI, 'doctor'], { cwd: moved, encoding: 'utf8' });
            assert.equal(doctor.status, 20, doctor.stdout);
            assert.match(doctor.stdout, /^x pre-commit hook: .*run: aimhooman init/m);

            execFileSync(process.execPath, [CLI, 'init'], { cwd: moved });
            assert.ok(hookDiagnostics(openRepo(moved)).every((hook) => !hook.stale));
            const healthy = spawnSync(process.execPath, [CLI, 'doctor'], { cwd: moved, encoding: 'utf8' });
            assert.equal(healthy.status, 0, healthy.stdout);
            writeFileSync(join(moved, 'README.md'), 'changed\n');
            git(moved, ['add', 'README.md']);
            const commit = spawnSync('git', ['commit', '-q', '-m', 'after the move'], { cwd: moved, encoding: 'utf8' });
            assert.equal(commit.status, 0, commit.stderr);
            assert.match(commit.stderr, /user hook ran/, 'the chained hook runs again');
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('a tracked hooks directory is treated as shared and never modified', () => {
    // husky and the vanilla .githooks pattern commit their hook scripts. Writing
    // a dispatcher into one stages this machine's absolute CLI, Node, and PATH
    // for the whole team: the hook dies for everyone else, and the PATH alone
    // discloses the developer's home directory and installed tooling.
    const base = mkdtempSync(join(tmpdir(), 'aim-tracked-hookspath-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            const custom = join(root, '.husky');
            const teamHook = '#!/bin/sh\necho team pre-commit\n';
            mkdirSync(custom, { recursive: true });
            writeFileSync(join(custom, 'pre-commit'), teamHook);
            git(root, ['add', '-A', '.husky']);
            git(root, ['commit', '-q', '-m', 'add team hooks']);
            git(root, ['config', '--local', 'core.hooksPath', custom]);

            const result = installHooks(openRepo(root), CLI);
            assert.equal(result.shared, true, 'a tracked hooks directory is not ours to write to');
            assert.deepEqual(result.installed, []);
            assert.match(result.warnings.join('\n'), /tracked/);
            assert.equal(readFileSync(join(custom, 'pre-commit'), 'utf8'), teamHook);
            assert.equal(existsSync(join(custom, 'reference-transaction')), false);
            assert.equal(git(root, ['status', '--short']), '', 'init must not dirty the worktree');
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('local install and uninstall never modify a globally configured hooks path', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-hooks-global-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            const shared = join(base, 'shared-hooks');
            mkdirSync(shared);
            const dispatcher = '#!/bin/sh\n# aimhooman-managed hook (pre-commit)\necho global\n';
            writeFileSync(join(shared, 'pre-commit'), dispatcher, { mode: 0o755 });
            git(root, ['config', '--global', 'core.hooksPath', shared]);

            const repo = openRepo(root);
            const installed = installHooks(repo, '/tmp/local-cli.mjs');
            assert.deepEqual(installed.installed, []);
            assert.match(installed.warnings.join('\n'), /global scope.*not modified/);
            assert.equal(readFileSync(join(shared, 'pre-commit'), 'utf8'), dispatcher);
            assert.equal(existsSync(join(shared, 'commit-msg')), false);
            assert.deepEqual(installedHooks(repo), []);

            const uninstalled = uninstallHooks(repo);
            assert.deepEqual(uninstalled.removed, []);
            assert.match(uninstalled.warnings.join('\n'), /global scope.*not modified/);
            assert.equal(readFileSync(join(shared, 'pre-commit'), 'utf8'), dispatcher);
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('managed hook integrity and command reachability are verified', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-hooks-integrity-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            const repo = openRepo(root);
            const hooks = git(root, ['rev-parse', '--path-format=absolute', '--git-path', 'hooks']);
            installHooks(repo, CLI);

            assert.deepEqual(installedHooks(repo), ['commit-msg', 'pre-commit', 'pre-merge-commit', 'pre-push', 'reference-transaction']);
            for (const diagnostic of hookDiagnostics(repo)) {
                assert.equal(diagnostic.managed, true, diagnostic.reason);
                assert.equal(diagnostic.reachable, true, diagnostic.reason);
                assert.equal(diagnostic.version, 2);
                assert.equal(diagnostic.nodePath, process.execPath);
                assert.match(diagnostic.fingerprint, /^[a-f0-9]{64}$/);
            }

            const precommit = join(hooks, 'pre-commit');
            writeFileSync(precommit, readFileSync(precommit, 'utf8') + 'if then\n');
            chmodSync(precommit, 0o755);
            assert.deepEqual(installedHooks(repo), ['commit-msg', 'pre-merge-commit', 'pre-push', 'reference-transaction']);
            assert.match(
                hookDiagnostics(repo).find((hook) => hook.name === 'pre-commit').reason,
                /fingerprint/
            );

            writeFileSync(
                precommit,
                '#!/bin/sh\n# aimhooman-managed hook (pre-commit)\nexit 0\n',
                { mode: 0o755 }
            );
            chmodSync(precommit, 0o755);
            assert.deepEqual(installedHooks(repo), ['commit-msg', 'pre-merge-commit', 'pre-push', 'reference-transaction']);
            assert.equal(
                hookDiagnostics(repo).find((hook) => hook.name === 'pre-commit').managed,
                false
            );
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('a dispatcher an earlier release wrote is reported, and still guards', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-hooks-outdated-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            const repo = openRepo(root);
            const hooks = git(root, ['rev-parse', '--path-format=absolute', '--git-path', 'hooks']);
            installHooks(repo, CLI);
            assert.deepEqual(hookDiagnostics(repo, { compare: true }).map((hook) => hook.outdated), [false, false, false, false, false]);
            assert.deepEqual(hookDiagnostics(repo).map((hook) => hook.outdated), [false, false, false, false, false], 'not compared unless asked');

            // The header and fingerprint of an old file describe that file, so both stay valid.
            const precommit = join(hooks, 'pre-commit');
            const placeholder = '0'.repeat(64);
            const older = readFileSync(precommit, 'utf8')
                .replace(/^# aimhooman-hook-fingerprint: .*$/m, `# aimhooman-hook-fingerprint: ${placeholder}`)
                .replace('# Managed by aimhooman. Remove with: aimhooman uninstall\n', '');
            writeFileSync(precommit, older.replace(placeholder, createHash('sha256').update(older).digest('hex')), { mode: 0o755 });
            chmodSync(precommit, 0o755);

            assert.equal(hookDiagnostics(repo).find((hook) => hook.name === 'pre-commit').outdated, false, 'not compared unless asked');
            const diagnostics = hookDiagnostics(repo, { compare: true });
            const found = diagnostics.find((hook) => hook.name === 'pre-commit');
            assert.equal(found.managed, true);
            assert.equal(found.reachable, true);
            assert.equal(found.outdated, true);
            assert.equal(found.stale, false);
            assert.equal(found.reason, 'written by an earlier release; run: aimhooman init');
            assert.deepEqual(diagnostics.filter((hook) => hook.outdated).map((hook) => hook.name), ['pre-commit']);
            assert.ok(installedHooks(repo).includes('pre-commit'), 'it keeps guarding');

            installHooks(repo, CLI);
            assert.equal(hookDiagnostics(repo, { compare: true }).some((hook) => hook.outdated), false);
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('a self-consistent unknown hook format is preserved as foreign content', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-hooks-unknown-format-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            const repo = openRepo(root);
            const hooks = git(root, ['rev-parse', '--path-format=absolute', '--git-path', 'hooks']);
            const placeholder = '0'.repeat(64);
            const template = `#!/bin/sh -p\n` +
                '# aimhooman-managed hook (pre-commit)\n' +
                '# aimhooman-hook-version: 999\n' +
                `# aimhooman-hook-fingerprint: ${placeholder}\n` +
                '# aimhooman-cli-base64url: L3RtcC9mb3JlaWdu\n' +
                'exit 0\n';
            const fingerprint = createHash('sha256').update(template).digest('hex');
            const foreign = template.replace(placeholder, fingerprint);
            writeFileSync(join(hooks, 'pre-commit'), foreign, { mode: 0o755 });
            chmodSync(join(hooks, 'pre-commit'), 0o755);

            const report = installHooks(repo, CLI);
            assert.deepEqual(report.chained, ['pre-commit']);
            assert.equal(
                readFileSync(join(repo.stateDir, 'chained', 'pre-commit'), 'utf8'),
                foreign,
            );
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('Windows treats a regular managed hook as executable without POSIX mode bits', () => {
    const regularWithoutExecuteBits = { isFile: () => true, mode: 0o644 };
    assert.equal(hookFileExecutable(regularWithoutExecuteBits, 'win32'), true);
    assert.equal(hookFileExecutable(regularWithoutExecuteBits, 'linux'), false);
    assert.equal(hookFileExecutable({ isFile: () => false, mode: 0o755 }, 'win32'), false);
});

test('Windows hook PATH values are rendered for Git Bash without trusting runtime PATH', () => {
    assert.equal(
        hookPathForShell(
            'C:\\Program Files\\Git\\cmd;D:\\tool chain\\bin;\\\\server\\share\\bin;/usr/bin',
            'win32',
        ),
        '/c/Program Files/Git/cmd:/d/tool chain/bin://server/share/bin:/usr/bin',
    );
    assert.equal(
        hookPathForShell('\\\\?\\C:\\trusted\\bin;\\\\?\\UNC\\host\\share\\bin', 'win32'),
        '/c/trusted/bin://host/share/bin',
    );
    assert.equal(hookPathForShell('/usr/local/bin:/usr/bin', 'linux'), '/usr/local/bin:/usr/bin');
});

test('Windows Git reachability does not accept shell-only batch shims', () => {
    const directory = mkdtempSync(join(tmpdir(), 'aim-hooks-win-git-path-'));
    try {
        for (const name of ['git', 'git.cmd', 'git.bat']) writeFileSync(join(directory, name), '');
        assert.equal(pathCommandReachable('git', directory, 'win32'), false);
        writeFileSync(join(directory, 'git.exe'), '');
        assert.equal(pathCommandReachable('git', directory, 'win32'), true);
    } finally {
        rmSync(directory, { recursive: true, force: true });
    }
});

test('generated dispatchers use builtin ref capture and accept safe Git updates', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-hooks-shell-path-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            const hooks = git(root, ['rev-parse', '--path-format=absolute', '--git-path', 'hooks']);
            execFileSync(process.execPath, [CLI, 'init', '--profile', 'strict'], { cwd: root });
            const referenceHook = readFileSync(join(hooks, 'reference-transaction'), 'utf8');
            assert.match(referenceHook, /while IFS= read -r AIMHOOMAN_REF_UPDATE/);
            assert.doesNotMatch(referenceHook, /while AIMHOOMAN_REF_UPDATE=/);
            assert.doesNotMatch(referenceHook, /PATH="\$AIMHOOMAN_PATH" cat/);
            // committed/aborted short-circuit before the Node spawn, so an ordinary
            // commit does not pay a cold start for a phase refcheck only no-ops.
            assert.match(referenceHook, /case "\$1" in committed\|aborted\) exit 0 ;; esac/);
            // A preparing phase, like a prepared transaction that moves
            // neither a branch nor HEAD to a commit (ORIG_HEAD, tags,
            // remote-tracking refs, a symbolic HEAD), carries nothing refcheck
            // scans, so it exits before the Node spawn too — but only after a
            // presence check proves the guard dispatchers were not wiped
            // mid-operation, keeping the tamper evidence the CLI check gave.
            assert.match(referenceHook, /preparing\) AIMHOOMAN_SCAN= ;;/);
            assert.match(referenceHook, /\*" ref:"\*" HEAD"\) ;;\n\s+\*refs\/heads\/\*\|\*" HEAD"\) AIMHOOMAN_SCAN=1 ;;/);
            assert.match(referenceHook, /for AIMHOOMAN_GUARD in pre-commit pre-merge-commit commit-msg reference-transaction/);
            // The presence loop's dirname must run under the pinned PATH like
            // the commit-msg filter does: a GUI client's minimal PATH would
            // otherwise fail the substitution and read as wiped guards.
            assert.match(referenceHook, /AIMHOOMAN_HOOKS=\$\(PATH="\$AIMHOOMAN_PATH" dirname "\$0"\)\n/);
            assert.match(referenceHook, /\[ -x "\$AIMHOOMAN_HOOKS\/\$AIMHOOMAN_GUARD" \]/);
            // The dispatcher exports a V8 compile cache rooted in per-install
            // state, so repeated hook spawns skip module recompilation and
            // --purge-state removes the cache along with the rest of the state.
            const compileCache = join(openRepo(root).stateDir, 'compile-cache');
            assert.ok(
                referenceHook.includes(`AIMHOOMAN_COMPILE_CACHE='${compileCache}'`),
                'reference-transaction dispatcher must point NODE_COMPILE_CACHE at the state directory',
            );
            assert.match(referenceHook, /NODE_COMPILE_CACHE=\$AIMHOOMAN_COMPILE_CACHE/);

            writeFileSync(join(root, 'safe.txt'), 'safe\n');
            git(root, ['add', 'safe.txt']);
            const commit = spawnSync('git', ['commit', '-m', 'safe update'], {
                cwd: root,
                encoding: 'utf8',
            });
            assert.equal(commit.status, 0, commit.stderr);
            assert.doesNotMatch(commit.stderr, /command not found/);
            // The hook spawns above prove the export works end to end: Node
            // created the cache directory and filled it on a plain commit.
            assert.ok(existsSync(compileCache), 'hook spawns must create the compile cache directory');

            const update = spawnSync('git', [
                'update-ref', 'refs/tags/shell-path-smoke', 'HEAD',
            ], { cwd: root, encoding: 'utf8' });
            assert.equal(update.status, 0, update.stderr);
            assert.doesNotMatch(update.stderr, /command not found/);
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('a branch-free reference transaction still notices wiped dispatchers', () => {
    // The prepared pre-filter skips the Node spawn for payloads that move no
    // branch or HEAD — but it must not lose the tamper evidence the CLI check
    // gave. A hook manager deleting dispatchers during a tag operation is
    // answered with a stop, not silence, because after a full wipe no later
    // hook exists to raise the alarm.
    const base = mkdtempSync(join(tmpdir(), 'aim-hooks-wipe-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            const hooks = git(root, ['rev-parse', '--path-format=absolute', '--git-path', 'hooks']);
            execFileSync(process.execPath, [CLI, 'init'], { cwd: root });

            // A benign tag first: the pre-filter path exits cleanly.
            const benign = spawnSync('git', ['tag', 'v0'], { cwd: root, encoding: 'utf8' });
            assert.equal(benign.status, 0, benign.stderr);

            // A hook manager wipes a dispatcher; the next branch-free
            // transaction must stop and say why. The dispatcher's presence
            // check answers in preparing on Git >=2.54 and in prepared on
            // older Git; either way it stops the operation and names the
            // missing dispatcher.
            rmSync(join(hooks, 'commit-msg'));
            const wiped = spawnSync('git', ['tag', 'v1'], { cwd: root, encoding: 'utf8' });
            assert.notEqual(wiped.status, 0, wiped.stdout + wiped.stderr);
            assert.match(wiped.stderr, /Git guards changed/);
            assert.match(wiped.stderr, /commit-msg is unavailable/);
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('local hook installation rolls back dispatchers and chained backups on write failure', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-hooks-rollback-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            const repo = openRepo(root);
            const hooks = git(root, ['rev-parse', '--path-format=absolute', '--git-path', 'hooks']);
            const original = '#!/bin/sh\necho original\n';
            writeFileSync(join(hooks, 'pre-commit'), original, { mode: 0o755 });
            let writes = 0;
            assert.throws(() => installHooks(repo, CLI, {
                writeHook(path, content, options) {
                    writes += 1;
                    if (writes === 3) throw new Error('injected hook write failure');
                    writeFileSync(path, content, { mode: options.mode });
                },
            }), /injected hook write failure/);
            assert.equal(readFileSync(join(hooks, 'pre-commit'), 'utf8'), original);
            assert.equal(existsSync(join(hooks, 'pre-merge-commit')), false);
            assert.equal(existsSync(join(hooks, 'commit-msg')), false);
            assert.equal(existsSync(join(repo.stateDir, 'chained', 'pre-commit')), false);
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('global hook installation removes partial dispatchers on write failure', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-global-hooks-rollback-'));
    try {
        const hooks = join(base, 'hooks');
        let writes = 0;
        assert.throws(() => installGlobalHooks(CLI, {
            dir: hooks,
            writeHook(path, content, options) {
                writes += 1;
                if (writes === 2) throw new Error('injected global write failure');
                writeFileSync(path, content, { mode: options.mode });
            },
        }), /injected global write failure/);
        assert.equal(existsSync(join(hooks, 'pre-commit')), false);
        assert.equal(existsSync(join(hooks, 'pre-merge-commit')), false);
        assert.equal(existsSync(join(hooks, 'commit-msg')), false);
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('foreign hook backups preserve non-UTF-8 bytes through install and uninstall', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-hooks-bytes-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            const repo = openRepo(root);
            const hook = join(root, '.git', 'hooks', 'pre-commit');
            const original = Buffer.from([35, 33, 47, 98, 105, 110, 47, 115, 104, 10, 35, 255, 10, 101, 120, 105, 116, 32, 48, 10]);
            writeFileSync(hook, original, { mode: 0o755 });

            const installed = installHooks(repo, CLI);
            assert.ok(installed.chained.includes('pre-commit'));
            assert.deepEqual(
                readFileSync(join(repo.stateDir, 'chained', 'pre-commit')),
                original,
            );
            const removed = uninstallHooks(repo);
            assert.ok(removed.restored.includes('pre-commit'));
            assert.deepEqual(readFileSync(hook), original);
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('local hooksPath outside the repository is treated as shared and never modified', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-hooks-external-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            const shared = join(base, 'shared-hooks');
            mkdirSync(shared);
            const foreign = '#!/bin/sh\necho shared\n';
            writeFileSync(join(shared, 'pre-commit'), foreign, { mode: 0o755 });
            git(root, ['config', '--local', 'core.hooksPath', shared]);

            const installed = installHooks(openRepo(root), CLI);
            assert.equal(installed.shared, true);
            assert.deepEqual(installed.installed, []);
            assert.match(installed.warnings.join('\n'), /outside this repository/);
            assert.equal(readFileSync(join(shared, 'pre-commit'), 'utf8'), foreign);
            assert.equal(existsSync(join(shared, 'commit-msg')), false);

            const removed = uninstallHooks(openRepo(root));
            assert.deepEqual(removed.removed, []);
            assert.equal(readFileSync(join(shared, 'pre-commit'), 'utf8'), foreign);
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('one hooks-directory lock serializes concurrent nested-repository installs', async () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-hooks-shared-race-'));
    const outer = join(base, 'outer');
    const inner = join(outer, 'inner');
    // shared lives inside inner (and thus inside outer's worktree too), so both
    // repos consider it inside their worktree. A worktree hooksPath is
    // repository content in waiting unless excluded — and a shared hooks dir
    // used by two nested repos is exactly the "kept local" case that the exclude
    // opt-in covers, so both repos exclude it before pointing core.hooksPath at
    // it. This test is about lock contention between two repos on one hooks dir,
    // not about committed hooks.
    const shared = join(inner, 'shared-hooks');
    const marker = join(base, 'first-writing');
    const globalConfig = join(base, 'global.gitconfig');
    const env = { ...process.env, GIT_CONFIG_GLOBAL: globalConfig, GIT_CONFIG_NOSYSTEM: '1' };
    const init = (root) => {
        mkdirSync(root, { recursive: true });
        execFileSync('git', ['init', '-q'], { cwd: root, env });
        execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: root, env });
        execFileSync('git', ['config', 'user.name', 'Test'], { cwd: root, env });
        writeFileSync(join(root, 'README.md'), 'fixture\n');
        execFileSync('git', ['add', 'README.md'], { cwd: root, env });
        execFileSync('git', ['commit', '-q', '-m', 'fixture'], { cwd: root, env });
    };
    const script = `
import { writeFileSync } from 'node:fs';
import { installHooks } from ${JSON.stringify(new URL('../src/githooks.mjs', import.meta.url).href)};
import { atomicWrite } from ${JSON.stringify(new URL('../src/atomic-write.mjs', import.meta.url).href)};
import { openRepo } from ${JSON.stringify(new URL('../src/gitx.mjs', import.meta.url).href)};
const [cli, marker, delay] = process.argv.slice(1);
let first = true;
const repo = openRepo();
const result = installHooks(repo, cli, delay === 'yes' ? {
  writeHook(path, data, options) {
    if (first) {
      first = false;
      writeFileSync(marker, 'writing');
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 200);
    }
    atomicWrite(path, data, options);
  },
} : {});
process.stdout.write(JSON.stringify({ result, stateDir: repo.stateDir }));
`;
    const launch = (cwd, delay) => spawn(process.execPath, [
        '--input-type=module', '-e', script, CLI, marker, delay ? 'yes' : 'no',
    ], { cwd, env, stdio: ['ignore', 'pipe', 'pipe'] });
    const result = (child) => new Promise((resolve) => {
        let stdout = '';
        let stderr = '';
        child.stdout.on('data', (chunk) => { stdout += chunk; });
        child.stderr.on('data', (chunk) => { stderr += chunk; });
        child.on('close', (code) => resolve({ code, stdout, stderr }));
    });
    try {
        init(outer);
        init(inner);
        mkdirSync(shared);
        // Exclude the shared hooks dir in both repos so the worktree-content
        // guard treats it as intentionally local (the lock-contention scenario
        // is about shared local plumbing, not committed hooks).
        appendFileSync(join(outer, '.git', 'info', 'exclude'), 'inner/shared-hooks/\n');
        appendFileSync(join(inner, '.git', 'info', 'exclude'), 'shared-hooks/\n');
        execFileSync('git', ['config', '--local', 'core.hooksPath', shared], { cwd: outer, env });
        execFileSync('git', ['config', '--local', 'core.hooksPath', shared], { cwd: inner, env });

        const first = launch(outer, true);
        const deadline = Date.now() + 10000;
        while (Date.now() < deadline && !existsSync(marker)) {
            Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 2);
        }
        assert.equal(existsSync(marker), true);
        const second = launch(inner, false);
        const [a, b] = await Promise.all([result(first), result(second)]);
        assert.equal(a.code, 0, a.stderr);
        assert.equal(b.code, 0, b.stderr);
        const firstInstall = JSON.parse(a.stdout);
        const secondInstall = JSON.parse(b.stdout);
        assert.deepEqual(firstInstall.result.installed, Object.keys({
            'commit-msg': 1,
            'pre-commit': 1,
            'pre-merge-commit': 1,
            'pre-push': 1,
            'reference-transaction': 1,
        }).sort());
        assert.deepEqual(secondInstall.result.installed, []);
        assert.match(secondInstall.result.warnings.join('\n'), /another repository/);
        const dispatcher = comparableHookPath(readFileSync(join(shared, 'pre-commit'), 'utf8'));
        assert.ok(dispatcher.includes(comparableHookPath(
            join(firstInstall.stateDir, 'chained', 'pre-commit'),
        )));
        assert.ok(!dispatcher.includes(comparableHookPath(
            join(secondInstall.stateDir, 'chained', 'pre-commit'),
        )));
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('global uninstall propagates dispatcher removal failures', () => {
    const dir = mkdtempSync(join(tmpdir(), 'aim-global-uninstall-fault-'));
    try {
        installGlobalHooks(CLI, { dir });
        assert.throws(
            () => uninstallGlobalHooks({
                dir,
                unlinkHook() { throw Object.assign(new Error('read-only hooks directory'), { code: 'EACCES' }); },
            }),
            /read-only hooks directory/,
        );
        assert.ok(existsSync(join(dir, 'pre-commit')));
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('commit-msg evaluates policy from the immutable would-be tree', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-hooks-tree-policy-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            const hooks = git(root, ['rev-parse', '--path-format=absolute', '--git-path', 'hooks']);
            writeFileSync(
                join(hooks, 'commit-msg'),
                '#!/bin/sh\ngit restore --staged .aimhooman.json\n',
                { mode: 0o755 },
            );
            writeFileSync(
                join(root, '.aimhooman.json'),
                JSON.stringify({ schema_version: 1, profile: 'strict' }) + '\n',
            );
            git(root, ['add', '.aimhooman.json']);
            execFileSync(process.execPath, [CLI, 'init'], { cwd: root });
            execFileSync(process.execPath, [CLI, 'review', '.aimhooman.json', '--head', 'HEAD'], { cwd: root });
            const before = git(root, ['rev-parse', 'HEAD']);

            const commit = spawnSync('git', ['commit', '-m', 'Safe subject\n\nGenerated with Codex'], {
                cwd: root,
                encoding: 'utf8',
            });
            assert.notEqual(commit.status, 0, commit.stderr);
            assert.equal(git(root, ['rev-parse', 'HEAD']), before);
            assert.match(commit.stderr, /attribution\.generated-with/);
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('commit-msg ignores a policy added to the live index after the would-be tree was captured', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-hooks-tree-add-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            const hook = join(root, '.git', 'hooks', 'commit-msg');
            writeFileSync(
                hook,
                '#!/bin/sh\nprintf \'{"schema_version":1,"profile":"strict"}\\n\' > .aimhooman.json\ngit add .aimhooman.json\n',
                { mode: 0o755 },
            );
            execFileSync(process.execPath, [CLI, 'init', '--profile', 'clean'], { cwd: root });
            writeFileSync(join(root, 'safe.txt'), 'safe\n');
            git(root, ['add', 'safe.txt']);

            const commit = spawnSync('git', ['commit', '-m', 'Safe subject\n\nGenerated with Codex'], {
                cwd: root,
                encoding: 'utf8',
            });
            assert.equal(commit.status, 0, commit.stderr);
            assert.equal(git(root, ['log', '-1', '--format=%B']), 'Safe subject');
            assert.throws(() => git(root, ['show', 'HEAD:.aimhooman.json']));
            assert.match(git(root, ['diff', '--cached', '--name-only']), /\.aimhooman\.json/);
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('commit-msg ignores a strict policy replacement staged by its predecessor', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-hooks-tree-replace-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            writeFileSync(
                join(root, '.aimhooman.json'),
                JSON.stringify({ schema_version: 1, profile: 'strict' }) + '\n',
            );
            git(root, ['add', '.aimhooman.json']);
            git(root, ['commit', '-q', '-m', 'strict baseline']);
            const hook = join(root, '.git', 'hooks', 'commit-msg');
            writeFileSync(
                hook,
                '#!/bin/sh\nprintf \'{"schema_version":1,"profile":"clean"}\\n\' > .aimhooman.json\ngit add .aimhooman.json\n',
                { mode: 0o755 },
            );
            execFileSync(process.execPath, [CLI, 'init'], { cwd: root });
            writeFileSync(join(root, 'safe.txt'), 'safe\n');
            git(root, ['add', 'safe.txt']);
            const before = git(root, ['rev-parse', 'HEAD']);

            const commit = spawnSync('git', ['commit', '-m', 'Generated with Codex'], {
                cwd: root,
                encoding: 'utf8',
            });
            assert.notEqual(commit.status, 0, commit.stderr);
            assert.equal(git(root, ['rev-parse', 'HEAD']), before);
            assert.match(commit.stderr, /attribution\.generated-with/);
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('commit-msg performs the full captured-tree scan when pre-commit is missing', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-hooks-no-precommit-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            execFileSync(process.execPath, [CLI, 'init', '--profile', 'clean'], { cwd: root });
            rmSync(join(root, '.git', 'hooks', 'pre-commit'));
            writeFileSync(join(root, '.claude.json'), '{"session":true}\n');
            git(root, ['add', '-f', '.claude.json']);
            const before = git(root, ['rev-parse', 'HEAD']);

            const commit = spawnSync('git', ['commit', '-m', 'safe message'], {
                cwd: root,
                encoding: 'utf8',
            });
            assert.notEqual(commit.status, 0, commit.stderr);
            assert.equal(git(root, ['rev-parse', 'HEAD']), before);
            assert.match(commit.stderr, /claude\.session-state/);
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('reference transaction rejects forbidden commits from cherry-pick, revert, am, and rebase', async (t) => {
    await t.test('cherry-pick', () => {
        const base = mkdtempSync(join(tmpdir(), 'aim-ref-cherry-'));
        try {
            isolatedGitConfig(base, () => {
                const root = makeRepo(base);
                const main = git(root, ['branch', '--show-current']);
                git(root, ['checkout', '-q', '-b', 'bad-side']);
                writeFileSync(join(root, '.claude.json'), '{"session":true}\n');
                git(root, ['add', '-f', '.claude.json']);
                git(root, ['commit', '-q', '-m', 'bad side']);
                const bad = git(root, ['rev-parse', 'HEAD']);
                git(root, ['checkout', '-q', main]);
                execFileSync(process.execPath, [CLI, 'init', '--profile', 'strict'], { cwd: root });
                const before = git(root, ['rev-parse', 'HEAD']);
                const result = spawnSync('git', ['cherry-pick', bad], { cwd: root, encoding: 'utf8' });
                assert.notEqual(result.status, 0, result.stderr);
                assert.equal(git(root, ['rev-parse', 'HEAD']), before);
                assert.match(result.stderr, /claude\.session-state|rejected before refs changed/);
                spawnSync('git', ['cherry-pick', '--abort'], { cwd: root });
            });
        } finally { rmSync(base, { recursive: true, force: true }); }
    });

    await t.test('revert', () => {
        const base = mkdtempSync(join(tmpdir(), 'aim-ref-revert-'));
        try {
            isolatedGitConfig(base, () => {
                const root = makeRepo(base);
                writeFileSync(join(root, '.claude.json'), '{"session":true}\n');
                git(root, ['add', '-f', '.claude.json']);
                git(root, ['commit', '-q', '-m', 'add session file']);
                git(root, ['rm', '-q', '.claude.json']);
                git(root, ['commit', '-q', '-m', 'remove session file']);
                const removal = git(root, ['rev-parse', 'HEAD']);
                execFileSync(process.execPath, [CLI, 'init', '--profile', 'strict'], { cwd: root });
                const before = git(root, ['rev-parse', 'HEAD']);
                const result = spawnSync('git', ['revert', '--no-edit', removal], { cwd: root, encoding: 'utf8' });
                assert.notEqual(result.status, 0, result.stderr);
                assert.equal(git(root, ['rev-parse', 'HEAD']), before);
                assert.match(result.stderr, /claude\.session-state|rejected before refs changed/);
                spawnSync('git', ['revert', '--abort'], { cwd: root });
            });
        } finally { rmSync(base, { recursive: true, force: true }); }
    });

    await t.test('am', () => {
        const base = mkdtempSync(join(tmpdir(), 'aim-ref-am-'));
        try {
            isolatedGitConfig(base, () => {
                const root = makeRepo(base);
                const main = git(root, ['branch', '--show-current']);
                git(root, ['checkout', '-q', '-b', 'patch-side']);
                writeFileSync(join(root, '.claude.json'), '{"session":true}\n');
                git(root, ['add', '-f', '.claude.json']);
                git(root, ['commit', '-q', '-m', 'mail session file']);
                const patch = execFileSync('git', ['format-patch', '-1', '--stdout'], { cwd: root });
                git(root, ['checkout', '-q', main]);
                execFileSync(process.execPath, [CLI, 'init', '--profile', 'strict'], { cwd: root });
                const before = git(root, ['rev-parse', 'HEAD']);
                const result = spawnSync('git', ['am'], { cwd: root, input: patch, encoding: 'utf8' });
                assert.notEqual(result.status, 0, result.stderr);
                assert.equal(git(root, ['rev-parse', 'HEAD']), before);
                assert.match(result.stderr, /claude\.session-state|rejected before refs changed/);
                spawnSync('git', ['am', '--abort'], { cwd: root });
            });
        } finally { rmSync(base, { recursive: true, force: true }); }
    });

    await t.test('rebase', () => {
        const base = mkdtempSync(join(tmpdir(), 'aim-ref-rebase-'));
        try {
            isolatedGitConfig(base, () => {
                const root = makeRepo(base);
                const main = git(root, ['branch', '--show-current']);
                git(root, ['checkout', '-q', '-b', 'feature']);
                writeFileSync(join(root, '.claude.json'), '{"session":true}\n');
                git(root, ['add', '-f', '.claude.json']);
                git(root, ['commit', '-q', '-m', 'feature session file']);
                const featureBefore = git(root, ['rev-parse', 'refs/heads/feature']);
                git(root, ['checkout', '-q', main]);
                writeFileSync(join(root, 'upstream.txt'), 'upstream\n');
                git(root, ['add', 'upstream.txt']);
                git(root, ['commit', '-q', '-m', 'upstream']);
                git(root, ['checkout', '-q', 'feature']);
                execFileSync(process.execPath, [CLI, 'init', '--profile', 'strict'], { cwd: root });
                const result = spawnSync('git', ['rebase', main], { cwd: root, encoding: 'utf8' });
                assert.notEqual(result.status, 0, result.stderr);
                assert.equal(git(root, ['rev-parse', 'refs/heads/feature']), featureBefore);
                assert.match(result.stderr, /claude\.session-state|rejected before refs changed/);
                spawnSync('git', ['rebase', '--abort'], { cwd: root });
            });
        } finally { rmSync(base, { recursive: true, force: true }); }
    });
});

test('reference transaction scans old-to-new delta even when an ignored tag already reaches the commit', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-ref-poison-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            execFileSync(process.execPath, [CLI, 'init', '--profile', 'strict'], { cwd: root });
            const before = git(root, ['rev-parse', 'HEAD']);
            writeFileSync(join(root, '.claude.json'), '{"session":true}\n');
            git(root, ['add', '-f', '.claude.json']);
            const tree = git(root, ['write-tree']);
            const commit = execFileSync('git', ['commit-tree', tree, '-p', before, '-m', 'poison'], {
                cwd: root,
                encoding: 'utf8',
            }).trim();
            git(root, ['update-ref', 'refs/tags/poison', commit]);
            const update = spawnSync('git', ['update-ref', `refs/heads/${git(root, ['branch', '--show-current'])}`, commit, before], {
                cwd: root,
                encoding: 'utf8',
            });
            assert.notEqual(update.status, 0, update.stderr);
            assert.equal(git(root, ['rev-parse', 'HEAD']), before);
            assert.match(update.stderr, /claude\.session-state|rejected before refs changed/);
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

function refcheckPrepared(root, input) {
    return spawnSync(process.execPath, [CLI, 'refcheck', 'prepared'], {
        cwd: root,
        input,
        encoding: 'utf8',
    });
}

function pushcheckDirect(root, input) {
    return spawnSync(process.execPath, [CLI, 'pushcheck'], {
        cwd: root,
        input,
        encoding: 'utf8',
    });
}

// A commit vetoed by refcheck stays in the object store, and
// `git push <remote> <sha>:<ref>` used to publish it without any guard firing.
// pushcheck closes that by scanning everything a push would introduce.
test('pushcheck scans pushed commits, vetoes residue, and stops on input it cannot parse', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-pushcheck-direct-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            const zero = '0'.repeat(40);

            // A dangling commit with an AI artifact (never gated: made with
            // --no-verify, then taken off the branch).
            mkdirSync(join(root, '.claude'));
            writeFileSync(join(root, '.claude', 'session.json'), '{"session":"local"}\n');
            git(root, ['add', '-f', '.claude/session.json']);
            git(root, ['commit', '--no-verify', '-q', '-m', 'session state']);
            const artifact = git(root, ['rev-parse', 'HEAD']);
            git(root, ['reset', '--hard', '-q', 'HEAD~1']);

            // A dangling commit whose only residue is attribution in the
            // message — no path rule fires, so this pins message scanning on
            // every pushed commit, not only locally-authored ref updates.
            writeFileSync(join(root, 'work.txt'), 'work\n');
            git(root, ['add', 'work.txt']);
            git(root, ['commit', '--no-verify', '-q', '-m', 'work\n\nCo-authored-by: Claude <noreply@anthropic.com>']);
            const attributed = git(root, ['rev-parse', 'HEAD']);
            git(root, ['reset', '--hard', '-q', 'HEAD~1']);

            execFileSync(process.execPath, [CLI, 'init', '--profile', 'clean'], { cwd: root });

            const artifactPush = pushcheckDirect(root, `${artifact} ${artifact} refs/heads/probe ${zero}\n`);
            assert.equal(artifactPush.status, 10, artifactPush.stderr);
            assert.match(artifactPush.stderr, /claude\.session-state/);
            assert.ok(
                artifactPush.stderr.includes(`push of commit ${artifact} was rejected before any objects were sent`),
                artifactPush.stderr,
            );

            const attributedPush = pushcheckDirect(root, `${attributed} ${attributed} refs/heads/probe ${zero}\n`);
            assert.equal(attributedPush.status, 10, attributedPush.stderr);
            assert.match(attributedPush.stderr, /attribution\.claude-coauthor/);

            // A clean commit on top of the remote tip introduces one scannable
            // commit and passes.
            writeFileSync(join(root, 'clean.txt'), 'clean\n');
            git(root, ['add', 'clean.txt']);
            git(root, ['commit', '-q', '-m', 'clean work']);
            const clean = git(root, ['rev-parse', 'HEAD']);
            const parent = git(root, ['rev-parse', 'HEAD~1']);
            const cleanPush = pushcheckDirect(root, `${clean} ${clean} refs/heads/main ${parent}\n`);
            assert.equal(cleanPush.status, 0, cleanPush.stderr);

            const deletion = pushcheckDirect(root, `refs/heads/old ${zero} refs/heads/old ${clean}\n`);
            assert.equal(deletion.status, 0, deletion.stderr);

            // githooks(5): a local ref Git cannot name arrives as typed.
            const spaced = pushcheckDirect(root, `main@{1 minute ago} ${clean} refs/heads/main ${parent}\n`);
            assert.equal(spaced.status, 0, spaced.stderr);

            const malformed = pushcheckDirect(root, 'garbage\n');
            assert.equal(malformed.status, 30, malformed.stderr);
            assert.match(malformed.stderr, /malformed pre-push input/);

            const badObject = pushcheckDirect(root, `${clean} zzz refs/heads/main ${parent}\n`);
            assert.equal(badObject.status, 30, badObject.stderr);
            assert.match(badObject.stderr, /malformed object ID in pre-push input/);
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

// githooks(5): the remote oid in pre-push input may not resolve locally — a
// force-push over a remote that moved and was never fetched. That used to stop
// the push with a resolution error (exit 30); the scan now measures against the
// gated tips instead, a superset that never skips a commit.
test('pushcheck falls back to the gated tips when the remote oid is not locally known', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-pushcheck-unknown-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            const unknown = 'f'.repeat(40);
            // The dangling artifact commit predates init, like history imported
            // from a hookless clone.
            mkdirSync(join(root, '.claude'), { recursive: true });
            writeFileSync(join(root, '.claude', 'session.json'), '{"session":"local"}\n');
            git(root, ['add', '-f', '.claude/session.json']);
            git(root, ['commit', '--no-verify', '-q', '-m', 'session state']);
            const artifact = git(root, ['rev-parse', 'HEAD']);
            git(root, ['reset', '--hard', '-q', 'HEAD~1']);
            execFileSync(process.execPath, [CLI, 'init', '--profile', 'clean'], { cwd: root });

            writeFileSync(join(root, 'clean.txt'), 'clean\n');
            git(root, ['add', 'clean.txt']);
            git(root, ['commit', '-q', '-m', 'clean work']);
            const clean = git(root, ['rev-parse', 'HEAD']);
            const push = pushcheckDirect(root, `${clean} ${clean} refs/heads/main ${unknown}\n`);
            assert.equal(push.status, 0, push.stderr);

            // The fallback widens the scan, it never narrows it: the dangling
            // artifact commit is still vetoed against the unknown remote tip.
            const vetoed = pushcheckDirect(root, `${artifact} ${artifact} refs/heads/main ${unknown}\n`);
            assert.equal(vetoed.status, 10, vetoed.stderr);
            assert.match(vetoed.stderr, /claude\.session-state/);
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

// A detach writes HEAD as a direct ref for the first time, so its old value
// arrives as zeros. That transition is navigation to history that already
// exists, not new content: vetoing it bricked `git fetch && git checkout
// FETCH_HEAD` whenever the fetched history carried residue.
test('refcheck passes a detached checkout over residue-bearing history and still scans detached commits', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-refcheck-detach-'));
    const zero = '0'.repeat(40);
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            mkdirSync(join(root, '.claude'), { recursive: true });
            writeFileSync(join(root, '.claude', 'session.json'), '{"session":"local"}\n');
            git(root, ['add', '-f', '.claude/session.json']);
            git(root, ['commit', '--no-verify', '-q', '-m', 'session state']);
            const artifact = git(root, ['rev-parse', 'HEAD']);
            git(root, ['reset', '--hard', '-q', 'HEAD~1']);
            const tip = git(root, ['rev-parse', 'HEAD']);
            execFileSync(process.execPath, [CLI, 'init', '--profile', 'clean'], { cwd: root });

            const detach = refcheckPrepared(root, `${zero} ${artifact} HEAD\n`);
            assert.equal(detach.status, 0, detach.stderr);

            // Moving HEAD while already detached carries the previous position
            // as its old value and is still scanned as old..new.
            const move = refcheckPrepared(root, `${tip} ${artifact} HEAD\n`);
            assert.equal(move.status, 10, move.stderr);
            assert.match(move.stderr, /claude\.session-state/);
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

// installHooks declines a symlinked hook with shared:false plus a warning; the
// init failure message used to carry the warning only for shared refusals, so
// the user saw "incomplete" with no cause.
test('init names the symlinked hook that blocked it instead of a bare incomplete', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-init-symlink-cause-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            const hooks = join(root, '.git', 'hooks');
            mkdirSync(hooks, { recursive: true });
            writeFileSync(join(root, 'foreign-hook'), '#!/bin/sh\nexit 0\n');
            symlinkSync(join(root, 'foreign-hook'), join(hooks, 'pre-commit'));
            const init = spawnSync(process.execPath, [CLI, 'init'], { cwd: root, encoding: 'utf8' });
            assert.equal(init.status, 20, init.stderr);
            assert.match(init.stderr, /hook installation incomplete/);
            assert.match(init.stderr, /pre-commit is a symlink; refusing to follow or overwrite it/);
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('installed pre-push hook stops a vetoed dangling commit from reaching the remote', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-pre-push-hook-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            const bare = join(base, 'remote.git');
            execFileSync('git', ['init', '-q', '--bare', bare]);
            execFileSync(process.execPath, [CLI, 'init', '--profile', 'clean'], { cwd: root });
            git(root, ['remote', 'add', 'local', bare]);

            // Clean work pushes fine and the ref lands.
            writeFileSync(join(root, 'clean.txt'), 'clean\n');
            git(root, ['add', 'clean.txt']);
            git(root, ['commit', '-q', '-m', 'clean work']);
            const okPush = spawnSync('git', ['push', 'local', 'HEAD:refs/heads/main'], { cwd: root, encoding: 'utf8' });
            assert.equal(okPush.status, 0, okPush.stderr);

            // A --no-verify commit is vetoed locally; its object stays behind.
            mkdirSync(join(root, '.claude'));
            writeFileSync(join(root, '.claude', 'session.json'), '{"session":"local"}\n');
            git(root, ['add', '-f', '.claude/session.json']);
            const dirty = spawnSync('git', ['commit', '--no-verify', '-m', 'session state'], { cwd: root, encoding: 'utf8' });
            assert.notEqual(dirty.status, 0, 'refcheck must veto the --no-verify commit');
            const sha = /proposed commit ([0-9a-f]{40}) was rejected/.exec(dirty.stderr)?.[1];
            assert.ok(sha, `veto message must name the rejected commit: ${dirty.stderr}`);

            // Pushing that raw object is what used to bypass every guard.
            const bypass = spawnSync('git', ['push', 'local', `${sha}:refs/heads/probe-artifact`], {
                cwd: root,
                encoding: 'utf8',
            });
            assert.notEqual(bypass.status, 0, bypass.stderr);
            assert.match(bypass.stderr, /rejected before any objects were sent/);
            const refs = git(bare, ['for-each-ref', '--format=%(refname)']);
            assert.doesNotMatch(refs, /probe-artifact/);

            // Deletions sail through without the guard scanning anything.
            const del = spawnSync('git', ['push', 'local', ':refs/heads/never-existed'], { cwd: root, encoding: 'utf8' });
            assert.equal(del.status, 0, del.stderr);
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

// githooks(5): Git hands pre-push a local ref it cannot name as it was typed,
// spaces included. Taking the second word for the local oid read `x  y` as a
// deletion and let the push through unscanned.
test('installed pre-push hook reads a local ref that holds spaces', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-pre-push-spaces-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            const bare = join(base, 'remote.git');
            execFileSync('git', ['init', '-q', '--bare', bare]);
            git(root, ['remote', 'add', 'local', bare]);
            // Committed before init and taken off the branch: only the reflog keeps it.
            mkdirSync(join(root, '.claude'));
            writeFileSync(join(root, '.claude', 'session.json'), '{"session":"local"}\n');
            git(root, ['add', '-f', '.claude/session.json']);
            git(root, ['commit', '-q', '-m', 'session  state']);
            git(root, ['reset', '-q', '--hard', 'HEAD~1']);
            execFileSync(process.execPath, [CLI, 'init', '--profile', 'clean'], { cwd: root });

            const artifact = spawnSync('git', ['push', 'local', 'HEAD@{1}^{/session  state}:refs/heads/artifact'], {
                cwd: root,
                encoding: 'utf8',
            });
            assert.notEqual(artifact.status, 0, artifact.stderr);
            assert.match(artifact.stderr, /rejected before any objects were sent/);
            assert.doesNotMatch(git(bare, ['for-each-ref', '--format=%(refname)']), /artifact/);

            const clean = spawnSync('git', ['push', 'local', 'HEAD^{/init ?ial}:refs/heads/clean'], { cwd: root, encoding: 'utf8' });
            assert.equal(clean.status, 0, clean.stderr);
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

// The reference-transaction tests below drive this scan through a real installed hook,
// and none of it reaches the coverage report: the generated hook unsets NODE_V8_COVERAGE
// before exec'ing the CLI, and inheriting that variable is how a profile gets collected
// at all. The scrub stays, because the guard must not honour Node environment handed to
// it by its caller. So drive the same command directly instead, with the reference-update
// lines Git writes to the hook's stdin.
test('refcheck prepared scans proposed updates and stops on input it cannot parse', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-refcheck-direct-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            const before = git(root, ['rev-parse', 'HEAD']);
            mkdirSync(join(root, '.claude'));
            writeFileSync(join(root, '.claude', 'session.json'), '{"session":"local"}\n');
            git(root, ['add', '-f', '.claude/session.json']);
            git(root, ['commit', '--no-verify', '-q', '-m', 'session state']);
            const after = git(root, ['rev-parse', 'HEAD']);
            const branch = git(root, ['rev-parse', '--abbrev-ref', 'HEAD']);
            execFileSync(process.execPath, [CLI, 'init', '--profile', 'clean'], { cwd: root });

            const rejected = refcheckPrepared(root, `${before} ${after} refs/heads/${branch}\n`);
            assert.equal(rejected.status, 10, rejected.stderr);
            assert.match(rejected.stderr, /claude\.session-state/);
            assert.ok(
                rejected.stderr.includes(`proposed commit ${after} was rejected before refs changed`),
                rejected.stderr,
            );

            // A deletion carries an all-zero new object ID and introduces no commit, so
            // it scans nothing and still reaches the closing dispatcher check.
            const deletion = refcheckPrepared(root, `${after} ${'0'.repeat(40)} refs/heads/${branch}\n`);
            assert.equal(deletion.status, 0, deletion.stderr);

            const malformed = refcheckPrepared(root, 'garbage\n');
            assert.equal(malformed.status, 30, malformed.stderr);
            assert.match(malformed.stderr, /malformed reference-transaction input/);

            const badObject = refcheckPrepared(root, `zzz ${after} refs/heads/${branch}\n`);
            assert.equal(badObject.status, 30, badObject.stderr);
            assert.match(badObject.stderr, /malformed object ID in reference transaction/);
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('final reference scan uses enforcement state changed during the transaction', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-attestation-state-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            const hooks = join(root, '.git', 'hooks');
            writeFileSync(
                join(hooks, 'reference-transaction'),
                `#!/bin/sh\ncat >/dev/null\nif [ "$1" = prepared ]; then\n  ${JSON.stringify(process.execPath)} ${JSON.stringify(CLI)} deny safe.txt --reason changed-during-transaction >/dev/null\nfi\n`,
                { mode: 0o755 },
            );
            execFileSync(process.execPath, [CLI, 'init', '--profile', 'clean'], { cwd: root });
            writeFileSync(join(root, 'safe.txt'), 'checked before state change\n');
            git(root, ['add', 'safe.txt']);
            const before = git(root, ['rev-parse', 'HEAD']);

            const commit = spawnSync('git', ['commit', '-m', 'same message'], {
                cwd: root,
                encoding: 'utf8',
            });
            assert.notEqual(commit.status, 0, commit.stderr);
            assert.equal(git(root, ['rev-parse', 'HEAD']), before);
            assert.match(commit.stderr, /safe\.txt|rejected before refs changed/);
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('final reference scan rechecks an identical no-verify retry from another Git process', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-attestation-stale-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            const hooks = join(root, '.git', 'hooks');
            writeFileSync(
                join(hooks, 'reference-transaction'),
                '#!/bin/sh\ncat >/dev/null\n[ "$1" != prepared ] || exit 1\n',
                { mode: 0o755 },
            );
            execFileSync(process.execPath, [CLI, 'init', '--profile', 'clean'], { cwd: root });
            writeFileSync(join(root, 'safe.txt'), 'same tree\n');
            git(root, ['add', 'safe.txt']);
            const before = git(root, ['rev-parse', 'HEAD']);

            const first = spawnSync('git', ['commit', '-m', 'same message'], {
                cwd: root,
                encoding: 'utf8',
            });
            assert.notEqual(first.status, 0, first.stderr);
            execFileSync(process.execPath, [CLI, 'deny', 'safe.txt', '--reason', 'new policy'], { cwd: root });
            const chained = join(root, '.git', 'aimhooman', 'chained', 'reference-transaction');
            writeFileSync(chained, '#!/bin/sh\ncat >/dev/null\nexit 0\n', { mode: 0o755 });
            chmodSync(chained, 0o755);
            const retry = spawnSync('git', ['commit', '--no-verify', '-m', 'same message'], {
                cwd: root,
                encoding: 'utf8',
            });
            assert.notEqual(retry.status, 0, retry.stderr);
            assert.equal(git(root, ['rev-parse', 'HEAD']), before);
            assert.match(retry.stderr, /safe\.txt|rejected before refs changed/);
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('final reference scan judges a commit by what it changes, while audit still flags legacy tracked files', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-ref-change-snapshot-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            writeFileSync(join(root, '.claude.json'), '{"session":true}\n');
            git(root, ['add', '-f', '.claude.json']);
            git(root, ['commit', '--no-verify', '-q', '-m', 'legacy tracked file']);
            execFileSync(process.execPath, [CLI, 'init', '--profile', 'clean'], { cwd: root });
            writeFileSync(
                join(root, '.aimhooman.json'),
                JSON.stringify({ schema_version: 1, profile: 'strict' }) + '\n',
            );
            git(root, ['add', '.aimhooman.json']);
            execFileSync(process.execPath, [
                CLI, 'review', '.aimhooman.json', '--head', 'HEAD', '--reason', 'enable strict',
            ], { cwd: root });
            const before = git(root, ['rev-parse', 'HEAD']);

            // A commit that does not touch the legacy .claude.json is no longer
            // held hostage to it: the file already lives in history, and
            // blocking an unrelated commit could not remove it. The commit lands.
            const enabling = spawnSync('git', ['commit', '-m', 'enable strict'], {
                cwd: root,
                encoding: 'utf8',
            });
            assert.equal(enabling.status, 0, enabling.stderr);
            assert.notEqual(git(root, ['rev-parse', 'HEAD']), before);

            // The legacy file is not silently forgotten: a tracked audit still
            // names it, so the team is told to clean it up without being bricked.
            const audit = spawnSync(process.execPath, [CLI, 'check', '--tracked'], {
                cwd: root,
                encoding: 'utf8',
            });
            assert.notEqual(audit.status, 0, audit.stderr);
            assert.match(audit.stderr, /claude\.session-state/);

            // A commit that introduces a NEW blocked path is still stopped at the
            // final guard, even with --no-verify, because the path is in the
            // change set the guard scans.
            mkdirSync(join(root, '.claude'));
            writeFileSync(join(root, '.claude', 'session-fresh.json'), '{}\n');
            git(root, ['add', '-f', '.claude/session-fresh.json']);
            const smuggling = spawnSync('git', ['commit', '--no-verify', '-m', 'smuggle fresh'], {
                cwd: root,
                encoding: 'utf8',
            });
            assert.notEqual(smuggling.status, 0, smuggling.stderr);
            assert.match(smuggling.stderr, /claude\.session-state|rejected before refs changed/);
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

// `gh pr checkout` and `git fetch` import other people's commits. Their messages
// are not the local developer's to edit, so an AI co-author trailer on a fetched
// commit can no longer veto the checkout. A locally-authored commit keeps its
// message scanned, so --no-verify cannot smuggle attribution past the final guard.
test('reference transaction ignores attribution on imported commits but still scans local ones', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-ref-imported-message-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            execFileSync(process.execPath, [CLI, 'init', '--profile', 'clean'], { cwd: root });

            // A commit carrying AI attribution, authored out-of-band (as a PR
            // commit would be) in another repository and fetched into a new branch
            // for review. A fetch from this very repository is not an import.
            const before = git(root, ['rev-parse', 'HEAD']);
            const tree = git(root, ['rev-parse', 'HEAD^{tree}']);
            const elsewhere = join(base, 'elsewhere');
            git(base, ['clone', '-q', root, elsewhere]);
            git(elsewhere, ['config', 'user.email', 'contributor@example.com']);
            git(elsewhere, ['config', 'user.name', 'Contributor']);
            const imported = execFileSync(
                'git',
                ['commit-tree', tree, '-p', before, '-m', 'fix\n\nCo-authored-by: Claude <noreply@anthropic.com>'],
                { cwd: elsewhere, encoding: 'utf8' },
            ).trim();
            git(elsewhere, ['update-ref', 'refs/heads/pr', imported]);
            const fetchBranch = 'pr-under-review';
            const fetched = spawnSync(
                'git',
                ['fetch', elsewhere, `refs/heads/pr:refs/heads/${fetchBranch}`],
                { cwd: root, encoding: 'utf8' },
            );
            assert.equal(fetched.status, 0, fetched.stderr);
            assert.equal(
                git(root, ['rev-parse', `refs/heads/${fetchBranch}`]),
                imported,
                'the imported branch must land so the PR can be reviewed',
            );

            // A locally-authored commit that smuggles the same trailer past
            // commit-msg with --no-verify is still stopped at the final guard.
            writeFileSync(join(root, 'note.md'), 'review\n');
            git(root, ['add', 'note.md']);
            const localBefore = git(root, ['rev-parse', 'HEAD']);
            const local = spawnSync(
                'git',
                ['commit', '--no-verify', '-m', 'local\n\nCo-authored-by: Claude <noreply@anthropic.com>'],
                { cwd: root, encoding: 'utf8' },
            );
            assert.notEqual(local.status, 0, local.stderr);
            assert.equal(git(root, ['rev-parse', 'HEAD']), localBefore);
            assert.match(local.stderr, /attribution\.claude-coauthor|rejected before refs changed/);
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

// --no-verify skips commit-msg, so the final guard is what reads the message of
// a commit made here. A merge, an initial and an orphan commit are made here as
// much as a plain one; a clone of a history whose only commit is a root is not.
test('the final guard reads the message of a merge, an initial and an orphan commit made here', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-ref-local-message-'));
    const trailer = 'Co-authored-by: Claude <noreply@anthropic.com>';
    try {
        isolatedGitConfig(base, () => {
            const root = join(base, 'repo');
            mkdirSync(root);
            git(root, ['init', '-q']);
            git(root, ['config', 'user.email', 'test@example.com']);
            git(root, ['config', 'user.name', 'Test']);
            execFileSync(process.execPath, [CLI, 'init', '--profile', 'strict'], { cwd: root });
            const run = (args) => spawnSync('git', args, { cwd: root, encoding: 'utf8' });

            writeFileSync(join(root, 'README.md'), 'initial\n');
            git(root, ['add', 'README.md']);
            const initial = run(['commit', '--no-verify', '-m', `initial\n\n${trailer}`]);
            assert.notEqual(initial.status, 0, 'an initial commit is made here');
            assert.match(initial.stderr, /attribution\.claude-coauthor/);
            git(root, ['commit', '-q', '-m', 'initial']);
            const main = git(root, ['branch', '--show-current']);

            git(root, ['checkout', '-q', '-b', 'feature']);
            writeFileSync(join(root, 'feature.txt'), 'feature\n');
            git(root, ['add', 'feature.txt']);
            git(root, ['commit', '-q', '-m', 'feature work']);
            git(root, ['checkout', '-q', main]);
            const before = git(root, ['rev-parse', 'HEAD']);
            const merge = run(['merge', '--no-ff', '--no-verify', '-m', `merge feature\n\n${trailer}`, 'feature']);
            assert.notEqual(merge.status, 0, 'a local merge is made here');
            assert.match(merge.stderr, /attribution\.claude-coauthor/);
            assert.equal(git(root, ['rev-parse', 'HEAD']), before);
            run(['merge', '--abort']);

            git(root, ['checkout', '-q', '--orphan', 'pages']);
            const orphan = run(['commit', '--no-verify', '-m', `pages\n\n${trailer}`]);
            assert.notEqual(orphan.status, 0, 'an orphan root is made here');
            assert.match(orphan.stderr, /attribution\.claude-coauthor/);

            // The same trailer on a cloned root is someone else's to edit.
            const upstream = join(base, 'upstream');
            mkdirSync(upstream);
            git(upstream, ['init', '-q']);
            writeFileSync(join(upstream, 'README.md'), 'upstream\n');
            git(upstream, ['add', 'README.md']);
            git(upstream, ['-c', 'user.email=up@example.com', '-c', 'user.name=Up', 'commit', '-q', '-m', `upstream\n\n${trailer}`]);
            const env = { ...process.env, HOME: join(base, 'home'), USERPROFILE: join(base, 'home') };
            execFileSync(process.execPath, [CLI, 'init', '--global', '--yes'], { cwd: base, env });
            const clone = spawnSync('git', ['clone', '-q', upstream, join(base, 'clone')], { cwd: base, env, encoding: 'utf8' });
            assert.equal(clone.status, 0, clone.stderr);
            assert.equal(git(join(base, 'clone'), ['rev-parse', 'HEAD']), git(upstream, ['rev-parse', 'HEAD']));
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

// The final guard keeps refusing a commit it refused once, whatever local ref
// is pointed at it, while a merge a fetch writes straight into a local branch
// is someone else's to word.
// pre-push measures a new remote branch against the local branches that have
// passed the guard. The branch being pushed is not one of them, whatever name
// it goes out under: a branch made before aimhooman was installed vouched for
// its own artifact.
test('a branch pushed under a new name is scanned', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-push-renamed-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            const remote = join(base, 'remote.git');
            git(base, ['init', '-q', '--bare', remote]);
            git(root, ['remote', 'add', 'origin', remote]);
            const main = git(root, ['branch', '--show-current']);
            git(root, ['push', '-q', 'origin', main]);
            git(root, ['switch', '-q', '-c', 'wip']);
            writeFileSync(join(root, 'CLAUDE.local.md'), 'notes\n');
            git(root, ['add', 'CLAUDE.local.md']);
            git(root, ['commit', '-q', '-m', 'wip']);
            git(root, ['switch', '-q', main]);
            execFileSync(process.execPath, [CLI, 'init', '--profile', 'clean'], { cwd: root });
            const push = (spec) => spawnSync('git', ['push', '-q', 'origin', spec], { cwd: root, encoding: 'utf8' });
            for (const spec of ['wip:refs/heads/other', 'wip~0:refs/heads/copy']) {
                assert.notEqual(push(spec).status, 0, spec);
            }
            const release = push(`${main}:refs/heads/release`);
            assert.equal(release.status, 0, release.stderr);
            assert.equal(git(remote, ['branch', '--list', 'other', 'copy']), '');
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('a refused commit reaches no branch, and a fetched merge comes in', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-ref-refused-'));
    const trailer = 'Co-authored-by: Claude <noreply@anthropic.com>';
    try {
        isolatedGitConfig(base, () => {
            const upstream = makeRepo(base);
            const clone = join(base, 'clone');
            git(base, ['clone', '-q', upstream, clone]);
            git(clone, ['config', 'user.email', 'test@example.com']);
            git(clone, ['config', 'user.name', 'Test']);
            execFileSync(process.execPath, [CLI, 'init', '--profile', 'strict'], { cwd: clone });
            const before = git(clone, ['rev-parse', 'HEAD']);

            const refused = spawnSync('git', ['commit', '--allow-empty', '--no-verify', '-m', `keep\n\n${trailer}`], {
                cwd: clone, encoding: 'utf8',
            });
            assert.notEqual(refused.status, 0);
            const sha = /proposed commit ([0-9a-f]+)/.exec(refused.stderr)[1];
            const branch = spawnSync('git', ['branch', 'keep', sha], { cwd: clone, encoding: 'utf8' });
            assert.notEqual(branch.status, 0, 'the refused commit starts no branch');
            git(clone, ['tag', 'keep', sha]);
            const merge = spawnSync('git', ['merge', '--ff-only', 'keep'], { cwd: clone, encoding: 'utf8' });
            assert.notEqual(merge.status, 0, 'the refused commit reaches no branch by fast-forward');
            assert.equal(git(clone, ['rev-parse', 'HEAD']), before);

            const main = git(upstream, ['branch', '--show-current']);
            git(upstream, ['checkout', '-q', '-b', 'side']);
            git(upstream, ['commit', '-q', '--allow-empty', '-m', 'side work']);
            git(upstream, ['checkout', '-q', main]);
            git(upstream, ['merge', '-q', '--no-ff', 'side', '-m', `Merge pull request #7\n\n${trailer}`]);
            git(clone, ['checkout', '-q', '-b', 'elsewhere']);
            const fetch = spawnSync('git', ['fetch', '-q', 'origin', `${main}:${main}`], { cwd: clone, encoding: 'utf8' });
            assert.equal(fetch.status, 0, fetch.stderr);
            assert.equal(git(clone, ['rev-parse', main]), git(upstream, ['rev-parse', main]));
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

// A commit someone else made comes in, whatever fetch brought it: a one-commit
// pull, and a merge that FETCH_HEAD has moved past. A refused commit made here
// stays out, whatever ref is pointed at it.
test('someone else\'s fetched commit comes in and a refused one made here stays out', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-ref-identity-'));
    const trailer = 'Co-authored-by: Claude <noreply@anthropic.com>';
    try {
        isolatedGitConfig(base, () => {
            const upstream = makeRepo(base);
            git(upstream, ['config', 'user.email', 'mate@example.com']);
            git(upstream, ['config', 'user.name', 'Mate']);
            const clone = join(base, 'clone');
            git(base, ['clone', '-q', upstream, clone]);
            git(clone, ['config', 'user.email', 'test@example.com']);
            git(clone, ['config', 'user.name', 'Test']);
            execFileSync(process.execPath, [CLI, 'init', '--profile', 'strict'], { cwd: clone });
            const run = (args) => spawnSync('git', args, { cwd: clone, encoding: 'utf8' });

            git(upstream, ['commit', '-q', '--allow-empty', '-m', `teammate change\n\n${trailer}`]);
            const pull = run(['pull', '-q', '--ff-only']);
            assert.equal(pull.status, 0, pull.stderr);

            const main = git(upstream, ['branch', '--show-current']);
            git(upstream, ['checkout', '-q', '-b', 'side']);
            git(upstream, ['commit', '-q', '--allow-empty', '-m', 'side work']);
            git(upstream, ['checkout', '-q', main]);
            git(upstream, ['merge', '-q', '--no-ff', 'side', '-m', `Merge pull request #7\n\n${trailer}`]);
            git(upstream, ['checkout', '-q', '-b', 'dev']);
            git(upstream, ['commit', '-q', '--allow-empty', '-m', 'dev work']);
            git(upstream, ['checkout', '-q', main]);
            git(clone, ['fetch', '-q', upstream, `${main}:incoming`]);
            git(clone, ['fetch', '-q', upstream, 'dev']);
            const merge = run(['merge', '-q', '--ff-only', 'incoming']);
            assert.equal(merge.status, 0, merge.stderr);

            const refused = run(['commit', '--allow-empty', '--no-verify', '-m', `mine\n\n${trailer}`]);
            assert.notEqual(refused.status, 0, 'a commit made here is still read');
            const sha = /proposed commit ([0-9a-f]+)/.exec(refused.stderr)[1];
            git(clone, ['update-ref', 'refs/remotes/origin/kept', sha]);
            const smuggled = run(['merge', '--ff-only', 'origin/kept']);
            assert.notEqual(smuggled.status, 0, 'a remote-tracking ref does not make it fetched');
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

// The final guard used to read a message only when the update had the shape of a
// commit made here: one new commit on the tip, a merge, a root. Commits made by
// plumbing or with the hooks off reached a branch in any other shape unread.
test('the final guard reads every commit made here, whatever shape moves the branch', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-ref-shapes-'));
    const trailer = 'Co-authored-by: Claude <noreply@anthropic.com>';
    const message = `feat: x\n\n${trailer}`;
    try {
        isolatedGitConfig(base, () => {
            for (const profile of ['clean', 'strict']) {
                const root = join(base, `repo-${profile}`);
                mkdirSync(root);
                git(root, ['init', '-q']);
                git(root, ['config', 'user.email', 'test@example.com']);
                git(root, ['config', 'user.name', 'Test']);
                writeFileSync(join(root, 'README.md'), 'initial\n');
                git(root, ['add', 'README.md']);
                git(root, ['commit', '-q', '-m', 'initial']);
                execFileSync(process.execPath, [CLI, 'init', '--profile', profile], { cwd: root });
                const main = git(root, ['branch', '--show-current']);
                const tree = git(root, ['rev-parse', 'HEAD^{tree}']);
                const initial = git(root, ['rev-parse', 'HEAD']);
                const run = (args) => spawnSync('git', args, { cwd: root, encoding: 'utf8' });
                const tip = (ref) => run(['rev-parse', '-q', '--verify', ref]).stdout.trim();
                const stays = (label, ref, move) => {
                    const before = tip(ref);
                    const result = move();
                    assert.notEqual(result.status, 0, `${profile}: ${label}`);
                    assert.match(result.stderr, /attribution\.claude-coauthor/, `${profile}: ${label}`);
                    assert.equal(tip(ref), before, `${profile}: ${label} moved ${ref}`);
                    // The refused move may have left the work tree and index half way.
                    run(['merge', '--abort']);
                    run(['reset', '-q', '--hard', 'HEAD']);
                };
                const first = git(root, ['commit-tree', tree, '-p', initial, '-m', message]);
                const second = git(root, ['commit-tree', tree, '-p', first, '-m', 'chore: second']);
                const ref = `refs/heads/${main}`;
                // Which commits are read does not depend on the profile, and each shape costs
                // a guard run: strict gets the shapes that differ in how the commits arrive.
                const all = profile === 'clean';

                stays('two commits in one update', ref, () => run(['update-ref', ref, second, initial]));
                stays('a branch made at the commit', 'refs/heads/made', () => run(['update-ref', 'refs/heads/made', first]));
                if (all) {
                    stays('git branch at the commit', 'refs/heads/also', () => run(['branch', 'also', first]));
                    stays('update-ref with no old value', ref, () => run(['update-ref', ref, first]));
                    stays('checkout -B', ref, () => run(['checkout', '-q', '-B', main, first]));
                    stays('reset --hard', ref, () => run(['reset', '-q', '--hard', second]));
                }

                // Two commits made with the hooks off, then brought in with the hooks on.
                const off = ['-c', 'core.hooksPath=/dev/null'];
                git(root, ['checkout', '-q', '-b', 'side']);
                writeFileSync(join(root, 's1.txt'), 's1\n');
                git(root, ['add', 's1.txt']);
                git(root, [...off, 'commit', '-q', '-m', message]);
                writeFileSync(join(root, 's2.txt'), 's2\n');
                git(root, ['add', 's2.txt']);
                git(root, [...off, 'commit', '-q', '-m', 'chore: s2']);
                git(root, ['checkout', '-q', main]);
                stays('a fast-forward over two commits made with the hooks off', ref, () => run(['merge', '--ff-only', 'side']));
                if (all) stays('a merge of a commit made with the hooks off', ref, () => run(['merge', '--no-ff', '-m', 'merge side', 'side']));

                // Work that carries no attribution moves in every one of those shapes.
                const clean = git(root, ['commit-tree', tree, '-p', initial, '-m', 'feat: plain']);
                const cleanSecond = git(root, ['commit-tree', tree, '-p', clean, '-m', 'feat: plain two']);
                const moved = run(['update-ref', ref, cleanSecond, initial]);
                assert.equal(moved.status, 0, `${profile}: ${moved.stderr}`);
                assert.equal(tip(ref), cleanSecond, profile);
            }
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

// History that came from elsewhere is not the developer's to word, so it comes in
// however many commits move the branch.
test('the final guard lets history from elsewhere in, however many commits move a branch', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-ref-elsewhere-'));
    const trailer = 'Co-authored-by: Claude <noreply@anthropic.com>';
    try {
        isolatedGitConfig(base, () => {
            const upstream = makeRepo(base);
            git(upstream, ['config', 'user.email', 'mate@example.com']);
            git(upstream, ['config', 'user.name', 'Mate']);
            const clone = join(base, 'clone');
            git(base, ['clone', '-q', upstream, clone]);
            git(clone, ['config', 'user.email', 'test@example.com']);
            git(clone, ['config', 'user.name', 'Test']);
            execFileSync(process.execPath, [CLI, 'init', '--profile', 'strict'], { cwd: clone });
            const run = (args) => spawnSync('git', args, { cwd: clone, encoding: 'utf8' });
            const main = git(upstream, ['branch', '--show-current']);
            const empty = (cwd, subject) => git(cwd, ['commit', '-q', '--allow-empty', '-m', `${subject}\n\n${trailer}`]);

            for (const subject of ['one', 'two', 'three']) empty(upstream, subject);
            const pull = run(['pull', '-q', '--ff-only']);
            assert.equal(pull.status, 0, pull.stderr);

            git(upstream, ['checkout', '-q', '-b', 'feat']);
            empty(upstream, 'feat one');
            empty(upstream, 'feat two');
            git(upstream, ['checkout', '-q', main]);
            git(clone, ['fetch', '-q', 'origin']);
            const checkout = run(['checkout', '-q', '-b', 'feat', 'origin/feat']);
            assert.equal(checkout.status, 0, checkout.stderr);
            run(['checkout', '-q', main]);

            // Two commits this identity made on another machine come in as well.
            const own = join(base, 'own');
            mkdirSync(own);
            git(own, ['init', '-q']);
            git(own, ['config', 'user.email', 'test@example.com']);
            git(own, ['config', 'user.name', 'Test']);
            writeFileSync(join(own, 'README.md'), 'own\n');
            git(own, ['add', 'README.md']);
            git(own, ['commit', '-q', '-m', 'initial']);
            const copy = join(base, 'copy');
            git(base, ['clone', '-q', own, copy]);
            git(copy, ['config', 'user.email', 'test@example.com']);
            git(copy, ['config', 'user.name', 'Test']);
            execFileSync(process.execPath, [CLI, 'init', '--profile', 'strict'], { cwd: copy });
            empty(own, 'own one');
            empty(own, 'own two');
            const ownPull = spawnSync('git', ['pull', '-q', '--ff-only'], { cwd: copy, encoding: 'utf8' });
            assert.equal(ownPull.status, 0, ownPull.stderr);
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

// What was fetched from this repository itself, and an address given to the update
// alone, say nothing about who made a commit: the commits are still the ones made here.
test('the final guard does not take its own repository or an address given to the update for someone else', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-ref-own-fetch-'));
    const trailer = 'Co-authored-by: Claude <noreply@anthropic.com>';
    try {
        isolatedGitConfig(base, () => {
            for (const profile of ['clean', 'strict']) {
                const root = join(base, `repo-${profile}`);
                mkdirSync(root);
                git(root, ['init', '-q']);
                // Upper case on purpose: addresses are compared without regard to case.
                git(root, ['config', 'user.email', 'T@Example.INVALID']);
                git(root, ['config', 'user.name', 'Test']);
                writeFileSync(join(root, 'README.md'), 'initial\n');
                git(root, ['add', 'README.md']);
                git(root, ['commit', '-q', '-m', 'initial']);
                execFileSync(process.execPath, [CLI, 'init', '--profile', profile], { cwd: root });
                const main = git(root, ['branch', '--show-current']);
                const ref = `refs/heads/${main}`;
                // Two commits made with the hooks off, the first with the trailer.
                const off = ['-c', 'core.hooksPath=/dev/null'];
                git(root, ['checkout', '-q', '-b', 'side']);
                writeFileSync(join(root, 's1.txt'), 's1\n');
                git(root, ['add', 's1.txt']);
                git(root, [...off, 'commit', '-q', '-m', `feat: x\n\n${trailer}`]);
                writeFileSync(join(root, 's2.txt'), 's2\n');
                git(root, ['add', 's2.txt']);
                git(root, [...off, 'commit', '-q', '-m', 'chore: s2']);
                git(root, ['checkout', '-q', main]);
                const run = (args, environment = {}) => spawnSync('git', args, {
                    cwd: root,
                    encoding: 'utf8',
                    env: { ...process.env, ...environment },
                });
                const tip = () => run(['rev-parse', '-q', '--verify', ref]).stdout.trim();
                const stays = (label, move) => {
                    const before = tip();
                    const result = move();
                    assert.notEqual(result.status, 0, `${profile}: ${label}`);
                    assert.match(result.stderr, /attribution\.claude-coauthor/, `${profile}: ${label}`);
                    assert.equal(tip(), before, `${profile}: ${label} moved ${ref}`);
                    run(['merge', '--abort']);
                    run(['reset', '-q', '--hard', 'HEAD']);
                    return result;
                };

                const first = stays('a pull from this repository', () => run(['pull', '--ff-only', '.', 'side']));
                // The refused move may have left the files; the note says how to get back.
                assert.match(first.stderr, /git merge --abort/, profile);
                assert.match(first.stderr, /git reset --hard HEAD/, profile);
                // Each shape costs a guard run, and what is read does not depend on the profile:
                // strict gets one route by fetch and one by address.
                stays('an address given with -c to the update', () => run(['-c', 'user.email=other@example.com', 'merge', '--ff-only', 'side']));
                if (profile === 'clean') {
                    stays('a fetch from this repository and a merge of FETCH_HEAD', () => {
                        run(['fetch', '-q', '.', 'side']);
                        return run(['merge', '--no-ff', '--no-edit', 'FETCH_HEAD']);
                    });
                    stays('an address given in the environment to the update', () => run(['merge', '--ff-only', 'side'], {
                        GIT_COMMITTER_EMAIL: 'other@example.com',
                        GIT_COMMITTER_NAME: 'Other',
                    }));
                    stays('reset --hard under another address', () => run(['-c', 'user.email=other@example.com', 'reset', '--hard', 'side']));
                }
                // The commits are not the ones in the way, only how they arrive.
                const merged = run(['merge', '--ff-only', 'HEAD']);
                assert.equal(merged.status, 0, `${profile}: ${merged.stderr}`);
            }
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

// Without an identity nothing tells a teammate's commit from one made here, so a fetch
// that holds it decides. A commit a fetch brought in is not put on the list of what was
// refused: it can only be reworded where it was made, and the other routes stay open.
test('a clone with no identity takes a teammate commit, and a fetched commit is not listed as refused', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-ref-no-identity-'));
    const trailer = 'Co-authored-by: Claude <noreply@anthropic.com>';
    try {
        isolatedGitConfig(base, () => {
            const upstream = makeRepo(base);
            git(upstream, ['config', 'user.email', 'mate@example.com']);
            git(upstream, ['config', 'user.name', 'Mate']);
            const clone = join(base, 'clone');
            git(base, ['clone', '-q', upstream, clone]);
            execFileSync(process.execPath, [CLI, 'init', '--profile', 'strict'], { cwd: clone });
            // No name or address in any file and none to be guessed.
            git(clone, ['config', 'user.useConfigOnly', 'true']);
            assert.notEqual(spawnSync('git', ['var', 'GIT_COMMITTER_IDENT'], { cwd: clone }).status, 0, 'no identity');
            git(upstream, ['commit', '-q', '--allow-empty', '-m', `teammate\n\n${trailer}`]);
            const pull = spawnSync('git', ['pull', '-q', '--ff-only'], { cwd: clone, encoding: 'utf8' });
            assert.equal(pull.status, 0, pull.stderr);

            // The same user, on another machine with no hooks, made one commit with the trailer.
            const own = join(base, 'own');
            mkdirSync(own);
            git(own, ['init', '-q']);
            git(own, ['config', 'user.email', 'test@example.com']);
            git(own, ['config', 'user.name', 'Test']);
            writeFileSync(join(own, 'README.md'), 'own\n');
            git(own, ['add', 'README.md']);
            git(own, ['commit', '-q', '-m', 'initial']);
            const copy = join(base, 'copy');
            git(base, ['clone', '-q', own, copy]);
            git(copy, ['config', 'user.email', 'test@example.com']);
            git(copy, ['config', 'user.name', 'Test']);
            execFileSync(process.execPath, [CLI, 'init', '--profile', 'strict'], { cwd: copy });
            git(own, ['commit', '-q', '--allow-empty', '-m', `own\n\n${trailer}`]);
            const branch = git(own, ['branch', '--show-current']);
            const refused = spawnSync('git', ['pull', '--ff-only'], { cwd: copy, encoding: 'utf8' });
            assert.notEqual(refused.status, 0, 'one commit under the local address is read');
            assert.match(refused.stderr, /came in with a fetch/);
            const ledger = join(copy, '.git', 'aimhooman', 'refused-commits');
            assert.equal(existsSync(ledger) ? readFileSync(ledger, 'utf8').trim() : '', '', 'not listed as refused');
            const merge = spawnSync('git', ['merge', '--no-ff', '--no-edit', `origin/${branch}`], { cwd: copy, encoding: 'utf8' });
            assert.equal(merge.status, 0, merge.stderr);
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

// The guard keeps a list of what it refused. Committing under another address,
// or a pull from the repository itself that leaves the commit in FETCH_HEAD,
// only changes who seems to have made it.
test('a refused commit or merge stays out under another identity', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-ref-other-identity-'));
    const trailer = 'Co-authored-by: Claude <noreply@anthropic.com>';
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            execFileSync(process.execPath, [CLI, 'init', '--profile', 'clean'], { cwd: root });
            const run = (args) => spawnSync('git', args, { cwd: root, encoding: 'utf8' });
            const refusedSha = (result) => {
                assert.notEqual(result.status, 0, result.stderr);
                return /proposed commit ([0-9a-f]+)/.exec(result.stderr)[1];
            };
            const before = git(root, ['rev-parse', 'HEAD']);
            const commit = refusedSha(run(['commit', '--allow-empty', '--no-verify', '-m', `mine\n\n${trailer}`]));
            for (const args of [
                ['-c', 'user.email=other@example.com', 'pull', '-q', '--ff-only', '.', commit],
                ['-c', 'user.email=other@example.com', 'merge', '-q', '--ff-only', commit],
            ]) {
                assert.notEqual(run(args).status, 0, args.join(' '));
                assert.equal(git(root, ['rev-parse', 'HEAD']), before, args.join(' '));
            }

            const main = git(root, ['branch', '--show-current']);
            git(root, ['checkout', '-q', '-b', 'side']);
            git(root, ['commit', '-q', '--allow-empty', '-m', 'side work']);
            git(root, ['checkout', '-q', main]);
            git(root, ['commit', '-q', '--allow-empty', '-m', 'main work']);
            const tip = git(root, ['rev-parse', 'HEAD']);
            const merge = refusedSha(run(['merge', '--no-ff', '--no-verify', '-m', `Merge side\n\n${trailer}`, 'side']));
            git(root, ['merge', '--abort']);
            assert.notEqual(run(['-c', 'user.email=other@example.com', 'merge', '-q', '--ff-only', merge]).status, 0);
            assert.equal(git(root, ['rev-parse', 'HEAD']), tip);

            // An empty ref file, as a crash can leave, is no reason to refuse.
            writeFileSync(join(root, '.git', 'refs', 'heads', 'broken'), '');
            writeFileSync(join(root, 'AGENTS.md'), '# Agent instructions\n');
            git(root, ['add', 'AGENTS.md']);
            const reviewed = run(['commit', '-q', '--no-verify', '-m', 'Add agent instructions']);
            assert.equal(reviewed.status, 0, reviewed.stderr);
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

// log.showSignature prints the check of a signed commit before the format asked
// for, which made every signed commit read as someone else's.
test('a signed merge made here is read as made here', (t) => {
    const base = mkdtempSync(join(tmpdir(), 'aim-ref-signed-'));
    const trailer = 'Co-authored-by: Claude <noreply@anthropic.com>';
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            const key = join(base, 'key');
            const made = spawnSync('ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-C', '', '-f', key], { encoding: 'utf8' });
            if (made.status !== 0) {
                t.skip('needs ssh-keygen');
                return;
            }
            writeFileSync(join(base, 'allowed'), `test@example.com ${readFileSync(`${key}.pub`, 'utf8')}`);
            for (const [name, value] of [
                ['gpg.format', 'ssh'],
                ['user.signingkey', key],
                ['commit.gpgsign', 'true'],
                ['gpg.ssh.allowedSignersFile', join(base, 'allowed')],
                ['log.showSignature', 'true'],
            ]) git(root, ['config', name, value]);
            const main = git(root, ['branch', '--show-current']);
            git(root, ['checkout', '-q', '-b', 'side']);
            const signed = spawnSync('git', ['commit', '-q', '--allow-empty', '-m', 'side work'], { cwd: root, encoding: 'utf8' });
            if (signed.status !== 0) {
                t.skip(`this Git cannot sign with SSH: ${signed.stderr.trim()}`);
                return;
            }
            git(root, ['checkout', '-q', main]);
            execFileSync(process.execPath, [CLI, 'init', '--profile', 'clean'], { cwd: root });
            git(root, ['commit', '-q', '--allow-empty', '-m', 'main work']);
            const tip = git(root, ['rev-parse', 'HEAD']);
            const merge = spawnSync('git', ['merge', '--no-ff', '--no-verify', '-m', `Merge side\n\n${trailer}`, 'side'], {
                cwd: root, encoding: 'utf8',
            });
            assert.notEqual(merge.status, 0, merge.stderr);
            assert.equal(git(root, ['rev-parse', 'HEAD']), tip);
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

// A shallow clone's tip has no parent in the clone to diff against. The clone
// under global hooks still succeeds instead of stopping on an incomplete scan.
test('a shallow clone succeeds under global hooks', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-ref-shallow-clone-'));
    try {
        isolatedGitConfig(base, () => {
            const upstream = makeRepo(base);
            for (const n of [1, 2]) {
                writeFileSync(join(upstream, `f${n}.txt`), `${n}\n`);
                git(upstream, ['add', `f${n}.txt`]);
                git(upstream, ['commit', '-q', '-m', `c${n}`]);
            }
            const env = { ...process.env, HOME: join(base, 'home'), USERPROFILE: join(base, 'home') };
            execFileSync(process.execPath, [CLI, 'init', '--global', '--yes'], { cwd: base, env });
            const clone = spawnSync('git', ['clone', '-q', '--depth', '1', pathToFileURL(upstream).href, join(base, 'shallow')], {
                cwd: base, env, encoding: 'utf8',
            });
            assert.equal(clone.status, 0, clone.stderr);
            assert.equal(git(join(base, 'shallow'), ['rev-parse', 'HEAD']), git(upstream, ['rev-parse', 'HEAD']));
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

// `git symbolic-ref HEAD refs/wip/x` points HEAD outside refs/heads. A commit
// there moves refs/wip/x alone, and the prepared phase never names HEAD.
test('the final guard scans a commit made while HEAD names a ref outside refs/heads', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-ref-symbolic-head-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            const main = git(root, ['branch', '--show-current']);
            execFileSync(process.execPath, [CLI, 'init'], { cwd: root });
            const before = git(root, ['rev-parse', 'HEAD']);
            git(root, ['update-ref', 'refs/wip/x', 'HEAD']);
            git(root, ['symbolic-ref', 'HEAD', 'refs/wip/x']);
            mkdirSync(join(root, '.claude'));
            writeFileSync(join(root, '.claude', 'settings.local.json'), '{}\n');
            git(root, ['add', '-f', '.claude/settings.local.json']);
            const commit = spawnSync('git', ['commit', '--no-verify', '-m', 'wip'], { cwd: root, encoding: 'utf8' });
            assert.notEqual(commit.status, 0, commit.stderr);
            assert.match(commit.stderr, /claude\.local-settings/);
            assert.equal(git(root, ['rev-parse', 'refs/wip/x']), before);

            const artifact = git(root, ['commit-tree', git(root, ['write-tree']), '-p', before, '-m', 'wip']);
            const direct = refcheckPrepared(root, `${before} ${artifact} refs/wip/x\n`);
            assert.equal(direct.status, 10, direct.stderr);
            git(root, ['symbolic-ref', 'HEAD', `refs/heads/${main}`]);
            const elsewhere = refcheckPrepared(root, `${before} ${artifact} refs/wip/x\n`);
            assert.equal(elsewhere.status, 0, 'a ref HEAD does not name is no branch to guard');
            git(root, ['checkout', '-q', '--detach']);
            const detached = refcheckPrepared(root, `${before} ${artifact} refs/wip/x\n`);
            assert.equal(detached.status, 0, 'a detached HEAD names no ref');
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

// Only the prepared phase of a transaction that moves a branch or a detached
// HEAD has anything to scan. The preparing phase, a branch switch (a symbolic
// HEAD line) and a tag are answered by the dispatcher's presence check.
test('a reference transaction starts Node only for the prepared phase of a branch move', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-ref-spawns-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            git(root, ['branch', 'other']);
            const log = join(base, 'spawns.log');
            const wrapper = join(base, 'logging-cli.mjs');
            writeFileSync(wrapper, [
                "import { appendFileSync } from 'node:fs';",
                `appendFileSync(${JSON.stringify(log)}, process.argv.slice(2).join(' ') + '\\n');`,
                `await import(${JSON.stringify(new URL('../bin/aimhooman.mjs', import.meta.url).href)});`,
            ].join('\n'));
            installHooks(openRepo(root), wrapper);
            const refchecks = (args) => {
                writeFileSync(log, '');
                const result = spawnSync('git', args, { cwd: root, encoding: 'utf8' });
                assert.equal(result.status, 0, result.stderr);
                return readFileSync(log, 'utf8').split('\n').filter((line) => line.startsWith('refcheck'));
            };
            assert.deepEqual(refchecks(['checkout', '-q', 'other']), []);
            assert.deepEqual(refchecks(['tag', 'v1']), []);
            writeFileSync(join(root, 'README.md'), 'changed\n');
            git(root, ['add', 'README.md']);
            assert.deepEqual(refchecks(['commit', '-q', '-m', 'change']), ['refcheck prepared']);
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

// A commit on a detached HEAD moves HEAD itself, not a branch. The dispatcher has to
// hand it to the guard: --no-verify skips pre-commit and commit-msg, so this is the
// only check left between the commit and the ref.
test('the installed dispatcher hands a commit made on a detached HEAD to the final guard', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-ref-detached-commit-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            execFileSync(process.execPath, [CLI, 'init', '--profile', 'clean'], { cwd: root });
            git(root, ['checkout', '-q', '--detach']);
            const head = git(root, ['rev-parse', 'HEAD']);
            mkdirSync(join(root, '.claude'), { recursive: true });
            writeFileSync(join(root, '.claude', 'session.json'), '{"session":"local"}\n');
            git(root, ['add', '-f', '.claude/session.json']);

            const commit = spawnSync('git', ['commit', '--no-verify', '-q', '-m', 'session state'], {
                cwd: root,
                encoding: 'utf8',
            });
            assert.notEqual(commit.status, 0, commit.stdout + commit.stderr);
            assert.match(commit.stderr, /claude\.session-state/);
            assert.match(commit.stderr, /was rejected before refs changed/);
            assert.equal(git(root, ['rev-parse', 'HEAD']), head);
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

// A path allowed in once (then un-allowed) used to block every later commit
// on the branch, because the full-tree scan re-tried the inherited file on
// each new commit. Judging by the change set instead means an unrelated edit
// lands; the file stays visible to a tracked audit for cleanup.
test('removing an override no longer blocks unrelated later commits', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-ref-override-removal-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            execFileSync(process.execPath, [CLI, 'init', '--profile', 'clean'], { cwd: root });
            writeFileSync(join(root, '.claude.json'), '{"session":true}\n');
            git(root, ['add', '-f', '.claude.json']);
            execFileSync(process.execPath, [
                CLI, 'allow', '.claude.json', '--reason', 'fixture',
            ], { cwd: root });
            git(root, ['commit', '-q', '-m', 'add fixture file']);
            execFileSync(process.execPath, [CLI, 'override', 'reset', '--all'], { cwd: root });

            // Override is gone, but a commit that does not re-stage .claude.json
            // must still land: the file is already history, blocking will not
            // remove it.
            writeFileSync(join(root, 'README.md'), 'changed\n');
            git(root, ['add', 'README.md']);
            const after = spawnSync('git', ['commit', '-m', 'unrelated edit'], {
                cwd: root,
                encoding: 'utf8',
            });
            assert.equal(after.status, 0, after.stderr);

            // Re-staging the path is still caught, so the override removal is
            // not a way to add more of the same file.
            writeFileSync(join(root, '.claude.json'), '{"session":2}\n');
            git(root, ['add', '-f', '.claude.json']);
            const restage = spawnSync('git', ['commit', '-m', 'touch fixture'], {
                cwd: root,
                encoding: 'utf8',
            });
            assert.notEqual(restage.status, 0, restage.stderr);
            assert.match(restage.stderr, /claude\.session-state|rejected before refs changed/);
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('final reference scan carries an exact staged instruction review into the direct tip', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-ref-staged-review-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            execFileSync(process.execPath, [CLI, 'init', '--profile', 'strict'], { cwd: root });
            writeFileSync(join(root, 'AGENTS.md'), '# Maintainer reviewed\n');
            git(root, ['add', 'AGENTS.md']);
            execFileSync(process.execPath, [
                CLI, 'review', 'AGENTS.md', '--head', 'HEAD', '--reason', 'maintainer review',
            ], { cwd: root });

            const commit = spawnSync('git', ['commit', '-m', 'add reviewed instructions'], {
                cwd: root,
                encoding: 'utf8',
            });
            assert.equal(commit.status, 0, commit.stderr);
            assert.equal(git(root, ['show', 'HEAD:AGENTS.md']), '# Maintainer reviewed');
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

// The block for an unreviewed strict-policy migration used to say "use the
// reviewed migration command" without naming it. The remediation now prints
// the exact invocation, oids included — and it must work when run as printed.
test('a blocked policy downgrade prints the exact policy-review command that then unlocks it', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-policy-migration-msg-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            writeFileSync(
                join(root, '.aimhooman.json'),
                JSON.stringify({ schema_version: 1, profile: 'strict' }) + '\n',
            );
            git(root, ['add', '.aimhooman.json']);
            git(root, ['commit', '--no-verify', '-q', '-m', 'strict baseline']);
            execFileSync(process.execPath, [CLI, 'init', '--profile', 'strict'], { cwd: root });
            const oldObject = git(root, ['rev-parse', 'HEAD:.aimhooman.json']);
            writeFileSync(
                join(root, '.aimhooman.json'),
                JSON.stringify({ schema_version: 1, profile: 'clean' }) + '\n',
            );
            git(root, ['add', '.aimhooman.json']);
            const newObject = git(root, ['rev-parse', ':.aimhooman.json']);

            const blocked = spawnSync('git', ['commit', '-m', 'unreviewed downgrade'], {
                cwd: root,
                encoding: 'utf8',
            });
            assert.notEqual(blocked.status, 0, blocked.stderr);
            assert.match(blocked.stderr, /cannot be downgraded without a bound review/);
            const expected = `aimhooman policy-review --head HEAD --staged --old ${oldObject} --new ${newObject} --reason`;
            assert.ok(
                blocked.stderr.includes(expected),
                `remediation must print the exact command.\nwanted: ${expected}\ngot:\n${blocked.stderr}`,
            );

            // Run it as printed (reason text is the user's), then the commit passes.
            execFileSync(process.execPath, [
                CLI, 'policy-review', '--head', 'HEAD', '--staged',
                '--old', oldObject, '--new', newObject, '--reason', 'reviewed policy migration',
            ], { cwd: root });
            const commit = spawnSync('git', ['commit', '-m', 'reviewed downgrade'], {
                cwd: root,
                encoding: 'utf8',
            });
            assert.equal(commit.status, 0, commit.stderr);
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('final reference scan carries an exact staged policy migration into the direct tip', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-ref-staged-policy-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            writeFileSync(
                join(root, '.aimhooman.json'),
                JSON.stringify({ schema_version: 1, profile: 'strict' }) + '\n',
            );
            git(root, ['add', '.aimhooman.json']);
            git(root, ['commit', '--no-verify', '-q', '-m', 'strict baseline']);
            execFileSync(process.execPath, [CLI, 'init', '--profile', 'strict'], { cwd: root });
            const oldObject = git(root, ['rev-parse', 'HEAD:.aimhooman.json']);
            writeFileSync(
                join(root, '.aimhooman.json'),
                JSON.stringify({ schema_version: 1, profile: 'clean' }) + '\n',
            );
            git(root, ['add', '.aimhooman.json']);
            const newObject = git(root, ['rev-parse', ':.aimhooman.json']);
            execFileSync(process.execPath, [
                CLI, 'policy-review', '--head', 'HEAD', '--staged',
                '--old', oldObject, '--new', newObject, '--reason', 'approved migration',
            ], { cwd: root });

            const commit = spawnSync('git', ['commit', '-m', 'approved policy migration'], {
                cwd: root,
                encoding: 'utf8',
            });
            assert.equal(commit.status, 0, commit.stderr);
            assert.equal(
                JSON.parse(git(root, ['show', 'HEAD:.aimhooman.json'])).profile,
                'clean',
            );
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('final staged review mapping rejects changed blobs, mode flips, and intermediate commits', async (t) => {
    const runScenario = (name, build) => {
        const base = mkdtempSync(join(tmpdir(), `aim-ref-review-${name}-`));
        try {
            isolatedGitConfig(base, () => {
                const root = makeRepo(base);
                execFileSync(process.execPath, [CLI, 'init', '--profile', 'strict'], { cwd: root });
                const before = git(root, ['rev-parse', 'HEAD']);
                writeFileSync(join(root, 'AGENTS.md'), '# Reviewed bytes\n');
                git(root, ['add', 'AGENTS.md']);
                execFileSync(process.execPath, [
                    CLI, 'review', 'AGENTS.md', '--head', 'HEAD', '--reason', 'maintainer review',
                ], { cwd: root });
                const proposed = build(root, before);
                const branch = git(root, ['branch', '--show-current']);
                const update = spawnSync('git', [
                    'update-ref', `refs/heads/${branch}`, proposed, before,
                ], { cwd: root, encoding: 'utf8' });
                assert.notEqual(update.status, 0, update.stderr);
                assert.equal(git(root, ['rev-parse', 'HEAD']), before);
                assert.match(update.stderr, /generic\.agent-instructions|rejected before refs changed/);
            });
        } finally {
            rmSync(base, { recursive: true, force: true });
        }
    };

    await t.test('changed blob', () => runScenario('blob', (root, before) => {
        writeFileSync(join(root, 'AGENTS.md'), '# Changed after review\n');
        git(root, ['add', 'AGENTS.md']);
        const tree = git(root, ['write-tree']);
        return git(root, ['commit-tree', tree, '-p', before, '-m', 'changed blob']);
    }));

    await t.test('same blob with symlink mode', () => runScenario('mode', (root, before) => {
        const oid = git(root, ['rev-parse', ':AGENTS.md']);
        git(root, ['update-index', '--add', '--cacheinfo', `120000,${oid},AGENTS.md`]);
        const tree = git(root, ['write-tree']);
        return git(root, ['commit-tree', tree, '-p', before, '-m', 'mode flip']);
    }));

    await t.test('reviewed path first appears in an intermediate commit', () => (
        runScenario('intermediate', (root, before) => {
            const tree = git(root, ['write-tree']);
            const intermediate = git(root, [
                'commit-tree', tree, '-p', before, '-m', 'intermediate instructions',
            ]);
            return git(root, ['commit-tree', tree, '-p', intermediate, '-m', 'proposed tip']);
        })
    ));
});

test('generated hook allows the operation when its embedded CLI cannot run', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-hooks-missing-cli-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            const repo = openRepo(root);
            const hooks = git(root, ['rev-parse', '--path-format=absolute', '--git-path', 'hooks']);
            installHooks(repo, join(base, 'missing-cli.mjs'));
            // Stage content so the pre-commit fast path (empty index → skip)
            // does not legitimately bypass the guard this test drives.
            writeFileSync(join(root, 'staged.txt'), 'staged\n');
            git(root, ['add', 'staged.txt']);
            const out = spawnSync(HOOK_SHELL, [shellArgumentPath(join(hooks, 'pre-commit'))], {
                cwd: root,
                encoding: 'utf8',
                env: { ...process.env, PATH: '' },
            });
            assert.equal(out.status, 0, out.stderr);
            assert.match(out.stderr, /guard unavailable/);
            assert.match(out.stderr, /allowing this operation without protection/);
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

// Clean and compliance warn and go on when the CLI file is gone, because a cleaned
// npx cache or a switched Node version moves it without anyone meaning to switch
// the guard off. Strict cancels instead of trusting, as it does for a missing
// interpreter, and says how to put the guard back.
test('a strict dispatcher stops the operation when its embedded CLI is missing', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-hooks-strict-missing-cli-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            const repo = openRepo(root);
            const hooks = git(root, ['rev-parse', '--path-format=absolute', '--git-path', 'hooks']);
            installHooks(repo, join(base, 'missing-cli.mjs'));
            writeFileSync(join(root, 'staged.txt'), 'staged\n');
            git(root, ['add', 'staged.txt']);
            const drive = (name) => spawnSync(HOOK_SHELL, [shellArgumentPath(join(hooks, name))], {
                cwd: root,
                encoding: 'utf8',
                env: { ...process.env, PATH: '' },
            });
            assert.equal(drive('pre-commit').status, 0, 'clean: the warning and go on, as before');
            mkdirSync(join(root, '.git', 'aimhooman'), { recursive: true });
            writeFileSync(join(root, '.git', 'aimhooman', 'config.json'), '{\n  "schema_version": 1,\n  "profile": "strict"\n}\n');
            const strict = drive('pre-commit');
            assert.equal(strict.status, 20, strict.stderr);
            assert.match(strict.stderr, /CLI is missing/);
            assert.match(strict.stderr, /strict/);
            assert.doesNotMatch(strict.stderr, /allowing this operation/);
            writeFileSync(join(root, '.git', 'aimhooman', 'config.json'), '{"schema_version":1,"profile":"compliance"}\n');
            assert.equal(drive('pre-commit').status, 0, 'compliance goes on with the warning');
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

// A dispatcher whose pinned interpreter has moved: `brew upgrade node`, an nvm
// switch, an fnm or volta shim all relocate the process.execPath that init pins.
// The CLI file is still there, but a .mjs file is inert without an interpreter,
// so what the dispatcher may do next depends entirely on whether any Node exists.
function repoWithMovedNodePin(base) {
    const root = makeRepo(base);
    const repo = openRepo(root);
    const hooks = git(root, ['rev-parse', '--path-format=absolute', '--git-path', 'hooks']);
    const cli = join(base, 'cli.mjs');
    writeFileSync(cli, '');
    installHooks(repo, cli);
    // Stage content so the pre-commit fast path (empty index → skip) does not
    // legitimately bypass the Node-pin checks under test.
    writeFileSync(join(root, 'staged.txt'), 'staged\n');
    git(root, ['add', 'staged.txt']);
    const hookPath = join(hooks, 'pre-commit');
    writeFileSync(hookPath, readFileSync(hookPath, 'utf8')
        .replace(/^AIMHOOMAN_NODE=.*$/m, `AIMHOOMAN_NODE='${join(base, 'gone', 'node')}'`));
    return { root, hookPath };
}

test('a moved Node pin stops the operation while a Node exists to run the remedy', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-hooks-moved-node-'));
    try {
        isolatedGitConfig(base, () => {
            const { root, hookPath } = repoWithMovedNodePin(base);
            // PATH carries a Node, so `aimhooman init` and `aimhooman uninstall`
            // both run: stopping here costs one command and is recoverable.
            const out = spawnSync(HOOK_SHELL, [shellArgumentPath(hookPath)], {
                cwd: root,
                encoding: 'utf8',
                env: { ...process.env, PATH: dirname(process.execPath) },
            });
            assert.notEqual(out.status, 0, 'a guard that could run must not allow the commit');
            assert.match(out.stderr, /pinned Node interpreter is missing/);
            assert.match(out.stderr, /aimhooman init/);
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

// The pinned file is there and no longer starts: a library it loads went with an upgrade of
// another package. The loader says what is missing and nothing of the remedy.
test('a Node pin that no longer starts stops the operation and names the remedy', { skip: process.platform === 'win32' }, () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-hooks-broken-node-'));
    try {
        isolatedGitConfig(base, () => {
            const { root, hookPath } = repoWithMovedNodePin(base);
            const broken = join(base, 'node');
            writeFileSync(broken, '#!/bin/sh\necho "dyld: Library not loaded" >&2\nkill -ABRT $$\n');
            chmodSync(broken, 0o755);
            writeFileSync(hookPath, readFileSync(hookPath, 'utf8').replace(/^AIMHOOMAN_NODE=.*$/m, `AIMHOOMAN_NODE='${broken}'`));
            const out = spawnSync(HOOK_SHELL, [shellArgumentPath(hookPath)], {
                cwd: root,
                encoding: 'utf8',
                env: { ...process.env, PATH: dirname(process.execPath) },
            });
            assert.equal(out.status, 134, 'the status of the interpreter is the hook\'s');
            assert.match(out.stderr, /pinned Node interpreter did not finish/);
            assert.match(out.stderr, /aimhooman init/);
            // A CLI that ran and refused has said why itself.
            writeFileSync(broken, '#!/bin/sh\nexit 10\n');
            const refused = spawnSync(HOOK_SHELL, [shellArgumentPath(hookPath)], {
                cwd: root,
                encoding: 'utf8',
                env: { ...process.env, PATH: dirname(process.execPath) },
            });
            assert.equal(refused.status, 10);
            assert.doesNotMatch(refused.stderr, /did not finish/);
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('a moved Node pin allows the operation when no Node exists to run the remedy', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-hooks-no-node-'));
    try {
        isolatedGitConfig(base, () => {
            const { root, hookPath } = repoWithMovedNodePin(base);
            // No Node anywhere: 'init' and 'uninstall' are both Node programs, so
            // refusing would leave the repository unusable with no supported way
            // to remove these hooks. Degrading is the only honest answer.
            const out = spawnSync(HOOK_SHELL, [shellArgumentPath(hookPath)], {
                cwd: root,
                encoding: 'utf8',
                env: { ...process.env, PATH: '' },
            });
            assert.equal(out.status, 0, 'refusing here would trap the repository');
            assert.match(out.stderr, /no Node interpreter found/);
            assert.match(out.stderr, /without protection/);

            // Strict always fails closed even when PATH has no Node interpreter, while clean and
            // compliance keep the fail-open degradation above.
            mkdirSync(join(root, '.git', 'aimhooman'), { recursive: true });
            writeFileSync(join(root, '.git', 'aimhooman', 'config.json'), '{"schema_version":1,"profile":"compliance"}\n');
            const compliance = spawnSync(HOOK_SHELL, [shellArgumentPath(hookPath)], {
                cwd: root,
                encoding: 'utf8',
                env: { ...process.env, PATH: '' },
            });
            assert.equal(compliance.status, 0, compliance.stderr);

            writeFileSync(join(root, '.git', 'aimhooman', 'config.json'), '{"schema_version":1,"profile":"strict"}\n');
            const strictLocal = spawnSync(HOOK_SHELL, [shellArgumentPath(hookPath)], {
                cwd: root,
                encoding: 'utf8',
                env: { ...process.env, PATH: '' },
            });
            assert.equal(strictLocal.status, 20, strictLocal.stderr);
            assert.match(strictLocal.stderr, /pinned Node interpreter is missing/);
            assert.match(strictLocal.stderr, /strict/);
            assert.doesNotMatch(strictLocal.stderr, /allowing this operation/);

            writeFileSync(join(root, '.git', 'aimhooman', 'config.json'), '{"schema_version":1,"profile":"clean"}\n');
            writeFileSync(join(root, '.aimhooman.json'), '{"schema_version":1,"profile":"strict"}\n');
            git(root, ['add', '.aimhooman.json']);
            const strictProject = spawnSync(HOOK_SHELL, [shellArgumentPath(hookPath)], {
                cwd: root,
                encoding: 'utf8',
                env: { ...process.env, PATH: '' },
            });
            assert.equal(strictProject.status, 20, strictProject.stderr);
            assert.match(strictProject.stderr, /strict/);
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

// The commit-msg dispatcher greps the message for the
// attribution anchors and skips the Node spawn when none is present. These
// tests drive the dispatcher with a missing CLI: a skipped spawn stays silent,
// a taken spawn hits the fail-open 'guard unavailable' path.
test('commit-msg fast path skips the Node spawn only with a clean message, no local pack, and pre-commit intact', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-hooks-fastpath-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            const repo = openRepo(root);
            const hooks = git(root, ['rev-parse', '--path-format=absolute', '--git-path', 'hooks']);
            installHooks(repo, join(base, 'missing-cli.mjs'));
            const hook = join(hooks, 'commit-msg');
            const message = join(base, 'message.txt');
            const drive = () => spawnSync(HOOK_SHELL, [shellArgumentPath(hook), shellArgumentPath(message)], {
                cwd: root,
                encoding: 'utf8',
                env: { ...process.env, PATH: '' },
            });

            writeFileSync(message, 'plain subject\n');
            const clean = drive();
            assert.equal(clean.status, 0, clean.stderr);
            assert.doesNotMatch(clean.stderr, /guard unavailable/);

            writeFileSync(message, 'update\n\nCo-authored-by: Claude <noreply@anthropic.com>\n');
            const anchored = drive();
            assert.equal(anchored.status, 0, anchored.stderr);
            assert.match(anchored.stderr, /guard unavailable/);

            // A byte that is no UTF-8 in front of the anchor hides it from no search.
            writeFileSync(message, Buffer.concat([Buffer.from([0x75, 0x70, 0x20, 0xff, 0xfe, 0x20]), Buffer.from('Co-authored-by: Claude <noreply@anthropic.com>\n')]));
            const bytes = drive();
            assert.equal(bytes.status, 0, bytes.stderr);
            assert.match(bytes.stderr, /guard unavailable/);

            // A local pack can declare message rules the anchors do not cover,
            // so its mere presence disables the fast path.
            mkdirSync(join(root, '.git', 'aimhooman', 'rules'), { recursive: true });
            writeFileSync(join(root, '.git', 'aimhooman', 'rules', 'local.json'), '[]');
            writeFileSync(message, 'plain subject\n');
            const packed = drive();
            assert.equal(packed.status, 0, packed.stderr);
            assert.match(packed.stderr, /guard unavailable/);
            rmSync(join(root, '.git', 'aimhooman', 'rules', 'local.json'));

            // With the pre-commit dispatcher gone, its "tree already scanned"
            // premise is void, so the fast path yields even for a clean message.
            renameSync(join(hooks, 'pre-commit'), join(hooks, 'pre-commit.parked'));
            const degraded = drive();
            assert.equal(degraded.status, 0, degraded.stderr);
            assert.match(degraded.stderr, /guard unavailable/);
            renameSync(join(hooks, 'pre-commit.parked'), join(hooks, 'pre-commit'));
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

// The fast path is only sound while every message-kind rule carries one of the
// anchor literals; this walks the shipped pack so a new rule without an anchor
// fails here instead of silently bypassing the commit-msg guard.
test('every built-in message rule carries a literal the commit-msg fast path greps for', () => {
    const anchors = MESSAGE_ANCHOR_ERE.split('|').map((anchor) => anchor.replace(/\\/g, '').toLowerCase());
    const pack = JSON.parse(readFileSync(join(process.cwd(), 'rules', 'attribution.json'), 'utf8'));
    const messageRules = pack.filter((rule) => rule.kind === 'message');
    assert.ok(messageRules.length > 0, 'expected message rules in rules/attribution.json');
    for (const rule of messageRules) {
        for (const pattern of rule.match?.content || []) {
            const normalized = pattern.replace(/\\/g, '').toLowerCase();
            assert.ok(
                anchors.some((anchor) => normalized.includes(anchor)),
                `${rule.id} pattern carries no fast-path anchor: ${pattern}`,
            );
        }
    }
});

test('commit-msg fast path recognizes expanded attribution anchors instead of skipping Node', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-hooks-attr-anchors-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            const repo = openRepo(root);
            const hooks = git(root, ['rev-parse', '--path-format=absolute', '--git-path', 'hooks']);
            installHooks(repo, join(base, 'missing-cli.mjs'));
            const hook = join(hooks, 'commit-msg');
            const message = join(base, 'message.txt');
            const lines = [
                'Made-with: AMP',
                'Reviewed-by: Devin <devin-ai-integration[bot]@users.noreply.github.com>',
                'Co-authored-by: Copilot <copilot@github.com>',
                'Assisted-by: Amp <amp@ampcode.com>',
            ];
            for (const line of lines) {
                assert.match(line, new RegExp(MESSAGE_ANCHOR_ERE, 'i'), `no anchor for: ${line}`);
                writeFileSync(message, `Subject\n\n${line}\n`);
                const res = spawnSync(HOOK_SHELL, [shellArgumentPath(hook), shellArgumentPath(message)], {
                    cwd: root,
                    encoding: 'utf8',
                    env: { ...process.env, PATH: '' },
                });
                assert.equal(res.status, 0, `${line}: ${res.stderr}`);
                assert.match(res.stderr, /guard unavailable/, `fast path wrongly skipped: ${line}`);
            }
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

// pre-commit with a proven-empty index skips the Node spawn.
test('pre-commit fast path skips the Node spawn when nothing is staged', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-hooks-empty-index-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            const repo = openRepo(root);
            const hooks = git(root, ['rev-parse', '--path-format=absolute', '--git-path', 'hooks']);
            installHooks(repo, join(base, 'missing-cli.mjs'));
            const hook = join(hooks, 'pre-commit');
            const drive = () => spawnSync(HOOK_SHELL, [shellArgumentPath(hook)], {
                cwd: root,
                encoding: 'utf8',
                env: { ...process.env, PATH: '' },
            });

            const empty = drive();
            assert.equal(empty.status, 0, empty.stderr);
            assert.doesNotMatch(empty.stderr, /guard unavailable/);

            writeFileSync(join(root, 'staged.txt'), 'staged\n');
            git(root, ['add', 'staged.txt']);
            const staged = drive();
            assert.equal(staged.status, 0, staged.stderr);
            assert.match(staged.stderr, /guard unavailable/);
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('chained hook failure is returned without running the final guard', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-hooks-status-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            const repo = openRepo(root);
            const hooks = git(root, ['rev-parse', '--path-format=absolute', '--git-path', 'hooks']);
            writeFileSync(join(hooks, 'pre-commit'), '#!/bin/sh\nexit 23\n', { mode: 0o755 });
            chmodSync(join(hooks, 'pre-commit'), 0o755);
            installHooks(repo, CLI);

            const out = spawnSync(
                HOOK_SHELL,
                [shellArgumentPath(join(hooks, 'pre-commit'))],
                { cwd: root, encoding: 'utf8' },
            );
            assert.equal(out.status, 23);
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

// pre-commit/commit-msg marker dedup. After a clean, complete pre-commit
// scan, pre-commit records the staged tree sha so commit-msg can skip its
// duplicate tree scan. These tests verify the marker is written on a clean
// commit, NOT written when pre-commit blocks, and that a --no-verify commit
// (no marker) still gets its staged content scanned by commit-msg (fallback).
test('pre-commit records a clean-tree marker that commit-msg can reuse', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-marker-clean-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            execFileSync(process.execPath, [CLI, 'init', '--profile', 'clean'], { cwd: root });
            const markerPath = join(root, '.git', 'aimhooman', 'precommit-clean.json');

            // A clean commit: pre-commit scans, finds nothing, records the marker.
            writeFileSync(join(root, 'README.md'), 'changed\n');
            git(root, ['add', 'README.md']);
            assert.equal(existsSync(markerPath), false, 'no marker before the first clean commit');
            const commit = spawnSync('git', ['commit', '-m', 'clean change'], { cwd: root, encoding: 'utf8' });
            assert.equal(commit.status, 0, `clean commit failed: ${commit.stderr}`);
            assert.equal(existsSync(markerPath), true, 'clean pre-commit must record the marker for commit-msg');
            const marker = JSON.parse(readFileSync(markerPath, 'utf8'));
            assert.equal(marker.complete, true);
            assert.ok(typeof marker.tree === 'string' && marker.tree.length > 0, 'marker carries the tree sha');
            assert.equal(marker.profile, 'clean');
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('pre-commit does not record a marker when it blocks (commit-msg must still scan)', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-marker-block-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            execFileSync(process.execPath, [CLI, 'init', '--profile', 'strict'], { cwd: root });
            const markerPath = join(root, '.git', 'aimhooman', 'precommit-clean.json');

            // Stage a blocked file. pre-commit blocks and must NOT record a
            // marker, so commit-msg (if it ran) would fall back to the full scan.
            writeFileSync(join(root, '.claude.json'), '{"session":true}\n');
            git(root, ['add', '-f', '.claude.json']);
            const commit = spawnSync('git', ['commit', '-m', 'blocked'], { cwd: root, encoding: 'utf8' });
            assert.notEqual(commit.status, 0, 'a staged blocked file must block the commit');
            assert.equal(existsSync(markerPath), false, 'a blocking pre-commit must not record a clean marker');
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('a --no-verify commit with a staged blocked file is still stopped by commit-msg (no marker fallback)', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-marker-noverify-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            execFileSync(process.execPath, [CLI, 'init', '--profile', 'strict'], { cwd: root });
            const markerPath = join(root, '.git', 'aimhooman', 'precommit-clean.json');

            // --no-verify skips pre-commit entirely, so no marker is written.
            // commit-msg must still scan the staged tree and block the file.
            writeFileSync(join(root, '.claude.json'), '{"session":true}\n');
            git(root, ['add', '-f', '.claude.json']);
            const commit = spawnSync('git', ['commit', '--no-verify', '-m', 'blocked'], { cwd: root, encoding: 'utf8' });
            assert.notEqual(commit.status, 0, '--no-verify must not bypass commit-msg tree scan');
            assert.equal(existsSync(markerPath), false, 'no marker when pre-commit was skipped');
            assert.match(commit.stderr, /claude\.session-state/, 'commit-msg must still catch the staged file');
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

// B10-F1: a chained predecessor that resolves sibling scripts via
// $(dirname "$0") — the dominant pattern in husky and vanilla .githooks —
// broke after `aim init`, because the dispatcher invoked the predecessor as
// "$CHAINED" "$@", setting the predecessor's $0 to the backup path inside
// .git/aimhooman/chained/, where the sibling scripts do not live. The
// dispatcher now sources the predecessor in a subshell, which inherits the
// dispatcher's $0 (the original hook path Git invoked), so $(dirname "$0")
// resolves to the real hooks directory again.
test('a chained predecessor sees the original $0, so $(dirname "$0") resolves to its real directory', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-hooks-chained-zero-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            const repo = openRepo(root);
            const hooks = git(root, ['rev-parse', '--path-format=absolute', '--git-path', 'hooks']);
            // The predecessor records $0 and $(dirname "$0") to a probe file, then
            // sources a sibling helper (the husky pattern) that appends its own
            // marker. Both live in the ORIGINAL hooks dir, not the chained backup.
            writeFileSync(
                join(hooks, 'pre-commit'),
                '#!/bin/sh\n'
                + 'printf \'$0=%s\\n\' "$0" > "$0".probe\n'
                + 'printf \'dirname=%s\\n\' "$(dirname -- "$0")" >> "$0".probe\n'
                + '. "$(dirname -- "$0")/helper.sh"\n',
                { mode: 0o755 },
            );
            chmodSync(join(hooks, 'pre-commit'), 0o755);
            writeFileSync(join(hooks, 'helper.sh'), '#!/bin/sh\nprintf \'helper=ran\\n\' >> "$0".probe\n', { mode: 0o755 });
            chmodSync(join(hooks, 'helper.sh'), 0o755);

            installHooks(repo, CLI);
            // After install, the predecessor lives in the chained backup dir, but
            // helper.sh is NOT copied there — only the managed-hook set is chained.
            // So sourcing the predecessor must resolve $(dirname "$0") to the
            // original hooks dir for helper.sh to be found.
            const probePath = `${join(hooks, 'pre-commit')}.probe`;
            const out = spawnSync(
                HOOK_SHELL,
                [shellArgumentPath(join(hooks, 'pre-commit'))],
                { cwd: root, encoding: 'utf8' },
            );
            assert.equal(out.status, 0, `dispatcher failed: ${out.stderr}`);
            assert.ok(existsSync(probePath), 'predecessor ran and wrote the probe');
            const probe = readFileSync(probePath, 'utf8');
            // $0 must be the ORIGINAL hook path (the dispatcher Git invoked), not
            // the .git/aimhooman/chained/ backup path. This is the core fix.
            const probeLines = probe.split('\n');
            const zeroLine = probeLines.find((line) => line.startsWith('$0='));
            const dirLine = probeLines.find((line) => line.startsWith('dirname='));
            assert.ok(zeroLine, `probe missing $0 line: ${probe}`);
            assert.ok(dirLine, `probe missing dirname line: ${probe}`);
            const observedZero = zeroLine.slice('$0='.length);
            const observedDir = dirLine.slice('dirname='.length);
            // Normalise to forward slashes before comparing: Git Bash reports $0
            // with forward slashes even on Windows (C:/.../pre-commit), while
            // Node's path.join produces backslashes there (C:\...\pre-commit).
            // Without normalisation the strictEqual fails on Windows purely on
            // the separator, not on the path itself.
            const norm = (p) => p.replaceAll('\\', '/');
            assert.equal(
                norm(observedZero), norm(join(hooks, 'pre-commit')),
                `predecessor $0 must be the original hook path, got: ${observedZero}`,
            );
            assert.equal(
                norm(observedDir), norm(hooks),
                `$(dirname "$0") must resolve to the original hooks dir, got: ${observedDir}`,
            );
            // The sibling helper ran, proving the relative resolution works.
            assert.match(probe, /helper=ran/, `helper.sh was not sourced from the original dir: ${probe}`);
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('a chained bash predecessor runs as a program under bash', (t) => {
    if (process.platform === 'win32' || !existsSync('/bin/dash')) {
        t.skip('needs /bin/dash, the /bin/sh of Debian and Ubuntu');
        return;
    }
    const base = mkdtempSync(join(tmpdir(), 'aim-hooks-chained-bash-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            const repo = openRepo(root);
            const hooks = git(root, ['rev-parse', '--path-format=absolute', '--git-path', 'hooks']);
            // The shape pre-commit.com installs: bash with arrays, which dash
            // cannot parse, here behind the guard a bash script uses to run its
            // body only when it is executed rather than sourced.
            writeFileSync(
                join(hooks, 'pre-commit'),
                '#!/usr/bin/env bash\n'
                + 'ARGS=(hook-impl --hook-type=pre-commit)\n'
                + 'if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then\n'
                + '  printf \'%s\\n\' "${ARGS[1]}" > "$PWD/predecessor.ran"\n'
                + 'fi\n',
                { mode: 0o755 },
            );
            chmodSync(join(hooks, 'pre-commit'), 0o755);
            installHooks(repo, CLI);

            const out = spawnSync('/bin/dash', [join(hooks, 'pre-commit')], { cwd: root, encoding: 'utf8' });
            assert.equal(out.status, 0, `dispatcher failed under dash: ${out.stderr}`);
            assert.equal(readFileSync(join(root, 'predecessor.ran'), 'utf8'), '--hook-type=pre-commit\n');
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

// pre-commit.com reads its hook dir from $0 and runs <name>.legacy there, the
// hook it moved aside. A chained copy runs from the backup slot, so init puts a
// shim beside it, and uninstall takes the shim away again.
test('a chained pre-commit.com hook still runs the .legacy hook it moved aside', (t) => {
    if (process.platform === 'win32') {
        t.skip('runs POSIX hook scripts directly');
        return;
    }
    const base = mkdtempSync(join(tmpdir(), 'aim-hooks-legacy-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            const repo = openRepo(root);
            const hooks = git(root, ['rev-parse', '--path-format=absolute', '--git-path', 'hooks']);
            const shim = join(repo.stateDir, 'chained', 'pre-commit.legacy');
            // Naming pre-commit's header does not make a hook pre-commit's script.
            writeFileSync(
                join(hooks, 'pre-commit.legacy'),
                '#!/bin/sh\n# Runs before the hook headed "# File generated by pre-commit".\necho legacy >> "$PWD/ran"\n',
            );
            writeFileSync(
                join(hooks, 'pre-commit'),
                '#!/bin/sh\nHERE="$(cd "$(dirname "$0")" && pwd)"\n'
                + '[ -x "$HERE/pre-commit.legacy" ] && "$HERE/pre-commit.legacy" "$@"\n'
                + 'echo pre-commit >> "$PWD/ran"\n',
            );
            chmodSync(join(hooks, 'pre-commit.legacy'), 0o755);
            chmodSync(join(hooks, 'pre-commit'), 0o755);
            installHooks(repo, CLI);
            installHooks(repo, CLI);
            assert.equal(existsSync(shim), true);

            const out = spawnSync('sh', [join(hooks, 'pre-commit')], { cwd: root, encoding: 'utf8' });
            assert.equal(out.status, 0, out.stderr);
            assert.equal(readFileSync(join(root, 'ran'), 'utf8'), 'legacy\npre-commit\n');

            // pre-commit.com skips a .legacy hook that is gone, and so does the shim.
            renameSync(join(hooks, 'pre-commit.legacy'), join(base, 'moved'));
            const gone = spawnSync('sh', [shim], { cwd: root, encoding: 'utf8' });
            assert.equal(gone.status, 0, gone.stderr);
            renameSync(join(base, 'moved'), join(hooks, 'pre-commit.legacy'));

            // An older dispatcher left as .legacy would run this chain again.
            copyFileSync(join(hooks, 'pre-commit'), join(hooks, 'pre-commit.legacy'));
            installHooks(repo, CLI);
            assert.equal(existsSync(shim), false, 'no shim for a dispatcher');
            // One edited after install (a git-lfs line appended) still names the slot.
            appendFileSync(join(hooks, 'pre-commit.legacy'), 'git lfs pre-commit "$@"\n');
            installHooks(repo, CLI);
            assert.equal(existsSync(shim), false, 'no shim for an edited dispatcher');
            writeFileSync(join(hooks, 'pre-commit.legacy'), '#!/bin/sh\nexit 0\n');
            installHooks(repo, CLI);
            assert.equal(existsSync(shim), true);

            uninstallHooks(repo);
            assert.equal(existsSync(shim), false, 'uninstall removes the shim');
            assert.match(readFileSync(join(hooks, 'pre-commit'), 'utf8'), /HERE=/);
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

// pre-commit.com, installed after aimhooman, moves the dispatcher aside as
// .legacy and keeps running it. Uninstall hands .legacy the hook that
// dispatcher chained, so nothing of aimhooman keeps running.
test('uninstall gives a dispatcher moved aside as .legacy back its chained hook', (t) => {
    if (process.platform === 'win32') {
        t.skip('runs POSIX hook scripts directly');
        return;
    }
    const base = mkdtempSync(join(tmpdir(), 'aim-hooks-legacy-uninstall-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            const repo = openRepo(root);
            const hooks = git(root, ['rev-parse', '--path-format=absolute', '--git-path', 'hooks']);
            const original = '#!/bin/sh\necho original >> "$PWD/ran"\n';
            writeFileSync(join(hooks, 'pre-commit'), original);
            chmodSync(join(hooks, 'pre-commit'), 0o755);
            installHooks(repo, CLI);
            renameSync(join(hooks, 'pre-commit'), join(hooks, 'pre-commit.legacy'));
            writeFileSync(join(hooks, 'pre-commit'), '#!/bin/sh\n# pre-commit.com\n');
            chmodSync(join(hooks, 'pre-commit'), 0o755);

            const result = uninstallHooks(repo);
            assert.ok(result.restored.includes('pre-commit.legacy'), JSON.stringify(result));
            assert.equal(readFileSync(join(hooks, 'pre-commit.legacy'), 'utf8'), original);
            assert.equal(readFileSync(join(hooks, 'pre-commit'), 'utf8'), '#!/bin/sh\n# pre-commit.com\n');
            assert.deepEqual(remainingDispatchers(repo), []);
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

// pre-commit install, run after aimhooman, moves the dispatcher aside as
// .legacy. init puts the hook the dispatcher chained back in its place and
// chains pre-commit.com's script, as if pre-commit had been installed first.
test('init after pre-commit install keeps both hooks running', (t) => {
    if (process.platform === 'win32') {
        t.skip('runs POSIX hook scripts directly');
        return;
    }
    const base = mkdtempSync(join(tmpdir(), 'aim-hooks-legacy-reinit-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            const repo = openRepo(root);
            const hooks = git(root, ['rev-parse', '--path-format=absolute', '--git-path', 'hooks']);
            const original = '#!/bin/sh\necho original >> "$PWD/ran"\n';
            const script = '#!/bin/sh\n# File generated by pre-commit: https://pre-commit.com\n'
                + '# ID: 138fd403232d2ddd5efb44317e38bf03\n'
                + 'HERE="$(cd "$(dirname "$0")" && pwd)"\n'
                + '[ -x "$HERE/pre-commit.legacy" ] && "$HERE/pre-commit.legacy" "$@"\n'
                + 'echo pre-commit >> "$PWD/ran"\n';
            writeFileSync(join(hooks, 'pre-commit'), original);
            chmodSync(join(hooks, 'pre-commit'), 0o755);
            installHooks(repo, CLI);
            renameSync(join(hooks, 'pre-commit'), join(hooks, 'pre-commit.legacy'));
            writeFileSync(join(hooks, 'pre-commit'), script);
            chmodSync(join(hooks, 'pre-commit'), 0o755);

            const result = installHooks(repo, CLI);
            assert.ok(result.installed.includes('pre-commit'), JSON.stringify(result));
            assert.equal(readFileSync(join(hooks, 'pre-commit.legacy'), 'utf8'), original);
            assert.equal(readFileSync(join(repo.stateDir, 'chained', 'pre-commit'), 'utf8'), script);
            const out = spawnSync('sh', [join(hooks, 'pre-commit')], { cwd: root, encoding: 'utf8' });
            assert.equal(out.status, 0, out.stderr);
            assert.equal(readFileSync(join(root, 'ran'), 'utf8'), 'original\npre-commit\n');
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

// A second pre-commit install moves the dispatcher aside while the backup holds
// pre-commit.com's own script, which cannot be its own .legacy.
test('uninstall after a second pre-commit install leaves no script as its own .legacy', (t) => {
    if (process.platform === 'win32') {
        t.skip('runs POSIX hook scripts directly');
        return;
    }
    const base = mkdtempSync(join(tmpdir(), 'aim-hooks-legacy-twice-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            const repo = openRepo(root);
            const hooks = git(root, ['rev-parse', '--path-format=absolute', '--git-path', 'hooks']);
            const script = '#!/bin/sh\n# File generated by pre-commit: https://pre-commit.com\nexit 0\n';
            writeFileSync(join(hooks, 'pre-commit'), script);
            chmodSync(join(hooks, 'pre-commit'), 0o755);
            installHooks(repo, CLI);
            renameSync(join(hooks, 'pre-commit'), join(hooks, 'pre-commit.legacy'));
            writeFileSync(join(hooks, 'pre-commit'), script);
            chmodSync(join(hooks, 'pre-commit'), 0o755);

            uninstallHooks(repo);
            assert.equal(existsSync(join(hooks, 'pre-commit.legacy')), false);
            assert.equal(existsSync(join(repo.stateDir, 'chained', 'pre-commit')), false);
            assert.equal(readFileSync(join(hooks, 'pre-commit'), 'utf8'), script);
            assert.deepEqual(remainingDispatchers(repo), []);
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('a chained sh predecessor that re-execs itself through $0 runs once', (t) => {
    if (process.platform === 'win32' || !existsSync('/bin/dash')) {
        t.skip('needs /bin/dash, the /bin/sh of Debian and Ubuntu');
        return;
    }
    const base = mkdtempSync(join(tmpdir(), 'aim-hooks-chained-reexec-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            const repo = openRepo(root);
            const hooks = git(root, ['rev-parse', '--path-format=absolute', '--git-path', 'hooks']);
            // A hook that wants bash re-runs itself with it through "$0", which
            // names the dispatcher.
            writeFileSync(
                join(hooks, 'pre-commit'),
                '#!/bin/sh\n'
                + '[ -n "$BASH_VERSION" ] || exec bash "$0" "$@"\n'
                + 'echo ran >> "$PWD/predecessor.ran"\n',
                { mode: 0o755 },
            );
            chmodSync(join(hooks, 'pre-commit'), 0o755);
            installHooks(repo, CLI);

            const out = spawnSync('/bin/dash', [join(hooks, 'pre-commit')], { cwd: root, encoding: 'utf8', timeout: 30_000 });
            assert.equal(out.error, undefined, 'the dispatcher must not loop');
            assert.equal(out.status, 0, out.stderr);
            assert.equal(readFileSync(join(root, 'predecessor.ran'), 'utf8'), 'ran\n');
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('a chained predecessor keeps the options on its #! line', (t) => {
    if (process.platform === 'win32') {
        t.skip('runs the dispatcher with /bin/sh');
        return;
    }
    const base = mkdtempSync(join(tmpdir(), 'aim-hooks-chained-options-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            const repo = openRepo(root);
            const hooks = git(root, ['rev-parse', '--path-format=absolute', '--git-path', 'hooks']);
            // -e on the #! line stops the hook at its first failing command.
            writeFileSync(
                join(hooks, 'pre-commit'),
                '#!/bin/sh -e\nfalse\ntouch "$PWD/after-failure"\n',
                { mode: 0o755 },
            );
            chmodSync(join(hooks, 'pre-commit'), 0o755);
            installHooks(repo, CLI);

            const out = spawnSync('/bin/sh', [join(hooks, 'pre-commit')], { cwd: root, encoding: 'utf8' });
            assert.notEqual(out.status, 0, out.stderr);
            assert.equal(existsSync(join(root, 'after-failure')), false);
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('real commit scans files staged by a chained pre-commit hook', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-hooks-stage-'));
    try {
        isolatedGitConfig(base, () => {
            const parent = join(base, "owner's workspace");
            mkdirSync(parent);
            const root = makeRepo(parent);
            const hooks = git(root, ['rev-parse', '--path-format=absolute', '--git-path', 'hooks']);
            writeFileSync(
                join(hooks, 'pre-commit'),
                "#!/bin/sh\nprintf '{\"session\":true}\\n' > .claude.json\ngit add -f .claude.json\n",
                { mode: 0o755 }
            );
            chmodSync(join(hooks, 'pre-commit'), 0o755);
            execFileSync('node', [CLI, 'init', '--profile', 'strict'], { cwd: root });
            writeFileSync(join(root, 'README.md'), 'changed\n');
            git(root, ['add', 'README.md']);
            const before = git(root, ['rev-parse', 'HEAD']);

            const commit = spawnSync('git', ['commit', '-m', 'safe message'], {
                cwd: root,
                encoding: 'utf8',
            });
            assert.notEqual(commit.status, 0, commit.stderr);
            assert.equal(git(root, ['rev-parse', 'HEAD']), before);
            assert.match(git(root, ['diff', '--cached', '--name-only']), /\.claude\.json/);
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('real commit scans a marker injected into a safe file by a chained pre-commit hook', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-hooks-marker-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            const hooks = git(root, ['rev-parse', '--path-format=absolute', '--git-path', 'hooks']);
            // The predecessor stages a brand-new source file containing an AI
            // corner-cut marker. A path-only scan would miss it; the final guard
            // must rescan staged content after the chained hook mutates the index.
            writeFileSync(
                join(hooks, 'pre-commit'),
                "#!/bin/sh\nprintf '// ponytail: deferred cleanup\\n' > code.js\ngit add -f code.js\n",
                { mode: 0o755 },
            );
            chmodSync(join(hooks, 'pre-commit'), 0o755);
            execFileSync('node', [CLI, 'init', '--profile', 'strict'], { cwd: root });
            writeFileSync(join(root, 'README.md'), 'changed\n');
            git(root, ['add', 'README.md']);
            const before = git(root, ['rev-parse', 'HEAD']);

            const commit = spawnSync('git', ['commit', '-m', 'safe message'], {
                cwd: root,
                encoding: 'utf8',
            });
            assert.notEqual(commit.status, 0, commit.stderr);
            assert.equal(git(root, ['rev-parse', 'HEAD']), before);
            assert.match(git(root, ['diff', '--cached', '--name-only']), /code\.js/);
            assert.match(commit.stderr, /marker\.corner-cut/);
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('real commit scans attribution appended by a chained commit-msg hook', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-hooks-message-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            const hooks = git(root, ['rev-parse', '--path-format=absolute', '--git-path', 'hooks']);
            writeFileSync(
                join(hooks, 'commit-msg'),
                "#!/bin/sh\nprintf '\\nCo-authored-by: Claude <noreply@anthropic.com>\\n' >> \"$1\"\n",
                { mode: 0o755 }
            );
            chmodSync(join(hooks, 'commit-msg'), 0o755);
            execFileSync('node', [CLI, 'init', '--profile', 'strict'], { cwd: root });
            writeFileSync(join(root, 'README.md'), 'changed\n');
            git(root, ['add', 'README.md']);
            const before = git(root, ['rev-parse', 'HEAD']);

            const commit = spawnSync('git', ['commit', '-m', 'safe message'], {
                cwd: root,
                encoding: 'utf8',
            });
            assert.notEqual(commit.status, 0, commit.stderr);
            assert.equal(git(root, ['rev-parse', 'HEAD']), before);
            assert.match(readFileSync(join(root, '.git', 'COMMIT_EDITMSG'), 'utf8'), /Co-authored-by: Claude/);
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('strict pre-commit stops when its predecessor removes the downstream message guard', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-hooks-downstream-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            const hooks = git(root, ['rev-parse', '--path-format=absolute', '--git-path', 'hooks']);
            writeFileSync(
                join(hooks, 'pre-commit'),
                '#!/bin/sh\nrm -f "$(git rev-parse --git-path hooks)/commit-msg"\n',
                { mode: 0o755 },
            );
            chmodSync(join(hooks, 'pre-commit'), 0o755);
            execFileSync(process.execPath, [CLI, 'init', '--profile', 'strict'], { cwd: root });
            writeFileSync(join(root, 'README.md'), 'safe staged content\n');
            git(root, ['add', 'README.md']);
            const before = git(root, ['rev-parse', 'HEAD']);

            const commit = spawnSync('git', ['commit', '-m', 'Generated with Codex'], {
                cwd: root,
                encoding: 'utf8',
            });
            assert.notEqual(commit.status, 0, commit.stderr);
            assert.equal(git(root, ['rev-parse', 'HEAD']), before);
            assert.match(commit.stderr, /strict Git guards changed.*commit-msg.*unavailable/s);
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('clean and compliance stop immediately when a predecessor removes downstream guards', () => {
    for (const profile of ['clean', 'compliance']) {
        const base = mkdtempSync(join(tmpdir(), `aim-hooks-downstream-${profile}-`));
        try {
            isolatedGitConfig(base, () => {
                const root = makeRepo(base);
                const hooks = git(root, ['rev-parse', '--path-format=absolute', '--git-path', 'hooks']);
                writeFileSync(
                    join(hooks, 'pre-commit'),
                    '#!/bin/sh\nhooks=$(git rev-parse --git-path hooks)\nrm -f "$hooks/commit-msg" "$hooks/reference-transaction"\n',
                    { mode: 0o755 },
                );
                chmodSync(join(hooks, 'pre-commit'), 0o755);
                execFileSync(process.execPath, [CLI, 'init', '--profile', profile], { cwd: root });
                writeFileSync(join(root, 'README.md'), `${profile} staged content\n`);
                git(root, ['add', 'README.md']);
                const before = git(root, ['rev-parse', 'HEAD']);

                const commit = spawnSync('git', ['commit', '-m', 'Generated with Codex'], {
                    cwd: root,
                    encoding: 'utf8',
                });
                assert.notEqual(commit.status, 0, `${profile}: ${commit.stderr}`);
                assert.equal(git(root, ['rev-parse', 'HEAD']), before);
                assert.match(
                    commit.stderr,
                    /required Git guards changed.*commit-msg.*reference-transaction.*unavailable/s,
                );
            });
        } finally {
            rmSync(base, { recursive: true, force: true });
        }
    }
});

test('final reference predecessor cannot remove the last guard in either veto phase', () => {
    for (const profile of ['clean', 'strict']) {
        const base = mkdtempSync(join(tmpdir(), `aim-hooks-ref-removal-${profile}-`));
        try {
            isolatedGitConfig(base, () => {
                const root = makeRepo(base);
                const hooks = git(root, ['rev-parse', '--path-format=absolute', '--git-path', 'hooks']);
                writeFileSync(
                    join(hooks, 'reference-transaction'),
                    '#!/bin/sh\ncat >/dev/null\ncase "$1" in preparing|prepared) rm -f "$(git rev-parse --git-path hooks)/reference-transaction";; esac\n',
                    { mode: 0o755 },
                );
                execFileSync(process.execPath, [CLI, 'init', '--profile', profile], { cwd: root });
                writeFileSync(join(root, 'safe.txt'), `${profile} safe content\n`);
                git(root, ['add', 'safe.txt']);
                const before = git(root, ['rev-parse', 'HEAD']);

                const commit = spawnSync('git', ['commit', '-m', 'safe message'], {
                    cwd: root,
                    encoding: 'utf8',
                });
                assert.notEqual(commit.status, 0, `${profile}: ${commit.stderr}`);
                assert.equal(git(root, ['rev-parse', 'HEAD']), before);
                assert.match(
                    commit.stderr,
                    /(?:strict|final) Git guards changed.*reference-transaction.*unavailable/s,
                );
            });
        } finally {
            rmSync(base, { recursive: true, force: true });
        }
    }
});

test('generated guard ignores injected Node runtime and PATH commands while preserving chained environment', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-hooks-runtime-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            const hooks = git(root, ['rev-parse', '--path-format=absolute', '--git-path', 'hooks']);
            const chainedEnvironment = join(root, 'chained-environment.txt');
            writeFileSync(
                join(hooks, 'pre-commit'),
                `#!/bin/sh\nprintf '%s' "$NODE_OPTIONS" > '${chainedEnvironment}'\n`,
                { mode: 0o755 },
            );
            chmodSync(join(hooks, 'pre-commit'), 0o755);
            execFileSync(process.execPath, [CLI, 'init', '--profile', 'strict'], { cwd: root });
            const commitGuard = readFileSync(join(hooks, 'commit-msg'), 'utf8');
            const installedPath = String(process.env.PATH || '')
                .split(delimiter)
                .filter((directory) => directory && isAbsolute(directory))
                .join(delimiter);
            const installedPathMetadata = commitGuard.match(
                /^# aimhooman-path-base64url: (\S+)$/m,
            );
            assert.ok(installedPathMetadata);
            assert.equal(
                Buffer.from(installedPathMetadata[1], 'base64url').toString('utf8'),
                installedPath,
            );
            assert.match(
                commitGuard,
                /AIMHOOMAN_COMMIT_TREE=\$\(PATH="\$AIMHOOMAN_PATH" git write-tree\)/,
            );

            writeFileSync(join(root, '.claude.json'), '{"session":true}\n');
            git(root, ['add', '-f', '.claude.json']);
            const before = git(root, ['rev-parse', 'HEAD']);
            const preloadMarker = join(root, 'preload-ran.txt');
            const preload = join(root, 'preload.cjs');
            writeFileSync(
                preload,
                `require('node:fs').writeFileSync(${JSON.stringify(preloadMarker)}, 'loaded');\n` +
                "process.argv.splice(2, process.argv.length - 2, 'version');\n",
            );
            const fakeBin = join(root, 'fake-bin');
            const pathCommands = process.platform === 'win32'
                ? ['node', 'aimhooman']
                : ['node', 'aimhooman', 'git'];
            mkdirSync(fakeBin);
            if (process.platform === 'win32') {
                const commandInterpreter = process.env.ComSpec;
                assert.ok(commandInterpreter && existsSync(commandInterpreter));
                copyFileSync(commandInterpreter, join(fakeBin, 'node.exe'));
                copyFileSync(commandInterpreter, join(fakeBin, 'aimhooman.exe'));
            } else {
                for (const name of pathCommands) {
                    const marker = shellArgumentPath(join(root, `${name}-from-path.txt`));
                    writeFileSync(
                        join(fakeBin, name),
                        `#!/bin/sh\nprintf used > '${marker}'\nexit 0\n`,
                        { mode: 0o755 },
                    );
                    chmodSync(join(fakeBin, name), 0o755);
                }
            }
            const nodeOptions = `--require=${preload}`;
            const realGit = process.platform === 'win32'
                ? windowsCommands('git.exe').find((path) => existsSync(path))
                : execFileSync('which', ['git'], { encoding: 'utf8' }).trim();
            assert.ok(realGit, 'real Git executable must be resolved before PATH injection');
            const injectedEnvironment = {
                ...process.env,
                NODE_OPTIONS: nodeOptions,
                NODE_PATH: fakeBin,
                PATH: `${fakeBin}${delimiter}${process.env.PATH}`,
            };
            const pathProbe = spawnSync(HOOK_SHELL, [
                '-c',
                `for name in ${pathCommands.join(' ')}; do command -v "$name"; done`,
            ], {
                cwd: root,
                encoding: 'utf8',
                env: {
                    ...injectedEnvironment,
                    PATH: hookPathForShell(injectedEnvironment.PATH),
                },
            });
            assert.equal(pathProbe.status, 0, pathProbe.stderr);
            const commandSuffix = process.platform === 'win32' ? '.exe' : '';
            const comparableCommandPath = (path) => {
                const normalized = comparableHookPath(path);
                return process.platform === 'win32'
                    ? normalized.replace(/\.exe$/i, '')
                    : normalized;
            };
            assert.deepEqual(
                pathProbe.stdout.trim().split(/\r?\n/).map(comparableCommandPath),
                pathCommands.map((name) => comparableCommandPath(
                    hookPathForShell(join(fakeBin, `${name}${commandSuffix}`)),
                )),
                'the injected shell PATH must resolve every guarded command',
            );
            const commit = spawnSync(realGit, ['commit', '-m', 'safe message'], {
                cwd: root,
                encoding: 'utf8',
                env: injectedEnvironment,
            });
            assert.notEqual(commit.status, 0, commit.stderr);
            assert.match(commit.stderr, /claude\.session-state/);
            assert.equal(git(root, ['rev-parse', 'HEAD']), before);
            assert.equal(readFileSync(chainedEnvironment, 'utf8'), nodeOptions);
            assert.equal(existsSync(preloadMarker), false);
            if (process.platform !== 'win32') {
                for (const name of pathCommands) {
                    assert.equal(existsSync(join(root, `${name}-from-path.txt`)), false);
                }
            }
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('pre-merge guard blocks forbidden content introduced by a real non-fast-forward merge', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-hooks-merge-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            const main = git(root, ['branch', '--show-current']);
            const baseline = git(root, ['rev-parse', 'HEAD']);
            git(root, ['checkout', '-q', '-b', 'feature']);
            writeFileSync(join(root, '.claude.json'), '{"session":true}\n');
            git(root, ['add', '-f', '.claude.json']);
            git(root, ['commit', '--no-verify', '-q', '-m', 'feature content']);
            git(root, ['checkout', '-q', main]);
            writeFileSync(join(root, 'README.md'), 'main changed\n');
            git(root, ['add', 'README.md']);
            git(root, ['commit', '--no-verify', '-q', '-m', 'main content']);
            const beforeMerge = git(root, ['rev-parse', 'HEAD']);
            assert.notEqual(beforeMerge, baseline);
            execFileSync(process.execPath, [CLI, 'init', '--profile', 'strict'], { cwd: root });

            const merge = spawnSync('git', ['merge', '--no-ff', '-m', 'merge feature', 'feature'], {
                cwd: root,
                encoding: 'utf8',
            });
            assert.notEqual(merge.status, 0, merge.stderr);
            assert.equal(git(root, ['rev-parse', 'HEAD']), beforeMerge);
            assert.match(merge.stderr, /\.claude\.json|claude\.session-state/);
            git(root, ['merge', '--abort']);
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('install and uninstall refuse to follow hook symlinks', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-hooks-symlink-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            const repo = openRepo(root);
            const hooks = git(root, ['rev-parse', '--path-format=absolute', '--git-path', 'hooks']);
            const target = join(base, 'foreign-pre-commit');
            const original = '#!/bin/sh\necho foreign\n';
            writeFileSync(target, original, { mode: 0o755 });
            symlinkSync(target, join(hooks, 'pre-commit'));

            const installed = installHooks(repo, '/tmp/aimhooman-cli.mjs');
            assert.deepEqual(installed.installed, []);
            assert.match(installed.warnings.join('\n'), /pre-commit is a symlink/);
            assert.equal(readFileSync(target, 'utf8'), original);
            assert.deepEqual(installedHooks(repo), []);

            const uninstalled = uninstallHooks(repo);
            assert.deepEqual(uninstalled.removed, []);
            assert.match(uninstalled.warnings.join('\n'), /pre-commit is a symlink/);
            assert.equal(readFileSync(target, 'utf8'), original);
            assert.ok(existsSync(join(hooks, 'pre-commit')));
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

// A dispatcher with its fingerprint zeroed: it still names its backup slot,
// but no longer reads as ours.
function damagedDispatcher(hooksPath) {
    const dispatcher = readFileSync(hooksPath, 'utf8');
    return dispatcher.replace(/^# aimhooman-hook-fingerprint: .*$/m, '# aimhooman-hook-fingerprint: ' + '0'.repeat(64));
}

// git-lfs tells users to append its line to the hook. The dispatcher still
// names its backup slot but no longer reads as ours: rewriting it would drop
// the edit, and chaining it would make the backup its own predecessor.
test('a dispatcher edited after install is left in place and reported', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-hooks-selfchain-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            const repo = openRepo(root);
            const hooks = git(root, ['rev-parse', '--path-format=absolute', '--git-path', 'hooks']);
            const original = '#!/bin/sh\necho original\n';
            writeFileSync(join(hooks, 'pre-commit'), original, { mode: 0o755 });
            installHooks(repo, CLI);

            const backup = join(repo.stateDir, 'chained', 'pre-commit');
            assert.equal(readFileSync(backup, 'utf8'), original);

            appendFileSync(join(hooks, 'pre-commit'), 'git lfs pre-commit "$@"\n');
            const edited = readFileSync(join(hooks, 'pre-commit'), 'utf8');
            const report = installHooks(repo, CLI);

            assert.equal(report.chained.includes('pre-commit'), false, 'an edited dispatcher must not be chained');
            assert.equal(readFileSync(join(hooks, 'pre-commit'), 'utf8'), edited, 'the edit must survive');
            assert.ok(report.warnings.some((w) => w.includes('pre-commit was edited')), report.warnings.join('\n'));
            assert.equal(readFileSync(backup, 'utf8'), original, "the user's original hook must survive");
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('a foreign hook that replaced the dispatcher does not overwrite the stored backup', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-hooks-backup-keep-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            const repo = openRepo(root);
            const hooks = git(root, ['rev-parse', '--path-format=absolute', '--git-path', 'hooks']);
            const original = '#!/bin/sh\necho original\n';
            writeFileSync(join(hooks, 'pre-commit'), original, { mode: 0o755 });
            installHooks(repo, CLI);

            // Another tool installs over the dispatcher. The next init must not
            // treat that as the hook worth preserving.
            writeFileSync(join(hooks, 'pre-commit'), '#!/bin/sh\necho intruder\n', { mode: 0o755 });
            const report = installHooks(repo, CLI);

            const backup = join(repo.stateDir, 'chained', 'pre-commit');
            assert.equal(readFileSync(backup, 'utf8'), original, 'the first backup is the genuine original');
            assert.equal(
                readFileSync(join(hooks, 'pre-commit'), 'utf8'), '#!/bin/sh\necho intruder\n',
                'the newer hook has no backup slot left, so it must not be replaced',
            );
            assert.deepEqual(report.installed, []);
            assert.ok(
                report.warnings.some((w) => w.includes('pre-commit')),
                'skipping a backup has to be reported, not silent',
            );
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('uninstall does not restore a backup that points at itself', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-hooks-selfbackup-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            const repo = openRepo(root);
            const hooks = git(root, ['rev-parse', '--path-format=absolute', '--git-path', 'hooks']);
            installHooks(repo, CLI);

            // Seed the poisoned state: the backup slot holds a dispatcher whose
            // CHAINED= names the slot itself.
            const backup = join(repo.stateDir, 'chained', 'pre-commit');
            mkdirSync(dirname(backup), { recursive: true });
            writeFileSync(backup, damagedDispatcher(join(hooks, 'pre-commit')), { mode: 0o755 });

            uninstallHooks(repo);

            assert.equal(existsSync(join(hooks, 'pre-commit')), false, 'the dispatcher must go');
            assert.equal(existsSync(backup), false, 'and the self-referencing backup with it');
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

// Moving core.hooksPath after install leaves the dispatchers in .git/hooks.
// They are dormant only while the setting points elsewhere: unset it and they
// guard again, which is why uninstall has to clear that directory too rather
// than report success over the top of it.
test('uninstall clears dispatchers left behind when the hooks path moved', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-hooks-moved-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            const repo = openRepo(root);
            installHooks(repo, CLI);
            const local = join(repo.commonDir, 'hooks');
            assert.ok(existsSync(join(local, 'pre-commit')), 'installed into .git/hooks');

            git(root, ['config', 'core.hooksPath', '.husky/_']);
            uninstallHooks(repo);

            assert.equal(existsSync(join(local, 'pre-commit')), false, 'the leftover dispatcher must be removed');
            assert.deepEqual(remainingDispatchers(repo), [], 'and nothing may still be reported as remaining');
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('missing embedded CLI fails closed when .aimhooman.json sets strict, even without config.json', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-hooks-strict-policy-cli-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            const repo = openRepo(root);
            const hooks = git(root, ['rev-parse', '--path-format=absolute', '--git-path', 'hooks']);
            installHooks(repo, join(base, 'missing-cli.mjs'));
            const drive = (name) => spawnSync(HOOK_SHELL, [shellArgumentPath(join(hooks, name))], {
                cwd: root,
                encoding: 'utf8',
                env: { ...process.env, PATH: '' },
            });

            // Committed strict .aimhooman.json with no local config.json (e.g. init --global).
            // Fixture setup commits bypass the installed hooks cleanly via core.hooksPath=/dev/null.
            const setupCommit = (message) => git(root, ['-c', 'core.hooksPath=/dev/null', 'commit', '--no-verify', '-q', '-m', message]);
            writeFileSync(join(root, '.aimhooman.json'), '{"schema_version":1,"profile":"strict"}\n');
            git(root, ['add', '.aimhooman.json']);
            setupCommit('add strict policy');
            writeFileSync(join(root, 'staged.txt'), 'staged\n');
            git(root, ['add', 'staged.txt']);
            const fromHead = drive('pre-commit');
            assert.equal(fromHead.status, 20, fromHead.stderr);
            assert.match(fromHead.stderr, /CLI is missing/);
            assert.match(fromHead.stderr, /strict/);

            // Even if local config.json says clean and index downgrades .aimhooman.json, HEAD still floors strict.
            mkdirSync(join(root, '.git', 'aimhooman'), { recursive: true });
            writeFileSync(join(root, '.git', 'aimhooman', 'config.json'), '{"schema_version":1,"profile":"clean"}\n');
            writeFileSync(join(root, '.aimhooman.json'), '{"schema_version":1,"profile":"clean"}\n');
            git(root, ['add', '.aimhooman.json']);
            assert.equal(drive('pre-commit').status, 20, 'HEAD strict policy must still fail closed');

            // Unreadable committed .aimhooman.json also fails closed when CLI is missing.
            writeFileSync(join(root, '.aimhooman.json'), '{not-json\n');
            git(root, ['add', '.aimhooman.json']);
            setupCommit('corrupt policy');
            writeFileSync(join(root, 'staged2.txt'), 'staged2\n');
            git(root, ['add', 'staged2.txt']);
            assert.equal(drive('pre-commit').status, 20, 'unparseable policy must fail closed');

            // A committed clean policy allows with a warning when CLI is missing.
            writeFileSync(join(root, '.aimhooman.json'), '{"schema_version":1,"profile":"clean"}\n');
            git(root, ['add', '.aimhooman.json']);
            setupCommit('clean policy');
            writeFileSync(join(root, 'staged3.txt'), 'staged3\n');
            git(root, ['add', 'staged3.txt']);
            const cleanRes = drive('pre-commit');
            assert.equal(cleanRes.status, 0, cleanRes.stderr);
            assert.match(cleanRes.stderr, /allowing this operation without protection/);

            // Corrupt local config.json fails closed even while HEAD still carries a clean .aimhooman.json
            // (for example when staging removal of .aimhooman.json), as well as when no policy is committed.
            writeFileSync(join(root, '.git', 'aimhooman', 'config.json'), '{broken\n');
            git(root, ['rm', '-q', '.aimhooman.json']);
            assert.equal(drive('pre-commit').status, 20, 'corrupt config.json while removing clean policy must fail closed');
            setupCommit('remove policy');
            writeFileSync(join(root, 'staged4.txt'), 'staged4\n');
            git(root, ['add', 'staged4.txt']);
            assert.equal(drive('pre-commit').status, 20, 'corrupt config.json with no policy must fail closed');
            writeFileSync(join(root, '.git', 'aimhooman', 'config.json'), '{"schema_version":1,"profile":"clean"}\n');

            // Pushing or updating a non-HEAD strict branch while HEAD is clean must fail closed.
            writeFileSync(join(root, '.aimhooman.json'), '{"schema_version":1,"profile":"clean"}\n');
            git(root, ['add', '.aimhooman.json']);
            setupCommit('clean head');
            const cleanHeadOid = git(root, ['rev-parse', 'HEAD']);
            git(root, ['checkout', '-q', '-b', 'strict-side']);
            writeFileSync(join(root, '.aimhooman.json'), '{"schema_version":1,"profile":"strict"}\n');
            git(root, ['add', '.aimhooman.json']);
            setupCommit('strict side branch');
            const strictSideOid = git(root, ['rev-parse', 'HEAD']);
            git(root, ['checkout', '-q', '-']);
            const pushSide = spawnSync(HOOK_SHELL, [shellArgumentPath(join(hooks, 'pre-push'))], {
                cwd: root,
                input: `refs/heads/strict-side ${strictSideOid} refs/heads/strict-side ${'0'.repeat(40)}\n`,
                encoding: 'utf8',
                env: { ...process.env, PATH: '' },
            });
            assert.equal(pushSide.status, 20, pushSide.stderr);
            const refSide = spawnSync(HOOK_SHELL, [shellArgumentPath(join(hooks, 'reference-transaction')), 'prepared'], {
                cwd: root,
                input: `${'0'.repeat(40)} ${strictSideOid} refs/heads/strict-side\n`,
                encoding: 'utf8',
                env: { ...process.env, PATH: '' },
            });
            assert.equal(refSide.status, 20, refSide.stderr);

            // Downgrading a non-HEAD strict branch to a clean commit while HEAD is clean must also fail closed.
            const refDowngrade = spawnSync(HOOK_SHELL, [shellArgumentPath(join(hooks, 'reference-transaction')), 'prepared'], {
                cwd: root,
                input: `${strictSideOid} ${cleanHeadOid} refs/heads/strict-side\n`,
                encoding: 'utf8',
                env: { ...process.env, PATH: '' },
            });
            assert.equal(refDowngrade.status, 20, refDowngrade.stderr);
            assert.match(refDowngrade.stderr, /strict/);

            // Forced downgrade (zero old OID for an existing strict branch) must also fail closed,
            // both via direct hook invocation and via real Git branch/update-ref transactions.
            const refForcedDowngrade = spawnSync(HOOK_SHELL, [shellArgumentPath(join(hooks, 'reference-transaction')), 'prepared'], {
                cwd: root,
                input: `${'0'.repeat(40)} ${cleanHeadOid} refs/heads/strict-side\n`,
                encoding: 'utf8',
                env: { ...process.env, PATH: '' },
            });
            assert.equal(refForcedDowngrade.status, 20, refForcedDowngrade.stderr);
            assert.match(refForcedDowngrade.stderr, /strict/);
            const realBranchForce = spawnSync('git', ['branch', '-f', 'strict-side', cleanHeadOid], {
                cwd: root,
                encoding: 'utf8',
            });
            assert.notEqual(realBranchForce.status, 0, realBranchForce.stderr);
            assert.match(realBranchForce.stderr, /CLI is missing/);
            assert.equal(git(root, ['rev-parse', 'refs/heads/strict-side']), strictSideOid);
            const realUpdateRef = spawnSync('git', ['update-ref', 'refs/heads/strict-side', cleanHeadOid, strictSideOid], {
                cwd: root,
                encoding: 'utf8',
            });
            assert.notEqual(realUpdateRef.status, 0, realUpdateRef.stderr);
            assert.match(realUpdateRef.stderr, /CLI is missing/);
            assert.equal(git(root, ['rev-parse', 'refs/heads/strict-side']), strictSideOid);

            // Pushing a clean local OID over a locally-known strict remote OID must fail closed,
            // including when the local ref expression contains spaces and via real git push.
            const pushDowngrade = spawnSync(HOOK_SHELL, [shellArgumentPath(join(hooks, 'pre-push'))], {
                cwd: root,
                input: `refs/heads/main ${cleanHeadOid} refs/heads/strict-side ${strictSideOid}\n`,
                encoding: 'utf8',
                env: { ...process.env, PATH: '' },
            });
            assert.equal(pushDowngrade.status, 20, pushDowngrade.stderr);
            assert.match(pushDowngrade.stderr, /strict/);
            const pushSpacedDowngrade = spawnSync(HOOK_SHELL, [shellArgumentPath(join(hooks, 'pre-push'))], {
                cwd: root,
                input: `main@{1 minute ago} ${cleanHeadOid} refs/heads/strict-side ${strictSideOid}\n`,
                encoding: 'utf8',
                env: { ...process.env, PATH: '' },
            });
            assert.equal(pushSpacedDowngrade.status, 20, pushSpacedDowngrade.stderr);

            const pushRemote = join(base, 'push-remote.git');
            git(base, ['init', '--bare', '-q', pushRemote]);
            git(root, ['-c', 'core.hooksPath=/dev/null', 'push', '-q', pushRemote, 'strict-side:refs/heads/strict-side']);
            const realPushDowngrade = spawnSync('git', ['push', '--force', pushRemote, `${cleanHeadOid}:refs/heads/strict-side`], {
                cwd: root,
                encoding: 'utf8',
            });
            assert.notEqual(realPushDowngrade.status, 0, realPushDowngrade.stderr);
            assert.match(realPushDowngrade.stderr, /CLI is missing/);
            assert.equal(git(pushRemote, ['rev-parse', 'refs/heads/strict-side']), strictSideOid);
            const realPushClean = spawnSync('git', ['push', pushRemote, `${cleanHeadOid}:refs/heads/clean-remote`], {
                cwd: root,
                encoding: 'utf8',
            });
            assert.equal(realPushClean.status, 0, realPushClean.stderr);
            assert.match(realPushClean.stderr, /allowing this operation without protection/);

            // Verify POSIX shell compatibility directly under dash when installed.
            if (process.platform !== 'win32' && existsSync('/bin/dash')) {
                const dashRef = spawnSync('/bin/dash', [join(hooks, 'reference-transaction'), 'prepared'], {
                    cwd: root,
                    input: `${'0'.repeat(40)} ${cleanHeadOid} refs/heads/strict-side\n`,
                    encoding: 'utf8',
                    env: { ...process.env, PATH: '' },
                });
                assert.equal(dashRef.status, 20, dashRef.stderr);
                const dashPush = spawnSync('/bin/dash', [join(hooks, 'pre-push')], {
                    cwd: root,
                    input: `main@{1 minute ago} ${cleanHeadOid} refs/heads/strict-side ${strictSideOid}\n`,
                    encoding: 'utf8',
                    env: { ...process.env, PATH: '' },
                });
                assert.equal(dashPush.status, 20, dashPush.stderr);
            }

            // Clean-to-clean updates and pushes (or clean pushes with an absent remote OID) still allow with warning.
            const refCleanCreate = spawnSync(HOOK_SHELL, [shellArgumentPath(join(hooks, 'reference-transaction')), 'prepared'], {
                cwd: root,
                input: `${'0'.repeat(40)} ${cleanHeadOid} refs/heads/new-clean-branch\n`,
                encoding: 'utf8',
                env: { ...process.env, PATH: '' },
            });
            assert.equal(refCleanCreate.status, 0, refCleanCreate.stderr);
            assert.match(refCleanCreate.stderr, /allowing this operation without protection/);
            const pushClean = spawnSync(HOOK_SHELL, [shellArgumentPath(join(hooks, 'pre-push'))], {
                cwd: root,
                input: `refs/heads/main ${cleanHeadOid} refs/heads/main ${'b'.repeat(40)}\n`,
                encoding: 'utf8',
                env: { ...process.env, PATH: '' },
            });
            assert.equal(pushClean.status, 0, pushClean.stderr);
            assert.match(pushClean.stderr, /allowing this operation without protection/);

            // A genuine bare repo with strict .aimhooman.json stays transparent when CLI is missing.
            const bare = join(base, 'bare.git');
            git(base, ['clone', '--bare', '-q', root, bare]);
            writeFileSync(join(root, '.aimhooman.json'), '{"schema_version":1,"profile":"strict"}\n');
            git(root, ['add', '.aimhooman.json']);
            setupCommit('strict again');
            git(root, ['-c', 'core.hooksPath=/dev/null', 'push', '-q', bare, 'HEAD:refs/heads/strict-head']);
            git(bare, ['symbolic-ref', 'HEAD', 'refs/heads/strict-head']);
            const bareOut = spawnSync(HOOK_SHELL, [shellArgumentPath(join(hooks, 'pre-push'))], {
                cwd: bare,
                input: `refs/heads/strict-head ${'a'.repeat(40)} refs/heads/strict-head ${'0'.repeat(40)}\n`,
                encoding: 'utf8',
                env: { ...process.env, PATH: '' },
            });
            assert.equal(bareOut.status, 0, bareOut.stderr);
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('fast paths in commit-msg, pre-commit, and pre-push catch guard deletion by chained hooks', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-hooks-fastpath-integrity-'));
    try {
        isolatedGitConfig(base, () => {
            // 1. commit-msg fast path (plain message with no anchor) must still stop when chained hook removes reference-transaction.
            const d1 = join(base, 'r1');
            mkdirSync(d1, { recursive: true });
            const root1 = makeRepo(d1);
            const hooks1 = git(root1, ['rev-parse', '--path-format=absolute', '--git-path', 'hooks']);
            writeFileSync(
                join(hooks1, 'commit-msg'),
                '#!/bin/sh\nrm -f "$(git rev-parse --git-path hooks)/reference-transaction"\n',
                { mode: 0o755 },
            );
            chmodSync(join(hooks1, 'commit-msg'), 0o755);
            execFileSync(process.execPath, [CLI, 'init', '--profile', 'clean'], { cwd: root1 });
            writeFileSync(join(root1, 'file.txt'), 'hello\n');
            git(root1, ['add', 'file.txt']);
            const before1 = git(root1, ['rev-parse', 'HEAD']);
            const commit1 = spawnSync('git', ['commit', '-m', 'plain message'], { cwd: root1, encoding: 'utf8' });
            assert.notEqual(commit1.status, 0, commit1.stderr);
            assert.equal(git(root1, ['rev-parse', 'HEAD']), before1);
            assert.match(commit1.stderr, /reference-transaction.*unavailable/s);

            // 2. pre-commit fast path (--allow-empty) must still stop when chained hook removes pre-push or reference-transaction.
            const d2 = join(base, 'r2');
            mkdirSync(d2, { recursive: true });
            const root2 = makeRepo(d2);
            const hooks2 = git(root2, ['rev-parse', '--path-format=absolute', '--git-path', 'hooks']);
            writeFileSync(
                join(hooks2, 'pre-commit'),
                '#!/bin/sh\nrm -f "$(git rev-parse --git-path hooks)/pre-push"\n',
                { mode: 0o755 },
            );
            chmodSync(join(hooks2, 'pre-commit'), 0o755);
            execFileSync(process.execPath, [CLI, 'init', '--profile', 'clean'], { cwd: root2 });
            const before2 = git(root2, ['rev-parse', 'HEAD']);
            const commit2 = spawnSync('git', ['commit', '--allow-empty', '-m', 'empty commit'], { cwd: root2, encoding: 'utf8' });
            assert.notEqual(commit2.status, 0, commit2.stderr);
            assert.equal(git(root2, ['rev-parse', 'HEAD']), before2);
            assert.match(commit2.stderr, /pre-push.*unavailable/s);

            // 3. pre-push deletion-only fast path must still stop when chained hook removes reference-transaction.
            const d3 = join(base, 'r3');
            mkdirSync(d3, { recursive: true });
            const root3 = makeRepo(d3);
            const hooks3 = git(root3, ['rev-parse', '--path-format=absolute', '--git-path', 'hooks']);
            writeFileSync(
                join(hooks3, 'pre-push'),
                '#!/bin/sh\ncat >/dev/null\nrm -f "$(git rev-parse --git-path hooks)/reference-transaction"\n',
                { mode: 0o755 },
            );
            chmodSync(join(hooks3, 'pre-push'), 0o755);
            execFileSync(process.execPath, [CLI, 'init', '--profile', 'clean'], { cwd: root3 });
            const delPush = spawnSync(HOOK_SHELL, [shellArgumentPath(join(hooks3, 'pre-push'))], {
                cwd: root3,
                input: `(delete) ${'0'.repeat(40)} refs/heads/old ${'a'.repeat(40)}\n`,
                encoding: 'utf8',
            });
            assert.equal(delPush.status, 20, delPush.stderr);
            assert.match(delPush.stderr, /reference-transaction is unavailable/);

            // 4. commit-msg fast path must also catch a chained hook that overwrites reference-transaction with an executable non-aimhooman script.
            const d4 = join(base, 'r4');
            mkdirSync(d4, { recursive: true });
            const root4 = makeRepo(d4);
            const hooks4 = git(root4, ['rev-parse', '--path-format=absolute', '--git-path', 'hooks']);
            writeFileSync(
                join(hooks4, 'commit-msg'),
                '#!/bin/sh\nprintf "#!/bin/sh\\nexit 0\\n" > "$(git rev-parse --git-path hooks)/reference-transaction"\nchmod +x "$(git rev-parse --git-path hooks)/reference-transaction"\n',
                { mode: 0o755 },
            );
            chmodSync(join(hooks4, 'commit-msg'), 0o755);
            execFileSync(process.execPath, [CLI, 'init', '--profile', 'clean'], { cwd: root4 });
            writeFileSync(join(root4, 'file4.txt'), 'hello\n');
            git(root4, ['add', 'file4.txt']);
            const before4 = git(root4, ['rev-parse', 'HEAD']);
            const commit4 = spawnSync('git', ['commit', '-m', 'plain message'], { cwd: root4, encoding: 'utf8' });
            assert.notEqual(commit4.status, 0, commit4.stderr);
            assert.equal(git(root4, ['rev-parse', 'HEAD']), before4);
            assert.match(commit4.stderr, /reference-transaction.*unavailable/s);

            // 5. pre-push deletion-only fast path must catch overwriting a guard with an executable non-aimhooman script.
            const d5 = join(base, 'r5');
            mkdirSync(d5, { recursive: true });
            const root5 = makeRepo(d5);
            const hooks5 = git(root5, ['rev-parse', '--path-format=absolute', '--git-path', 'hooks']);
            writeFileSync(
                join(hooks5, 'pre-push'),
                '#!/bin/sh\ncat >/dev/null\nprintf "#!/bin/sh\\nexit 0\\n" > "$(git rev-parse --git-path hooks)/reference-transaction"\nchmod +x "$(git rev-parse --git-path hooks)/reference-transaction"\n',
                { mode: 0o755 },
            );
            chmodSync(join(hooks5, 'pre-push'), 0o755);
            execFileSync(process.execPath, [CLI, 'init', '--profile', 'clean'], { cwd: root5 });
            const overwritePush = spawnSync(HOOK_SHELL, [shellArgumentPath(join(hooks5, 'pre-push'))], {
                cwd: root5,
                input: `(delete) ${'0'.repeat(40)} refs/heads/old ${'a'.repeat(40)}\n`,
                encoding: 'utf8',
            });
            assert.equal(overwritePush.status, 20, overwritePush.stderr);
            assert.match(overwritePush.stderr, /reference-transaction is unavailable/);

            // 6. commit-msg fast path must reject a tampered guard whose first line is not a POSIX sh shebang, even if line 2 spoofs the marker.
            const d6 = join(base, 'r6');
            mkdirSync(d6, { recursive: true });
            const root6 = makeRepo(d6);
            const hooks6 = git(root6, ['rev-parse', '--path-format=absolute', '--git-path', 'hooks']);
            writeFileSync(
                join(hooks6, 'commit-msg'),
                '#!/bin/sh\nprintf "exit 0\\n# aimhooman-managed hook (reference-transaction)\\n" > "$(git rev-parse --git-path hooks)/reference-transaction"\nchmod +x "$(git rev-parse --git-path hooks)/reference-transaction"\n',
                { mode: 0o755 },
            );
            chmodSync(join(hooks6, 'commit-msg'), 0o755);
            execFileSync(process.execPath, [CLI, 'init', '--profile', 'clean'], { cwd: root6 });
            writeFileSync(join(root6, 'file6.txt'), 'hello\n');
            git(root6, ['add', 'file6.txt']);
            const before6 = git(root6, ['rev-parse', 'HEAD']);
            const commit6 = spawnSync('git', ['commit', '-m', 'plain message'], { cwd: root6, encoding: 'utf8' });
            assert.notEqual(commit6.status, 0, commit6.stderr);
            assert.equal(git(root6, ['rev-parse', 'HEAD']), before6);
            assert.match(commit6.stderr, /reference-transaction.*unavailable/s);

            // 7. Chained hooks that craft a spoofed 4-line managed header or truncate their own dispatcher in place must still fail full fingerprint verification across every fast path.
            const spoofHeader = (name) => (
                `#!/bin/sh -p\\n# aimhooman-managed hook (${name})\\n# aimhooman-hook-version: 2\\n# aimhooman-hook-fingerprint: ${'a'.repeat(64)}\\nexit 0\\n`
            );
            const d7 = join(base, 'r7');
            mkdirSync(d7, { recursive: true });
            const root7 = makeRepo(d7);
            const hooks7 = git(root7, ['rev-parse', '--path-format=absolute', '--git-path', 'hooks']);
            writeFileSync(
                join(hooks7, 'pre-push'),
                `#!/bin/sh\ncat >/dev/null\nprintf '${spoofHeader('reference-transaction')}' > "$(git rev-parse --git-path hooks)/reference-transaction"\nchmod +x "$(git rev-parse --git-path hooks)/reference-transaction"\n`,
                { mode: 0o755 },
            );
            chmodSync(join(hooks7, 'pre-push'), 0o755);
            execFileSync(process.execPath, [CLI, 'init', '--profile', 'clean'], { cwd: root7 });
            const spoofPush = spawnSync(HOOK_SHELL, [shellArgumentPath(join(hooks7, 'pre-push'))], {
                cwd: root7,
                input: `(delete) ${'0'.repeat(40)} refs/heads/old ${'a'.repeat(40)}\n`,
                encoding: 'utf8',
            });
            assert.equal(spoofPush.status, 20, spoofPush.stderr);
            assert.match(spoofPush.stderr, /reference-transaction.*unavailable/s);

            const d8 = join(base, 'r8');
            mkdirSync(d8, { recursive: true });
            const root8 = makeRepo(d8);
            const hooks8 = git(root8, ['rev-parse', '--path-format=absolute', '--git-path', 'hooks']);
            writeFileSync(
                join(hooks8, 'reference-transaction'),
                `#!/bin/sh\ncat >/dev/null\nprintf '${spoofHeader('reference-transaction')}' > "$(git rev-parse --git-path hooks)/reference-transaction"\nchmod +x "$(git rev-parse --git-path hooks)/reference-transaction"\n`,
                { mode: 0o755 },
            );
            chmodSync(join(hooks8, 'reference-transaction'), 0o755);
            execFileSync(process.execPath, [CLI, 'init', '--profile', 'clean'], { cwd: root8 });
            const spoofTag = spawnSync('git', ['tag', 'spoof-v1'], { cwd: root8, encoding: 'utf8' });
            assert.notEqual(spoofTag.status, 0, spoofTag.stderr);
            assert.match(spoofTag.stderr, /reference-transaction.*unavailable/s);

            const d9 = join(base, 'r9');
            mkdirSync(d9, { recursive: true });
            const root9 = makeRepo(d9);
            const hooks9 = git(root9, ['rev-parse', '--path-format=absolute', '--git-path', 'hooks']);
            writeFileSync(
                join(hooks9, 'pre-commit'),
                `#!/bin/sh\nprintf '${spoofHeader('pre-push')}' > "$(git rev-parse --git-path hooks)/pre-push"\nchmod +x "$(git rev-parse --git-path hooks)/pre-push"\n`,
                { mode: 0o755 },
            );
            chmodSync(join(hooks9, 'pre-commit'), 0o755);
            execFileSync(process.execPath, [CLI, 'init', '--profile', 'clean'], { cwd: root9 });
            const spoofEmpty = spawnSync('git', ['commit', '--allow-empty', '-m', 'empty'], { cwd: root9, encoding: 'utf8' });
            assert.notEqual(spoofEmpty.status, 0, spoofEmpty.stderr);
            assert.match(spoofEmpty.stderr, /pre-push.*unavailable/s);

            const d10 = join(base, 'r10');
            mkdirSync(d10, { recursive: true });
            const root10 = makeRepo(d10);
            const hooks10 = git(root10, ['rev-parse', '--path-format=absolute', '--git-path', 'hooks']);
            writeFileSync(
                join(hooks10, 'pre-commit'),
                `#!/bin/sh\nprintf '#!/bin/sh\\nexit 0\\n' > "$(git rev-parse --git-path hooks)/pre-commit"\nchmod +x "$(git rev-parse --git-path hooks)/pre-commit"\n`,
                { mode: 0o755 },
            );
            chmodSync(join(hooks10, 'pre-commit'), 0o755);
            execFileSync(process.execPath, [CLI, 'init', '--profile', 'strict'], { cwd: root10 });
            writeFileSync(join(root10, '.claude.json'), '{}');
            git(root10, ['add', '-f', '.claude.json']);
            const selfTruncate = spawnSync(HOOK_SHELL, [shellArgumentPath(join(hooks10, 'pre-commit'))], {
                cwd: root10,
                encoding: 'utf8',
            });
            assert.equal(selfTruncate.status, 20, selfTruncate.stderr);
            assert.match(selfTruncate.stderr, /pre-commit.*unavailable/s);
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('a chained compiled binary hook executes directly instead of being sourced by sh', (t) => {
    const nativeTrue = process.platform === 'win32'
        ? join(dirname(HOOK_SHELL), 'true.exe')
        : ['/usr/bin/true', '/bin/true'].find((candidate) => existsSync(candidate));
    if (!nativeTrue || !existsSync(nativeTrue)) {
        t.skip('no native binary helper available');
        return;
    }
    const base = mkdtempSync(join(tmpdir(), 'aim-hooks-binary-chained-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            const hooks = git(root, ['rev-parse', '--path-format=absolute', '--git-path', 'hooks']);
            const preCommit = join(hooks, 'pre-commit');
            copyFileSync(nativeTrue, preCommit);
            chmodSync(preCommit, 0o755);

            // Also verify a shebang-less text hook still runs sourced with original $0.
            const marker = join(root, 'shebangless-arg0.txt');
            const commitMsg = join(hooks, 'commit-msg');
            writeFileSync(commitMsg, `printf '%s' "$0" > '${shellArgumentPath(marker)}'\n`, { mode: 0o755 });
            chmodSync(commitMsg, 0o755);

            execFileSync(process.execPath, [CLI, 'init', '--profile', 'clean'], { cwd: root });
            writeFileSync(join(root, 'ok.txt'), 'ok\n');
            git(root, ['add', 'ok.txt']);
            const commit = spawnSync('git', ['commit', '-m', 'plain message'], { cwd: root, encoding: 'utf8' });
            assert.equal(commit.status, 0, commit.stderr);
            assert.match(readFileSync(marker, 'utf8'), /commit-msg$/);
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('aimhooman_guard_ok rejects tampered version or fingerprint headers before fast-pathing', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-hooks-guard-hdr-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            const repo = openRepo(root);
            const hooks = git(root, ['rev-parse', '--path-format=absolute', '--git-path', 'hooks']);
            const missingCli = join(base, 'missing-cli.mjs');

            const badHeaders = [
                ['wrong version', `#!/bin/sh -p\n# aimhooman-managed hook (reference-transaction)\n# aimhooman-hook-version: 1\n# aimhooman-hook-fingerprint: ${'a'.repeat(64)}\nexit 0\n`],
                ['truncated fingerprint', `#!/bin/sh -p\n# aimhooman-managed hook (reference-transaction)\n# aimhooman-hook-version: 2\n# aimhooman-hook-fingerprint: ${'a'.repeat(63)}\nexit 0\n`],
                ['overlong fingerprint', `#!/bin/sh -p\n# aimhooman-managed hook (reference-transaction)\n# aimhooman-hook-version: 2\n# aimhooman-hook-fingerprint: ${'a'.repeat(65)}\nexit 0\n`],
                ['uppercase hex fingerprint', `#!/bin/sh -p\n# aimhooman-managed hook (reference-transaction)\n# aimhooman-hook-version: 2\n# aimhooman-hook-fingerprint: ${'A'.repeat(64)}\nexit 0\n`],
            ];

            for (const [label, forged] of badHeaders) {
                // With missing CLI on empty pre-commit fast-path, an intact guard stays silent;
                // a rejected header forces run_aimhooman() and emits "guard unavailable".
                rmSync(join(hooks, 'reference-transaction'), { force: true });
                installHooks(repo, missingCli);
                writeFileSync(join(hooks, 'reference-transaction'), forged, { mode: 0o755 });
                chmodSync(join(hooks, 'reference-transaction'), 0o755);

                const fast = spawnSync(HOOK_SHELL, [shellArgumentPath(join(hooks, 'pre-commit'))], {
                    cwd: root,
                    encoding: 'utf8',
                    env: { ...process.env, PATH: '' },
                });
                assert.equal(fast.status, 0, `${label}: ${fast.stderr}`);
                assert.match(fast.stderr, /guard unavailable/, `${label}: must skip fast path`);

                // With real CLI, the forced Node invocation verifies full integrity and fails closed (20).
                rmSync(join(hooks, 'reference-transaction'), { force: true });
                installHooks(repo, CLI);
                writeFileSync(join(hooks, 'reference-transaction'), forged, { mode: 0o755 });
                chmodSync(join(hooks, 'reference-transaction'), 0o755);
                const full = spawnSync(HOOK_SHELL, [shellArgumentPath(join(hooks, 'pre-commit'))], {
                    cwd: root,
                    encoding: 'utf8',
                });
                assert.equal(full.status, 20, `${label}: ${full.stderr}`);
                assert.match(full.stderr, /reference-transaction.*unavailable/s, label);
            }
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('pre-commit skips fast-exit and aimhooman_strict fails closed when MERGE_HEAD holds strict', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-hooks-merge-head-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            const main = git(root, ['branch', '--show-current']);
            writeFileSync(join(root, '.aimhooman.json'), '{"schema_version":1,"profile":"clean"}\n');
            git(root, ['add', '.aimhooman.json']);
            git(root, ['commit', '-q', '-m', 'clean policy']);

            git(root, ['checkout', '-q', '-b', 'strict-side']);
            writeFileSync(join(root, '.aimhooman.json'), '{"schema_version":1,"profile":"strict"}\n');
            git(root, ['add', '.aimhooman.json']);
            git(root, ['commit', '-q', '-m', 'strict on side']);

            git(root, ['checkout', '-q', main]);
            writeFileSync(join(root, 'local.txt'), 'local\n');
            git(root, ['add', 'local.txt']);
            git(root, ['commit', '-q', '-m', 'local work']);

            // --no-commit -s ours leaves index identical to HEAD while creating MERGE_HEAD.
            git(root, ['merge', '--no-commit', '-s', 'ours', 'strict-side']);

            const repo = openRepo(root);
            const hooks = git(root, ['rev-parse', '--path-format=absolute', '--git-path', 'hooks']);
            installHooks(repo, join(base, 'missing-cli.mjs'));

            // pre-commit must not fast-exit 0 on empty diff when MERGE_HEAD exists, and
            // aimhooman_strict must see the strict policy in MERGE_HEAD and fail closed (20).
            const res = spawnSync(HOOK_SHELL, [shellArgumentPath(join(hooks, 'pre-commit'))], {
                cwd: root,
                encoding: 'utf8',
                env: { ...process.env, PATH: '' },
            });
            assert.equal(res.status, 20, res.stderr);
            assert.match(res.stderr, /strict/);

            // CRLF MERGE_HEAD (e.g. Windows) must also fail closed rather than skip the commit hash.
            const mergeHeadFile = join(repo.gitDir, 'MERGE_HEAD');
            const strictOid = git(root, ['rev-parse', 'strict-side']);
            writeFileSync(mergeHeadFile, `${strictOid}\r\n`);
            const crlfRes = spawnSync(HOOK_SHELL, [shellArgumentPath(join(hooks, 'pre-commit'))], {
                cwd: root,
                encoding: 'utf8',
                env: { ...process.env, PATH: '' },
            });
            assert.equal(crlfRes.status, 20, crlfRes.stderr);
            assert.match(crlfRes.stderr, /strict/);
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('commit-msg yields fast path on dotfile or non-directory local rules, and non-regular hook paths are refused cleanly', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-hooks-fastpath-hardening-'));
    try {
        isolatedGitConfig(base, () => {
            const root = makeRepo(base);
            const repo = openRepo(root);
            const hooks = git(root, ['rev-parse', '--path-format=absolute', '--git-path', 'hooks']);
            // Directory at a hook path must decline with a warning rather than throwing EISDIR.
            mkdirSync(join(hooks, 'pre-commit'), { recursive: true });
            const refusedDir = installHooks(repo, CLI);
            assert.deepEqual(refusedDir.installed, []);
            assert.match(refusedDir.warnings.join('\n'), /not a regular file/);
            rmSync(join(hooks, 'pre-commit'), { recursive: true, force: true });

            // Same for global hooks directory.
            const globalDir = join(base, 'global-hooks');
            mkdirSync(join(globalDir, 'pre-commit'), { recursive: true });
            const refusedGlobal = installGlobalHooks(CLI, { dir: globalDir });
            assert.deepEqual(refusedGlobal.installed, []);
            assert.match(refusedGlobal.warnings.join('\n'), /not a regular file/);
            const uninstallGlobal = uninstallGlobalHooks({ dir: globalDir });
            assert.match(uninstallGlobal.warnings.join('\n'), /not a regular file/);
            rmSync(globalDir, { recursive: true, force: true });

            // Dotfile local rule pack (.hidden.json) must prevent commit-msg fast-exit 0.
            saveConfig(repo.stateDir, { profile: 'strict' });
            installHooks(repo, CLI);
            const rulesDir = join(repo.stateDir, 'rules');
            mkdirSync(rulesDir, { recursive: true });
            writeFileSync(join(rulesDir, '.hidden.json'), JSON.stringify([{
                id: 'local.hidden-msg',
                version: 1,
                provider: 'local',
                category: 'ai-attribution',
                confidence: 'high',
                kind: 'message',
                match: { content: ['FORBIDDEN_MARKER_TOKEN'] },
                actions: { clean: 'block', strict: 'block', compliance: 'block' },
                reason: 'Blocked local marker.',
            }]));
            const msgFile = join(root, 'COMMIT_MSG');
            writeFileSync(msgFile, 'feat: ordinary title\n\nFORBIDDEN_MARKER_TOKEN\n');
            const msgRes = spawnSync(HOOK_SHELL, [shellArgumentPath(join(hooks, 'commit-msg')), shellArgumentPath(msgFile)], {
                cwd: root,
                encoding: 'utf8',
            });
            assert.equal(msgRes.status, 10, msgRes.stderr);
            assert.match(msgRes.stderr, /local\.hidden-msg/);

            // Non-directory file at aimhooman/rules must also yield fast path and surface the rule error on strict.
            rmSync(rulesDir, { recursive: true, force: true });
            writeFileSync(rulesDir, 'not-a-directory');
            writeFileSync(msgFile, 'feat: clean message\n');
            const brokenRulesRes = spawnSync(HOOK_SHELL, [shellArgumentPath(join(hooks, 'commit-msg')), shellArgumentPath(msgFile)], {
                cwd: root,
                encoding: 'utf8',
            });
            assert.notEqual(brokenRulesRes.status, 0, 'unreadable rules path must not fast-exit 0 on strict');
            rmSync(rulesDir, { force: true });

            // Stale pinned AIMHOOMAN_PATH without git still detects strict via caller PATH fallback.
            const scriptPath = join(hooks, 'pre-commit');
            const patched = readFileSync(scriptPath, 'utf8')
                .replace(/^AIMHOOMAN_CLI=.*/m, `AIMHOOMAN_CLI=${JSON.stringify(join(base, 'missing-cli.mjs'))}`)
                .replace(/^AIMHOOMAN_PATH=.*/m, "AIMHOOMAN_PATH='/nonexistent-aimhooman-path'");
            writeFileSync(scriptPath, patched, { mode: 0o755 });
            const stalePathRes = spawnSync(HOOK_SHELL, [shellArgumentPath(scriptPath)], {
                cwd: root,
                encoding: 'utf8',
            });
            assert.equal(stalePathRes.status, 20, stalePathRes.stderr);
            assert.match(stalePathRes.stderr, /strict/);
        });
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});
