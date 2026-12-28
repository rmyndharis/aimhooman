import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { childLimit } from './git-environment.mjs';
import {
    accessSync,
    chmodSync,
    constants,
    lstatSync,
    mkdirSync,
    readdirSync,
    readFileSync,
    statSync,
    unlinkSync,
} from 'node:fs';
import { homedir } from 'node:os';
import { delimiter, dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { canonicalPath } from './git-path.mjs';
import { SHOW_SUBMODULES, gitConfig } from './gitx.mjs';
import { atomicWrite, withLock } from './atomic-write.mjs';

const MARKER = '# aimhooman-managed hook';
const HOOK_FORMAT_VERSION = 2;
const FINGERPRINT_PLACEHOLDER = '0'.repeat(64);
const MANAGED = {
    'pre-commit': 'precommit',
    'pre-merge-commit': 'precommit',
    'commit-msg': 'commitmsg "$1"',
    'reference-transaction': 'refcheck "$1"',
    'pre-push': 'pushcheck',
};
// Every dispatcher an install writes, shared by install, rollback, and
// required-hook integrity checks.
export const MANAGED_HOOKS = Object.freeze(Object.keys(MANAGED));
// Literal anchors shared by every built-in message-kind rule. The commit-msg
// dispatcher greps the message for this ERE before paying a Node spawn: a
// message with no anchor cannot match any attribution rule, so skipping the
// spawn cannot let attribution through. Pinned by a test that walks
// rules/attribution.json; a new message rule must carry one of these anchors
// or the fast path would silently bypass it. A letter before amp makes it part of a
// word such as example, not the tool. The search reads bytes: in a UTF-8 locale a grep
// can stop looking at a line behind a byte that is none.
export const MESSAGE_ANCHOR_ERE = 'anthropic|openai|copilot|claude|chatgpt|gpt|codex|cursor|gemini|aider|ampcode|amp-thread|[^a-z]amp|crush|qwen|opencode|llm|\\[bot\\]|bot@users';
const LEGACY_MANAGED = {
    'pre-commit': 'precommit',
    'commit-msg': 'commitmsg "$1"',
};

function hooksDir(repo) {
    const hp = gitConfig(repo.root, 'core.hooksPath');
    const dir = effectiveHooksDir(repo);
    if (!hp) return { dir, shared: false, warnings: [] };

    const scope = configScope(repo, 'core.hooksPath');
    const localScope = ['local', 'worktree'].includes(scope);
    const inside = localScope && repositoryOwnsPath(repo, dir);
    // Inside the worktree is not the same as ours. A hooks directory Git tracks
    // (husky, the vanilla .githooks pattern) is repository content: a dispatcher
    // written there stages this machine's absolute CLI, Node, and PATH for
    // everyone who clones. An UNTRACKED hooks directory inside the worktree
    // (a freshly created `.husky` before the first commit, a team-local
    // `.team-hooks`) is repository content in waiting: the next `git add`
    // stages it, carrying the same machine-local paths into history. Treat both
    // as repository content so neither receives a dispatcher — UNLESS the team
    // has explicitly excluded the path (.gitignore or .git/info/exclude), which
    // is the opt-in that says "this hooks dir stays local". A hooks path inside
    // `.git/` (the default, or a custom one) is local Git plumbing and is safe
    // to install into regardless.
    const worktreeContent = inside && !insideGitDir(repo, dir) && !gitIgnored(repo, dir);
    const trackedByGit = inside && trackedPath(repo, dir);
    const tracked = trackedByGit || worktreeContent;
    const repositoryOwned = inside && !tracked;
    const shared = !repositoryOwned || isGlobalHooksDir(dir);
    if (shared) {
        const where = scope ? `${scope} scope` : 'a non-local scope';
        let reason = where;
        if (trackedByGit) reason = `${where}, tracked by this repository`;
        else if (worktreeContent) reason = `${where}, inside the worktree where Git can track it (add it to .gitignore or .git/info/exclude to manage it locally)`;
        else if (localScope && !inside) reason = `${where}, outside this repository`;
        return {
            dir,
            shared: true,
            warnings: [
                `core.hooksPath is set to "${hp}" at ${reason}; local hooks were not modified`,
            ],
        };
    }
    return {
        dir,
        shared: false,
        warnings: [`core.hooksPath is set to "${hp}"; hooks installed there`],
    };
}

function pathContains(root, candidate) {
    const rel = relative(root, candidate);
    return rel === '' || (!rel.startsWith(`..${sep}`) && rel !== '..' && !isAbsolute(rel));
}

function repositoryOwnsPath(repo, path) {
    const candidate = canonicalPath(path);
    return [repo.root, repo.commonDir, repo.gitDir]
        .filter(Boolean)
        .map(canonicalPath)
        .some((root) => pathContains(root, candidate));
}

// insideGitDir is the part of repositoryOwnsPath that cannot be shared. A .git
// belongs to exactly one repository, while a directory in the worktree can be
// the core.hooksPath of a second one.
function insideGitDir(repo, path) {
    const candidate = canonicalPath(path);
    return [repo.commonDir, repo.gitDir]
        .filter(Boolean)
        .map(canonicalPath)
        .some((root) => pathContains(root, candidate));
}

// trackedPath reports whether Git tracks anything under path. A Git that cannot
// answer counts as tracked: refusing to install costs a warning, while guessing
// wrong commits this machine's absolute paths into a shared repository.
function trackedPath(repo, path) {
    try {
        return execFileSync(
            'git',
            ['--literal-pathspecs', 'ls-files', '-z', '--', String(path)],
            { cwd: repo.root, encoding: 'utf8', ...childLimit() }
        ).length > 0;
    } catch {
        return true;
    }
}

// gitIgnored reports whether Git would ignore path (via .gitignore,
// .git/info/exclude, or core.excludesfile). This is the opt-in that lets a team
// keep a worktree hooks dir local: an excluded path will not be staged by the
// next `git add`, so a dispatcher written there cannot leak machine-local
// absolute paths into history. Used to decide whether a worktree hooksPath is
// repository content in waiting (refuse) or intentionally local (install). A
// Git that cannot answer counts as NOT ignored, so we fail closed and refuse
// (the safer side for a leak that writes machine paths into shared history).
function gitIgnored(repo, path) {
    try {
        execFileSync(
            'git',
            ['check-ignore', '--quiet', '--', String(path)],
            { cwd: repo.root, encoding: 'utf8', ...childLimit() },
        );
        // git check-ignore exits 0 when the path IS ignored, 1 when it is not.
        return true;
    } catch (error) {
        // Non-zero exit means "not ignored" (exit 1) or "git failed". Either way,
        // treat as not-ignored so the worktree-content guard stays on.
        return false;
    }
}

// Ask Git for the path it actually uses. In a linked worktree this resolves to
// the common repository hooks directory, not <gitDir>/hooks.
export function effectiveHooksDir(repo) {
    try {
        return execFileSync(
            'git',
            ['rev-parse', '--path-format=absolute', '--git-path', 'hooks'],
            { cwd: repo.root, encoding: 'utf8', ...childLimit() }
        ).trim();
    } catch {
        try {
            const path = execFileSync('git', ['rev-parse', '--git-path', 'hooks'], {
                cwd: repo.root,
                encoding: 'utf8',
                ...childLimit(),
            }).trim();
            return isAbsolute(path) ? path : resolve(repo.root, path);
        } catch {
            return join(repo.commonDir || repo.gitDir, 'hooks');
        }
    }
}

function configScope(repo, key) {
    try {
        const line = execFileSync('git', ['config', '--show-scope', '--get', key], {
            cwd: repo.root,
            encoding: 'utf8',
            ...childLimit(),
        }).trim();
        return line.split(/\s/, 1)[0];
    } catch {
        // Older Git versions do not support --show-scope. Only classify a
        // value as local when we can prove it; the conservative fallback keeps
        // a global dispatcher from being overwritten.
        try {
            execFileSync('git', ['config', '--local', '--get', key], {
                cwd: repo.root,
                stdio: ['ignore', 'ignore', 'ignore'],
                ...childLimit(),
            });
            return 'local';
        } catch {
            return '';
        }
    }
}

function entry(path) {
    try {
        return lstatSync(path);
    } catch (error) {
        if (error?.code === 'ENOENT') return null;
        throw error;
    }
}

function snapshotFile(path) {
    const stat = entry(path);
    if (!stat) return { path, existed: false };
    if (!stat.isFile()) throw new Error(`cannot snapshot non-file hook path "${path}"`);
    return {
        path,
        existed: true,
        content: readFileSync(path),
        mode: stat.mode & 0o777,
    };
}

function rollbackFiles(snapshots, originalError) {
    const failures = [];
    for (const snapshot of [...snapshots].reverse()) {
        try {
            const current = entry(snapshot.path);
            if (current?.isSymbolicLink()) {
                throw new Error('path became a symlink during installation');
            }
            if (snapshot.existed) {
                atomicWrite(snapshot.path, snapshot.content, { mode: snapshot.mode });
                chmodSync(snapshot.path, snapshot.mode);
            } else if (current) {
                if (!current.isFile()) throw new Error('path became a non-file during installation');
                unlinkSync(snapshot.path);
            }
        } catch (error) {
            failures.push(`${snapshot.path}: ${error.message}`);
        }
    }
    if (failures.length) {
        throw new Error(
            `${originalError.message}; hook rollback also failed: ${failures.join('; ')}`,
            { cause: originalError },
        );
    }
    throw originalError;
}

function symlinkWarning(name) {
    return `${name} is a symlink; refusing to follow or overwrite it`;
}

function chainDir(repo) {
    // Chained predecessors live in common repository state (shared by linked
    // worktrees). repo.stateDir is always join(commonDir, 'aimhooman'), so this
    // resolves to <commonDir>/aimhooman/chained regardless of the hooks dir.
    // Global hooks (installGlobalHooks) keep their chained backups in the hooks
    // dir itself; hookDiagnostics special-cases that path.
    return join(repo.stateDir, 'chained');
}

// unrestoredChainedBackups lists predecessor hook backups still on disk after
// an uninstall attempt. A non-empty result means restore did not finish for
// those hooks (a per-hook failure left the user's original hook existing only
// in the backup), so the caller must NOT purge stateDir or the originals would
// be destroyed. Only managed hook names count; other files are ignored.
export function unrestoredChainedBackups(repo) {
    let entries;
    try {
        entries = readdirSync(chainDir(repo));
    } catch (error) {
        if (error?.code === 'ENOENT') return [];
        throw error;
    }
    return entries.filter((name) => Object.prototype.hasOwnProperty.call(MANAGED, name)).sort();
}

// globalHooksDir is the aimhooman global hooks path (~/.aimhooman/hooks).
export function globalHooksDir() {
    return join(homedir(), '.aimhooman', 'hooks');
}

// isGlobalHooksDir compares a configured hooks path with globalHooksDir as a
// directory: a trailing slash or a symlinked HOME spells it differently. A
// relative path is resolved per repository by Git, so it is never ours.
export function isGlobalHooksDir(path) {
    return Boolean(path) && isAbsolute(path) && canonicalPath(path) === canonicalPath(globalHooksDir());
}

// installGlobalHooks writes aimhooman dispatchers to ~/.aimhooman/hooks for global use.
export function installGlobalHooks(cliPath, options = {}) {
    const dir = options.dir || globalHooksDir();
    mkdirSync(dir, { recursive: true });
    const installed = [];
    const skipped = [];
    const warnings = [];
    for (const name of Object.keys(MANAGED)) {
        const dest = join(dir, name);
        const current = entry(dest);
        if (current?.isSymbolicLink()) {
            skipped.push(name);
            warnings.push(symlinkWarning(name));
        } else if (current && !current.isFile()) {
            skipped.push(name);
            warnings.push(`${name} exists and is not a regular file; refusing to overwrite it`);
        } else if (current && !ownedHook(readFileSync(dest, 'utf8'), name)) {
            skipped.push(name);
            warnings.push(`${name} already exists and is not managed by aimhooman; refusing to overwrite it`);
        }
    }
    // Preflight every destination so installation is all-or-nothing.
    if (skipped.length) return { dir, installed, skipped: skipped.sort(), warnings };
    const destinations = Object.keys(MANAGED).map((name) => join(dir, name));
    const snapshots = destinations.map(snapshotFile);
    const writeHook = options.writeHook || atomicWrite;
    try {
        for (const [name, cmd] of Object.entries(MANAGED)) {
            const dest = join(dir, name);
            writeHook(dest, hookScript(name, cmd, cliPath, join(dir, 'chained', name)), { mode: 0o755 });
            chmodSync(dest, 0o755);
            installed.push(name);
        }
    } catch (error) {
        rollbackFiles(snapshots, error);
    }
    return { dir, installed: installed.sort(), skipped: skipped.sort(), warnings };
}

// uninstallGlobalHooks removes aimhooman-managed dispatchers from the global
// hooks dir. Filesystem errors propagate so callers cannot report a partial
// removal as success; the directory itself is left in place.
export function uninstallGlobalHooks(options = {}) {
    const dir = options.dir || globalHooksDir();
    const readHook = options.readHook || readFileSync;
    const unlinkHook = options.unlinkHook || unlinkSync;
    const removed = [];
    const warnings = [];
    for (const name of Object.keys(MANAGED)) {
        const dest = join(dir, name);
        if (entry(dest)?.isSymbolicLink()) {
            warnings.push(symlinkWarning(name));
            continue;
        }
        const current = entry(dest);
        if (!current) continue;
        if (!current.isFile()) {
            warnings.push(`${name} is not a regular file; leaving it in place`);
            continue;
        }
        if (ownedHook(readHook(dest, 'utf8'), name)) {
            unlinkHook(dest);
            removed.push(name);
        }
    }
    return { dir, removed: removed.sort(), warnings };
}

// installHooks writes aimhooman dispatchers, chaining any existing foreign hooks.
export function installHooks(repo, cliPath, options = {}) {
    const { dir, shared, warnings } = hooksDir(repo);
    if (shared) return { installed: [], chained: [], warnings, shared: true };
    return withLock(join(dir, '.aimhooman-hooks.lock'), () => (
        installHooksLocked(repo, cliPath, options, dir, warnings)
    ));
}

function installHooksLocked(repo, cliPath, options, dir, warnings) {
    mkdirSync(dir, { recursive: true });
    const chainedDir = chainDir(repo);
    const installed = [];
    const chained = [];
    let unsafe = false;
    for (const name of Object.keys(MANAGED)) {
        const dest = join(dir, name);
        const current = entry(dest);
        const chainedPath = join(chainedDir, name);
        if (current?.isSymbolicLink()) {
            warnings.push(symlinkWarning(name));
            unsafe = true;
            continue;
        }
        if (current && !current.isFile()) {
            warnings.push(`${name} is not a regular file; refusing to overwrite it`);
            unsafe = true;
            continue;
        }
        const chainedStat = entry(chainedPath);
        if (chainedStat?.isSymbolicLink()) {
            warnings.push(`${name} chained backup is a symlink; refusing to use it`);
            unsafe = true;
            continue;
        }
        if (chainedStat && !chainedStat.isFile()) {
            warnings.push(`${name} chained backup is not a regular file; refusing to use it`);
            unsafe = true;
            continue;
        }
        if (current && ownedHook(readFileSync(dest, 'utf8'), name)
            && !ownedByRepo(repo, dir, readFileSync(dest, 'utf8'), name, chainedPath)) {
            warnings.push(`${name} is managed for another repository; refusing to overwrite it`);
            unsafe = true;
        }
        // A dispatcher that names its backup slot but no longer reads as ours
        // was edited after install (git-lfs tells users to append its line to
        // the hook). Rewriting it would drop the edit.
        if (current && !current.isSymbolicLink()) {
            const cur = readFileSync(dest);
            if (!ownedHook(cur, name) && cur.includes(`\nCHAINED=${shq(chainedPath)}\n`)) {
                warnings.push(
                    `${name} was edited after aimhooman installed it; move the added lines to `
                    + `${chainedPath}, which it runs first, remove ${dest}, and run aimhooman init again`
                );
                unsafe = true;
            }
        }
        // One backup slot per hook: a foreign hook that differs from the stored
        // original (a hook manager reinstalled over the dispatcher, or a new
        // hooks path with its own hook) has nowhere to go, and replacing it would
        // delete it.
        if (current && !current.isSymbolicLink() && entry(chainedPath)) {
            const cur = readFileSync(dest);
            if (!ownedHook(cur, name) && !cur.includes(`\nCHAINED=${shq(chainedPath)}\n`)
                && !readFileSync(chainedPath).equals(cur)
                && !preCommitOverDispatcher(repo, dir, name, chainedPath, cur)) {
                warnings.push(
                    `${name} was replaced after aimhooman chained the original to ${chainedPath}; `
                    + 'keep the one you want, remove the other, and run aimhooman init again'
                );
                unsafe = true;
            }
        }
    }
    // Do not leave a repository with only part of the policy hook set.
    if (unsafe) return { installed, chained, warnings, shared: false };

    const paths = Object.keys(MANAGED).flatMap((name) => [
        join(dir, name),
        join(dir, `${name}.legacy`),
        join(chainedDir, name),
        join(chainedDir, `${name}.legacy`),
    ]).filter((path) => entry(path)?.isFile() ?? true);
    const snapshots = paths.map(snapshotFile);
    const writeHook = options.writeHook || atomicWrite;
    try {
        for (const [name, cmd] of Object.entries(MANAGED)) {
            const dest = join(dir, name);
            const current = entry(dest);
            if (current) {
                const cur = readFileSync(dest);
                const chainedPath = join(chainedDir, name);
                if (preCommitOverDispatcher(repo, dir, name, chainedPath, cur)) {
                    releaseLegacyDispatcher(repo, dir, name, chainedPath, true);
                }
                // The check above refused any file that names this backup slot,
                // so chaining one never points the backup at itself.
                if (!ownedHook(cur, name)) {
                    mkdirSync(chainedDir, { recursive: true });
                    const predecessorMode = current.mode & 0o777;
                    writeHook(chainedPath, cur, { mode: predecessorMode });
                    chmodSync(chainedPath, predecessorMode);
                    chained.push(name);
                }
            }
            writeHook(dest, hookScript(name, cmd, cliPath, join(chainedDir, name)), { mode: 0o755 });
            chmodSync(dest, 0o755);
            if (entry(join(chainedDir, name))) linkLegacyHook(dir, chainedDir, name, writeHook);
            installed.push(name);
        }
    } catch (error) {
        rollbackFiles(snapshots, error);
    }
    return { installed: installed.sort(), chained: chained.sort(), warnings, shared: false };
}

// pre-commit.com runs <hook dir>/<name>.legacy, the hook it moved aside, and
// reads the hook dir from $0, which for a chained hook is its backup slot. A
// shim beside the backup runs the one in the hooks directory. An older
// dispatcher left as .legacy would run this chain again, so it gets none.
const LEGACY_SHIM_MARK = '# aimhooman: runs the .legacy hook beside the dispatcher';
// pre-commit.com's own script refuses to run as the .legacy of another. It opens
// with these two lines; a hook of someone else's can mention the first.
const PRE_COMMIT_SCRIPT = /^# File generated by pre-commit: https:\/\/pre-commit\.com\r?\n# ID: [0-9a-f]{32}\r?$/m;

function linkLegacyHook(dir, chainedDir, name, writeHook) {
    const legacy = join(dir, `${name}.legacy`);
    const shim = join(chainedDir, `${name}.legacy`);
    const present = entry(shim);
    if (present && !isLegacyShim(shim, present)) return;
    const target = entry(legacy);
    // A dispatcher edited after install (a git-lfs line appended) no longer
    // reads as ours, but still names this backup slot.
    const content = target?.isFile() ? readFileSync(legacy, 'utf8') : '';
    if (!target?.isFile() || ownedHook(content, name) || content.includes(`\nCHAINED=${shq(join(chainedDir, name))}\n`)
        || PRE_COMMIT_SCRIPT.test(content)) {
        if (present) unlinkSync(shim);
        return;
    }
    // pre-commit.com skips a .legacy hook it cannot run, and this one can go
    // any time: its own uninstall moves it back.
    writeHook(shim, `#!/bin/sh\n${LEGACY_SHIM_MARK}\n[ -x ${shq(legacy)} ] || exit 0\nexec ${shq(legacy)} "$@"\n`, { mode: 0o755 });
    chmodSync(shim, 0o755);
}

// pre-commit install moves the dispatcher it finds aside as <name>.legacy and
// runs it from there. Putting the hook the dispatcher chained back in its place,
// where pre-commit.com looks for it, and chaining pre-commit.com's script gives
// the order pre-commit install, then aimhooman init.
function preCommitOverDispatcher(repo, dir, name, chainedPath, current) {
    const legacy = join(dir, `${name}.legacy`);
    if (!PRE_COMMIT_SCRIPT.test(current.toString('utf8')) || !entry(legacy)?.isFile()) return false;
    return ownedByRepo(repo, dir, readFileSync(legacy, 'utf8'), name, chainedPath);
}

function isLegacyShim(path, stat = entry(path)) {
    return Boolean(stat?.isFile()) && readFileSync(path, 'utf8').includes(`\n${LEGACY_SHIM_MARK}\n`);
}

// uninstallHooks removes aimhooman hooks and restores any chained originals.
// Best-effort and atomic across the hook set: a filesystem error on one hook
// is recorded as a failure and the remaining hooks are still processed, so a
// re-run self-heals (already-processed hooks are skipped via ownedHook).
export function uninstallHooks(repo) {
    const { warnings } = hooksDir(repo);
    const results = uninstallHookDirs(repo).map((target) => uninstallOneHookDir(repo, target, []));
    return {
        removed: results.flatMap((r) => r.removed).sort(),
        restored: results.flatMap((r) => r.restored).sort(),
        warnings: [...warnings, ...results.flatMap((r) => r.warnings)],
        failures: results.flatMap((r) => r.failures),
    };
}

// The directories a local uninstall must clear. A moved core.hooksPath leaves
// dispatchers behind in .git/hooks, dormant only until the setting is unset, so
// that directory is cleared whatever the hooks path currently says. The global
// directory belongs to `uninstall --global` and is never touched here.
function uninstallHookDirs(repo) {
    const { dir, shared } = hooksDir(repo);
    const globalCanonical = canonicalPath(globalHooksDir());
    const targets = [];
    const seen = new Set();
    for (const candidate of [shared ? null : dir, join(repo.commonDir, 'hooks')]) {
        if (!candidate) continue;
        let key;
        try {
            key = canonicalPath(candidate);
        } catch {
            key = candidate;
        }
        if (key === globalCanonical || seen.has(key)) continue;
        seen.add(key);
        targets.push(candidate);
    }
    return targets;
}

function uninstallOneHookDir(repo, dir, warnings) {
    let entered = false;
    try {
        return withLock(join(dir, '.aimhooman-hooks.lock'), () => {
            entered = true;
            return uninstallHooksLocked(repo, dir, warnings);
        });
    } catch (error) {
        if (entered) throw error;
        // The lock's queue mkdir is the first write into the hooks directory,
        // so a directory that refuses it (read-only, say) would refuse every
        // removal too. Report that the same way a failed removal is reported —
        // the dispatchers are still in place and still guard — instead of
        // letting a bare mkdir error swallow the report. Only dispatchers that
        // actually exist become failures; with none present there is nothing
        // to leave in place and the acquisition error stands on its own.
        const failures = Object.keys(MANAGED)
            .filter((name) => { try { return Boolean(entry(join(dir, name))); } catch { return true; } })
            .map((name) => `${name}: cannot lock the hooks directory: ${error.message}`);
        if (!failures.length) throw error;
        return { removed: [], restored: [], warnings, failures };
    }
}

function uninstallHooksLocked(repo, dir, warnings) {
    const chainedDir = chainDir(repo);
    const removed = [];
    const restored = [];
    const failures = [];
    for (const name of Object.keys(MANAGED)) {
        const dest = join(dir, name);
        const chained = join(chainedDir, name);
        // pre-commit.com moves the hook it finds aside as <name>.legacy and
        // runs it from there, so a dispatcher it moved keeps running unless it
        // goes too. Beside pre-commit.com's own hook it gets back the hook we
        // chained; anywhere else it is removed.
        const settleLegacy = (restoreHere) => {
            try {
                const outcome = releaseLegacyDispatcher(repo, dir, name, chained, restoreHere);
                if (outcome === 'restored') restored.push(`${name}.legacy`);
                if (outcome) removed.push(`${name}.legacy`);
            } catch (error) {
                failures.push(`${name}.legacy: ${error.message}`);
            }
        };
        let current;
        try {
            current = entry(dest);
        } catch (error) {
            failures.push(`${name}: cannot inspect hook: ${error.message}`);
            continue;
        }
        if (!current) {
            settleLegacy(false);
            continue;
        }
        if (current.isSymbolicLink()) {
            warnings.push(symlinkWarning(name));
            continue;
        }
        try {
            const content = readFileSync(dest, 'utf8');
            if (!ownedHook(content, name)) {
                settleLegacy(true);
                continue;
            }
            if (!ownedByRepo(repo, dir, content, name, chained)) {
                failures.push(`${name}: managed for another repository; left in place at ${dest}`);
                continue;
            }
            const predecessor = entry(chained);
            if (predecessor?.isSymbolicLink()) {
                // Never read or copy through the symlink, but do let go of the
                // dispatcher: holding the repository hostage over a backup we
                // refuse to touch helps nobody.
                warnings.push(`${name} chained backup is a symlink; ${chained} left in place and your original hook was not restored`);
                unlinkSync(dest);
                removed.push(name);
                continue;
            }
            if (predecessor && readFileSync(chained).includes(`\nCHAINED=${shq(chained)}\n`)) {
                // The backup names itself as its own predecessor, so installing
                // it would leave a hook that execs itself. It is not the user's
                // original either way: drop both and say so.
                warnings.push(`${name} chained backup pointed at itself; removed ${chained} instead of restoring it`);
                unlinkSync(chained);
                unlinkSync(dest);
            } else if (predecessor) {
                const predecessorMode = predecessor.mode & 0o777;
                atomicWrite(dest, readFileSync(chained), { mode: predecessorMode });
                chmodSync(dest, predecessorMode);
                unlinkSync(chained);
                restored.push(name);
            } else {
                unlinkSync(dest);
            }
            const shim = join(chainedDir, `${name}.legacy`);
            if (isLegacyShim(shim)) unlinkSync(shim);
            removed.push(name);
        } catch (error) {
            failures.push(`${name}: ${error.message}`);
        }
        settleLegacy(false);
    }
    return { removed: removed.sort(), restored: restored.sort(), warnings, failures };
}

// releaseLegacyDispatcher removes a dispatcher of this repository that sits at
// <name>.legacy, or with restoreHere puts the hook it chained there instead.
// Returns 'restored', 'removed', or null when <name>.legacy is not ours.
function releaseLegacyDispatcher(repo, dir, name, chained, restoreHere) {
    const legacy = join(dir, `${name}.legacy`);
    const stat = entry(legacy);
    if (!stat?.isFile()) return null;
    const content = readFileSync(legacy, 'utf8');
    if (!ownedHook(content, name) || !ownedByRepo(repo, dir, content, name, chained)) return null;
    const shim = `${chained}.legacy`;
    if (isLegacyShim(shim)) unlinkSync(shim);
    const predecessor = restoreHere ? entry(chained) : null;
    if (predecessor?.isFile() && !readFileSync(chained).includes(`\nCHAINED=${shq(chained)}\n`)) {
        const saved = readFileSync(chained);
        // A second pre-commit install moved the dispatcher, so the backup is
        // pre-commit.com's own script again, and it cannot be its own .legacy.
        if (saved.equals(readFileSync(join(dir, name))) || PRE_COMMIT_SCRIPT.test(saved.toString('utf8'))) {
            unlinkSync(chained);
            unlinkSync(legacy);
            return 'removed';
        }
        const mode = predecessor.mode & 0o777;
        atomicWrite(legacy, saved, { mode });
        chmodSync(legacy, mode);
        unlinkSync(chained);
        return 'restored';
    }
    unlinkSync(legacy);
    return 'removed';
}

// remainingDispatchers lists aimhooman dispatchers a local uninstall was meant
// to remove and did not. uninstall checks the directory rather than trusting its
// own report: a refusal that only produced a warning would otherwise be printed
// under a success headline, and "uninstalled" while four dispatchers still block
// every commit is the one lie a guard must never tell.
//
// A shared hooks directory is skipped because uninstallHooks does not touch one
// either — the global directory has `uninstall --global`, and a foreign or
// tracked one is reported by its own warning. This asks hooksDir rather than
// comparing paths: two spellings of one directory differ on Windows, and
// deciding ownership by string is the bug this change exists to remove.
export function remainingDispatchers(repo) {
    return uninstallHookDirs(repo).flatMap((dir) => dispatchersLeftIn(dir));
}

function dispatchersLeftIn(dir) {
    // pre-commit.com runs a dispatcher it moved aside as <name>.legacy.
    return Object.keys(MANAGED).sort().flatMap((name) => [name, `${name}.legacy`].flatMap((file) => {
        const path = join(dir, file);
        try {
            const stat = entry(path);
            if (!stat || stat.isSymbolicLink()) return [];
            return ownedHook(readFileSync(path, 'utf8'), name) ? [path] : [];
        } catch {
            // Unreadable: cannot prove it is gone, so report it rather than
            // claim a clean removal.
            return [path];
        }
    }));
}

// hookDiagnostics reports both dispatcher integrity and whether its configured
// command can be reached from the current environment. compare also rebuilds each
// dispatcher to say whether this release would write it again (outdated). Every hook
// run asks for the diagnostics, so only status and doctor pay for that.
export function hookDiagnostics(repo, { compare = false } = {}) {
    const { dir, shared } = hooksDir(repo);
    // Global hooks (installGlobalHooks) keep chained backups in the hooks dir
    // itself; local hooks keep them in repo state via chainDir. Diagnose the
    // path the dispatcher actually embeds, not the repo-relative default.
    // canonicalPath, not resolve: a HOME behind a symlink (Fedora Silverblue
    // ships /home -> /var/home; NFS and autofs homes are everywhere) makes the
    // two spellings differ, and every global dispatcher would then be diagnosed
    // as belonging to another repository.
    const globalDir = globalHooksDir();
    const chained = canonicalPath(dir) === canonicalPath(globalDir)
        ? join(globalDir, 'chained')
        : chainDir(repo);
    return Object.keys(MANAGED).sort().map((name) => {
        const path = join(dir, name);
        const base = { name, path, chainedPath: join(chained, name), shared };
        let stat;
        try {
            stat = entry(path);
        } catch (error) {
            return {
                ...base,
                managed: false,
                reachable: false,
                reason: `cannot inspect hook: ${error.message}`,
            };
        }
        if (!stat) return { ...base, managed: false, reachable: false, reason: 'missing' };
        if (stat.isSymbolicLink()) {
            return { ...base, managed: false, reachable: false, reason: 'symlink' };
        }
        let content;
        try {
            content = readFileSync(path, 'utf8');
        } catch (error) {
            return {
                ...base,
                managed: false,
                reachable: false,
                reason: `unreadable: ${error.message}`,
            };
        }
        const inspected = inspectHook(content, name);
        const executable = hookFileExecutable(stat);
        if (!inspected.valid) {
            return {
                ...base,
                managed: false,
                reachable: false,
                executable,
                reason: inspected.reason,
            };
        }
        if (!ownedByRepo(repo, dir, content, name, base.chainedPath)) {
            return {
                ...base,
                managed: false,
                reachable: false,
                executable,
                reason: 'managed for another repository',
            };
        }
        const nodeReachable = regularExecutableFile(inspected.nodePath);
        const embeddedReachable = regularReadableFile(inspected.cliPath);
        const gitReachable = pathCommandReachable('git', inspected.pathValue);
        let chainedSafe = true;
        try {
            chainedSafe = !entry(base.chainedPath)?.isSymbolicLink();
        } catch {
            chainedSafe = false;
        }
        const reachable = nodeReachable
            && embeddedReachable
            && gitReachable
            && chainedSafe
            && inspected.shellPathCompatible;
        // Inside our own .git a moved or renamed repository still owns the
        // dispatcher, which keeps guarding, but the chained hook and compile
        // cache it names are under the old path: the user's hook stops running.
        const stale = !namesChained(content, base.chainedPath);
        // The header and the fingerprint describe the dispatcher's own text, so one
        // written by an earlier release stays valid and keeps guarding. Rebuilt around
        // what it recorded, it shows whether this release would write the same file.
        const outdated = compare
            && hookScript(name, MANAGED[name], inspected.cliPath, base.chainedPath, inspected) !== content;
        return {
            ...base,
            managed: true,
            reachable,
            executable,
            stale,
            outdated,
            version: inspected.version,
            fingerprint: inspected.fingerprint,
            cliPath: inspected.cliPath,
            nodePath: inspected.nodePath,
            embeddedReachable,
            nodeReachable,
            gitReachable,
            chainedSafe,
            shellPathCompatible: inspected.shellPathCompatible,
            reason: !executable
                ? 'not executable'
                : reachable
                    ? stale
                        ? "written for the repository's old path; run: aimhooman init"
                        : outdated ? 'written by an earlier release; run: aimhooman init' : ''
                    : !chainedSafe
                        ? 'chained predecessor is a symlink'
                        : !inspected.shellPathCompatible
                            ? 'dispatcher PATH is incompatible with the Git shell; run aimhooman init again'
                            : 'aimhooman command is not reachable',
        };
    });
}

// installedHooks lists current, executable dispatchers whose fingerprint and
// command reachability have both been verified.
export function installedHooks(repo) {
    return hookDiagnostics(repo)
        .filter((hook) => hook.managed && hook.executable && hook.reachable)
        .map((hook) => hook.name)
        .sort();
}

// activeGitHook reports whether Git can execute an unmanaged hook that runs
// outside aimhooman's dispatcher chain.
export function activeGitHook(repo, name) {
    if (!/^[a-z][a-z0-9-]*$/.test(String(name))) throw new Error('invalid Git hook name');
    const path = join(effectiveHooksDir(repo), name);
    try {
        const stat = statSync(path);
        return { name, path, active: hookFileExecutable(stat) };
    } catch (error) {
        if (error?.code === 'ENOENT') return { name, path, active: false };
        throw error;
    }
}

// pinned rebuilds a dispatcher around the interpreter and PATH an installed one
// recorded, so hookDiagnostics can ask whether this release would write it again.
function hookScript(name, cmd, cliPath, chainedPath, pinned = {}) {
    const resolvedCliPath = resolve(String(cliPath));
    const cliMetadata = Buffer.from(resolvedCliPath, 'utf8').toString('base64url');
    const nodePath = pinned.nodePath ?? process.execPath;
    const pathValue = String(pinned.pathValue ?? process.env.PATH ?? '')
        .split(delimiter)
        .filter((directory) => directory && isAbsolute(directory))
        .join(delimiter);
    const shellPathValue = hookPathForShell(pathValue);
    const nodeMetadata = Buffer.from(nodePath, 'utf8').toString('base64url');
    const pathMetadata = Buffer.from(pathValue, 'utf8').toString('base64url');
    // chainedPath is <stateDir>/chained/<name> for a repository install and
    // <globalHooksDir>/chained/<name> for a global one, so its grandparent is
    // always per-install state. The compile cache lives there rather than in a
    // shared or temp location: no other repository can pollute it, and
    // `uninstall --purge-state` removes it along with the rest of the state.
    const compileCacheDir = join(dirname(dirname(String(chainedPath))), 'compile-cache');
    const captureTree = name === 'commit-msg'
        ? `AIMHOOMAN_COMMIT_TREE=$(PATH="$AIMHOOMAN_PATH" git write-tree) || {
  echo "aimhooman: cannot snapshot the would-be commit tree" >&2
  exit 30
}
`
        : '';
    // Fast paths that skip the Node spawn for work the guard can prove is a
    // no-op. Both sit after the chained-hook call, so a chained predecessor
    // always runs, and both fall through to the full guard on any doubt (grep
    // or git erroring included).
    // - commit-msg: every built-in message rule carries one of the
    //   MESSAGE_ANCHOR_ERE literals, so a message with no anchor match has
    //   nothing to strip and no finding to raise. Local packs can declare
    //   their own message rules, so their presence disables the fast path.
    //   The tree snapshot stays at the top of the script on purpose: it must
    //   capture the would-be tree BEFORE a chained predecessor can stage a
    //   policy change into the live index. The fast path also yields when the
    //   pre-commit dispatcher itself is gone: its "the tree was already
    //   scanned" premise no longer holds, so commit-msg pays the spawn and
    //   scans the captured tree itself.
    // - pre-commit: an empty index holds nothing to scan (`--allow-empty`,
    //   `commit -m` with no staged change). git diff exits 1 on staged changes
    //   and >1 on read errors; only a proven-empty index skips.
    // - pre-push: deletion lines (zero local oid) carry nothing to scan, so
    //   they are dropped before the spawn; a push of only deletions never
    //   starts Node. The chained predecessor still saw the full unfiltered
    //   input above. The filter is grep, not a shell `case` loop: case
    //   patterns break inside $( ) on older POSIX shells (bash 3.2 /bin/sh).
    //   grep exit 1 means "only deletions" — not an error; anything worse
    //   aborts the push rather than skipping the guard. The local oid is read
    //   third from the end: Git passes the local ref as typed, spaces included.
    const guardList = MANAGED_HOOKS.join(' ');
    const guardHelper = (name === 'commit-msg' || name === 'pre-commit' || name === 'pre-push' || name === 'reference-transaction')
        ? `aimhooman_guard_ok() {
  [ ! -L "$1" ] && [ -f "$1" ] || return 1
  AIMHOOMAN_H1=
  AIMHOOMAN_H2=
  AIMHOOMAN_H3=
  AIMHOOMAN_H4=
  { IFS= read -r AIMHOOMAN_H1 && IFS= read -r AIMHOOMAN_H2 && IFS= read -r AIMHOOMAN_H3 && IFS= read -r AIMHOOMAN_H4; } < "$1" 2>/dev/null || return 1
  case "$AIMHOOMAN_H1" in '#!/bin/sh'|'#!/bin/sh -p') ;; *) return 1 ;; esac
  [ "$AIMHOOMAN_H2" = "${MARKER} ($2)" ] || return 1
  [ "$AIMHOOMAN_H3" = "# aimhooman-hook-version: ${HOOK_FORMAT_VERSION}" ] || return 1
  case "$AIMHOOMAN_H4" in
    '# aimhooman-hook-fingerprint: '*) ;;
    *) return 1 ;;
  esac
  AIMHOOMAN_FP=\${AIMHOOMAN_H4#'# aimhooman-hook-fingerprint: '}
  case "$AIMHOOMAN_FP" in
    ''|*[!0123456789abcdef]*) return 1 ;;
  esac
  [ "\${#AIMHOOMAN_FP}" -eq 64 ] || return 1
}
`
        : '';
    const preAimFilter = name === 'commit-msg'
        ? `AIMHOOMAN_HOOKS=$(PATH="$AIMHOOMAN_PATH" dirname "$0")
AIMHOOMAN_GUARDS_OK=1
for AIMHOOMAN_GUARD in ${guardList}; do
  [ -x "$AIMHOOMAN_HOOKS/$AIMHOOMAN_GUARD" ] && aimhooman_guard_ok "$AIMHOOMAN_HOOKS/$AIMHOOMAN_GUARD" "$AIMHOOMAN_GUARD" || { AIMHOOMAN_GUARDS_OK=; break; }
done
AIMHOOMAN_COMMON=$(PATH="$AIMHOOMAN_PATH" git rev-parse --git-common-dir 2>/dev/null) || AIMHOOMAN_COMMON=
AIMHOOMAN_FAST_MSG=1
if [ -z "$AIMHOOMAN_GUARDS_OK" ] || [ -n "$AIMHOOMAN_RAN_CHAINED" ] || [ -z "$AIMHOOMAN_COMMON" ]; then
  AIMHOOMAN_FAST_MSG=
elif [ -e "$AIMHOOMAN_COMMON/aimhooman/rules" ] || [ -L "$AIMHOOMAN_COMMON/aimhooman/rules" ]; then
  if [ ! -d "$AIMHOOMAN_COMMON/aimhooman/rules" ] || [ ! -r "$AIMHOOMAN_COMMON/aimhooman/rules" ]; then
    AIMHOOMAN_FAST_MSG=
  elif PATH="$AIMHOOMAN_PATH" ls -A "$AIMHOOMAN_COMMON/aimhooman/rules" 2>/dev/null | PATH="$AIMHOOMAN_PATH" grep -q '\\.json$'; then
    AIMHOOMAN_FAST_MSG=
  fi
fi
if [ -n "$AIMHOOMAN_FAST_MSG" ]; then
  LC_ALL=C PATH="$AIMHOOMAN_PATH" grep -Eiq -- ${shq(MESSAGE_ANCHOR_ERE)} "$1" 2>/dev/null
  case $? in
    1) exit 0 ;;
  esac
fi
`
        : name === 'pre-commit'
            ? `AIMHOOMAN_HOOKS=$(PATH="$AIMHOOMAN_PATH" dirname "$0")
AIMHOOMAN_GUARDS_OK=1
for AIMHOOMAN_GUARD in ${guardList}; do
  [ -x "$AIMHOOMAN_HOOKS/$AIMHOOMAN_GUARD" ] && aimhooman_guard_ok "$AIMHOOMAN_HOOKS/$AIMHOOMAN_GUARD" "$AIMHOOMAN_GUARD" || { AIMHOOMAN_GUARDS_OK=; break; }
done
if [ -n "$AIMHOOMAN_GUARDS_OK" ] && [ -z "$AIMHOOMAN_RAN_CHAINED" ]; then
  AIMHOOMAN_MERGE_HEAD=$(PATH="$AIMHOOMAN_PATH" git rev-parse --git-path MERGE_HEAD 2>/dev/null) || AIMHOOMAN_MERGE_HEAD=
  if [ -n "$AIMHOOMAN_MERGE_HEAD" ] && [ ! -e "$AIMHOOMAN_MERGE_HEAD" ]; then
    GIT_NO_REPLACE_OBJECTS=1 GIT_OPTIONAL_LOCKS=0 PATH="$AIMHOOMAN_PATH" git diff --cached --quiet --no-ext-diff ${SHOW_SUBMODULES}
    case $? in
      0) exit 0 ;;
    esac
  fi
fi
`
            : name === 'pre-push'
                ? `AIMHOOMAN_PUSH_UPDATES=$(
  printf '%s\\n' "$AIMHOOMAN_REF_UPDATES" | PATH="$AIMHOOMAN_PATH" grep -v ' 00* [^ ]* [^ ]*$' || [ $? -eq 1 ]
) || exit $?
if [ -z "$AIMHOOMAN_PUSH_UPDATES" ]; then
  AIMHOOMAN_HOOKS=$(PATH="$AIMHOOMAN_PATH" dirname "$0")
  for AIMHOOMAN_GUARD in ${guardList}; do
    [ -x "$AIMHOOMAN_HOOKS/$AIMHOOMAN_GUARD" ] && aimhooman_guard_ok "$AIMHOOMAN_HOOKS/$AIMHOOMAN_GUARD" "$AIMHOOMAN_GUARD" || {
      echo "aimhooman: required Git guards changed while pre-push was running; $AIMHOOMAN_GUARD is unavailable. The operation was stopped; run 'aimhooman init' and retry." >&2
      exit 20
    }
  done
  if [ -n "$AIMHOOMAN_RAN_CHAINED" ]; then
    printf '' | run_aimhooman pushcheck || exit $?
  fi
  exit 0
fi
`
                : '';
    const captureTransaction = name === 'reference-transaction' || name === 'pre-push'
        ? `AIMHOOMAN_REF_UPDATES=$(
  while IFS= read -r AIMHOOMAN_REF_UPDATE || [ -n "$AIMHOOMAN_REF_UPDATE" ]; do
    printf '%s\\n' "$AIMHOOMAN_REF_UPDATE" || exit $?
  done
) || exit $?
`
        : '';
    // A hook written for sh (sh, dash or ash, also through env or busybox) or
    // with no #! line is sourced in a subshell, which keeps $0 at the hook path:
    // husky resolves sibling scripts from $(dirname "$0"), and a hook that
    // re-execs itself through "$0" reaches the dispatcher, not a loop. An -e on
    // its #! line is applied first. Any other interpreter (bash, python, node)
    // runs the file as a program: dash cannot parse bash, and a sourced bash
    // script would see BASH_SOURCE and $0 differ. Such a program sees the backup
    // path as $0, so pre-commit.com does not find a .legacy hook beside the
    // original. The first line is read with the `read` builtin.
    const feed = name === 'reference-transaction' || name === 'pre-push'
        ? `printf '%s\\n' "$AIMHOOMAN_REF_UPDATES" | `
        : '';
    const shShebangs = ['sh', 'dash', 'ash'].flatMap((shell) => [
        `'#!'*/${shell}`, `'#!'*/${shell}[[:space:]]*`, `'#!'*[[:space:]]${shell}`, `'#!'*[[:space:]]${shell}[[:space:]]*`,
    ]).join('|');
    const chainedInvocation = `  AIMHOOMAN_SHEBANG=
  IFS= read -r AIMHOOMAN_SHEBANG < "$CHAINED" 2>/dev/null || :
  case "$AIMHOOMAN_SHEBANG" in
    ${shShebangs}) AIMHOOMAN_SOURCE=1 ;;
    '#!'*) AIMHOOMAN_SOURCE= ;;
    *)
      case $( (PATH="$AIMHOOMAN_PATH" LC_ALL=C dd bs=4096 count=1 < "$CHAINED" 2>/dev/null || printf '\\000') | PATH="$AIMHOOMAN_PATH" LC_ALL=C tr -cd '\\000' | PATH="$AIMHOOMAN_PATH" wc -c) in
        *[1-9]*) AIMHOOMAN_SOURCE= ;;
        *0*) AIMHOOMAN_SOURCE=1 ;;
        *) AIMHOOMAN_SOURCE= ;;
      esac ;;
  esac
  if [ -z "$AIMHOOMAN_SOURCE" ]; then
    ${feed}"$CHAINED" "$@" || exit $?
  else
    case "$AIMHOOMAN_SHEBANG" in
      '#!'*[[:space:]]-*e*) ${feed}( set -e; . "$CHAINED" ) || exit $? ;;
      *) ${feed}( . "$CHAINED" ) || exit $? ;;
    esac
  fi`;
    const aimCommand = name === 'commit-msg'
        ? 'commitmsg "$1" --tree "$AIMHOOMAN_COMMIT_TREE"'
        : name === 'reference-transaction'
            ? 'refcheck "$1"'
            : cmd;
    const aimInvocation = name === 'reference-transaction'
        ? `printf '%s\\n' "$AIMHOOMAN_REF_UPDATES" | run_aimhooman ${aimCommand} || exit $?`
        : name === 'pre-push'
            ? `printf '%s\\n' "$AIMHOOMAN_PUSH_UPDATES" | run_aimhooman ${aimCommand} || exit $?`
            : `run_aimhooman ${aimCommand} || exit $?`;
    // committed/aborted fire only after refs are locked in, and refcheck can do
    // nothing but return 0 for them (see cmdRefcheck). Short-circuit in the shell
    // so an ordinary commit no longer pays a Node cold start for the committed
    // phase. preparing scans nothing either, and in prepared a transaction that
    // moves neither a branch nor HEAD to a commit (ORIG_HEAD, tags,
    // remote-tracking refs, the symbolic HEAD a branch switch writes) carries
    // nothing refcheck scans. Neither spawns at all, but only after proving the
    // guard is still there to skip. A hook manager that wipes or overwrites the
    // dispatchers during a branch-free operation (tag, fetch, stash) would
    // otherwise go unnoticed, because after a wipe no later hook exists to raise
    // the alarm. Full fingerprint verification keeps running on every branch
    // transaction via refcheck. A HEAD that names a ref outside refs/heads sends
    // every prepared phase to refcheck: a commit there moves only that ref. All
    // of this sits after the chained-hook call, so a chained hook still sees
    // every phase. The lines are split with IFS and a for loop, not read from a
    // here-document, which may need a temporary file the shell cannot always write.
    const phaseShortCircuit = name === 'reference-transaction'
        ? `case "$1" in committed|aborted) exit 0 ;; esac
AIMHOOMAN_SCAN=1
case "$1" in
  preparing) AIMHOOMAN_SCAN= ;;
  prepared)
    AIMHOOMAN_SCAN=
    AIMHOOMAN_IFS=$IFS
    IFS='
'
    set -f
    for AIMHOOMAN_REF_UPDATE in $AIMHOOMAN_REF_UPDATES; do
      case "$AIMHOOMAN_REF_UPDATE" in
        *" ref:"*" HEAD") ;;
        *refs/heads/*|*" HEAD") AIMHOOMAN_SCAN=1 ;;
      esac
    done
    set +f
    IFS=$AIMHOOMAN_IFS
    if [ -z "$AIMHOOMAN_SCAN" ]; then
      case $(PATH="$AIMHOOMAN_PATH" git symbolic-ref -q HEAD 2>/dev/null) in
        ''|refs/heads/*) ;;
        *) AIMHOOMAN_SCAN=1 ;;
      esac
    fi ;;
esac
if [ -z "$AIMHOOMAN_SCAN" ]; then
  AIMHOOMAN_HOOKS=$(PATH="$AIMHOOMAN_PATH" dirname "$0")
  for AIMHOOMAN_GUARD in ${guardList}; do
    [ -x "$AIMHOOMAN_HOOKS/$AIMHOOMAN_GUARD" ] && aimhooman_guard_ok "$AIMHOOMAN_HOOKS/$AIMHOOMAN_GUARD" "$AIMHOOMAN_GUARD" || {
      echo "aimhooman: final Git guards changed while reference-transaction was running; $AIMHOOMAN_GUARD is unavailable. The operation was stopped; run 'aimhooman init' and retry." >&2
      exit 20
    }
  done
  if [ -n "$AIMHOOMAN_RAN_CHAINED" ]; then
    printf '%s\\n' "$AIMHOOMAN_REF_UPDATES" | run_aimhooman refcheck "$1" || exit $?
  fi
  exit 0
fi
`
        : '';
    const strictTransactionSpecs = name === 'pre-push'
        ? `  AIMHOOMAN_IFS=$IFS
  IFS='
'
  set -f
  for AIMHOOMAN_LINE in $AIMHOOMAN_PUSH_UPDATES; do
    AIMHOOMAN_REST=\${AIMHOOMAN_LINE% * *}
    AIMHOOMAN_LOCAL_OID=\${AIMHOOMAN_REST##* }
    AIMHOOMAN_REMOTE_OID=\${AIMHOOMAN_LINE##* }
    for AIMHOOMAN_OID in "$AIMHOOMAN_LOCAL_OID" "$AIMHOOMAN_REMOTE_OID"; do
      case "$AIMHOOMAN_OID" in
        *[!0]*) aimhooman_policy_strict "$AIMHOOMAN_OID:.aimhooman.json" && { set +f; IFS=$AIMHOOMAN_IFS; return 0; } ;;
      esac
    done
  done
  set +f
  IFS=$AIMHOOMAN_IFS
`
        : name === 'reference-transaction'
            ? `  AIMHOOMAN_IFS=$IFS
  IFS='
'
  set -f
  for AIMHOOMAN_LINE in $AIMHOOMAN_REF_UPDATES; do
    AIMHOOMAN_OLD_OID=\${AIMHOOMAN_LINE%% *}
    AIMHOOMAN_REST=\${AIMHOOMAN_LINE#* }
    AIMHOOMAN_NEW_OID=\${AIMHOOMAN_REST%% *}
    AIMHOOMAN_REF=\${AIMHOOMAN_REST#* }
    for AIMHOOMAN_OID in "$AIMHOOMAN_OLD_OID" "$AIMHOOMAN_NEW_OID"; do
      case "$AIMHOOMAN_OID" in
        ref:*) ;;
        *[!0]*) aimhooman_policy_strict "$AIMHOOMAN_OID:.aimhooman.json" && { set +f; IFS=$AIMHOOMAN_IFS; return 0; } ;;
      esac
    done
    case "$AIMHOOMAN_OLD_OID" in
      ref:*) AIMHOOMAN_CHECK_REF=1 ;;
      ''|*[!0]*) AIMHOOMAN_CHECK_REF= ;;
      *) AIMHOOMAN_CHECK_REF=1 ;;
    esac
    if [ -n "$AIMHOOMAN_CHECK_REF" ]; then
      case "$AIMHOOMAN_NEW_OID" in
        ref:*) ;;
        *)
          if [ -n "$AIMHOOMAN_REF" ] && [ "$AIMHOOMAN_REF" != "$AIMHOOMAN_REST" ] && [ "$AIMHOOMAN_REF" != "HEAD" ]; then
            AIMHOOMAN_REF_OID=$(PATH="$AIMHOOMAN_PATH" GIT_NO_REPLACE_OBJECTS=1 MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*' git rev-parse --verify -q "$AIMHOOMAN_REF" 2>/dev/null) || AIMHOOMAN_REF_OID=
            if [ -n "$AIMHOOMAN_REF_OID" ]; then
              aimhooman_policy_strict "$AIMHOOMAN_REF_OID:.aimhooman.json" && { set +f; IFS=$AIMHOOMAN_IFS; return 0; }
            fi
          fi ;;
      esac
    fi
  done
  set +f
  IFS=$AIMHOOMAN_IFS
`
            : '';
    const template = `#!/bin/sh -p
${MARKER} (${name})
# aimhooman-hook-version: ${HOOK_FORMAT_VERSION}
# aimhooman-hook-fingerprint: ${FINGERPRINT_PLACEHOLDER}
# aimhooman-cli-base64url: ${cliMetadata}
# aimhooman-node-base64url: ${nodeMetadata}
# aimhooman-path-base64url: ${pathMetadata}
# Managed by aimhooman. Remove with: aimhooman uninstall
AIMHOOMAN_CLI=${shq(resolvedCliPath)}
AIMHOOMAN_NODE=${shq(nodePath)}
AIMHOOMAN_PATH=${shq(shellPathValue)}
AIMHOOMAN_COMPILE_CACHE=${shq(compileCacheDir)}
${captureTree}${captureTransaction}${guardHelper}aimhooman_policy_strict() {
  AIMHOOMAN_TOOL_PATH="$AIMHOOMAN_PATH\${PATH:+:\$PATH}"
  AIMHOOMAN_POLICY=$(PATH="$AIMHOOMAN_TOOL_PATH" GIT_NO_REPLACE_OBJECTS=1 MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*' git show "$1" 2>/dev/null) || return 1
  printf '%s\\n' "$AIMHOOMAN_POLICY" | PATH="$AIMHOOMAN_TOOL_PATH" grep -Eq '"profile"[[:space:]]*:[[:space:]]*"strict"' && return 0
  printf '%s\\n' "$AIMHOOMAN_POLICY" | PATH="$AIMHOOMAN_TOOL_PATH" grep -Eq '"profile"[[:space:]]*:[[:space:]]*"(clean|compliance)"' || return 0
  return 1
}
aimhooman_strict() {
  AIMHOOMAN_TOOL_PATH="$AIMHOOMAN_PATH\${PATH:+:\$PATH}"
  if [ "$(PATH="$AIMHOOMAN_TOOL_PATH" git rev-parse --is-bare-repository 2>/dev/null)" = "true" ]; then
    AIMHOOMAN_ABS_GIT=$(PATH="$AIMHOOMAN_TOOL_PATH" git rev-parse --absolute-git-dir 2>/dev/null) || return 1
    [ "$(PATH="$AIMHOOMAN_TOOL_PATH" basename "$AIMHOOMAN_ABS_GIT" 2>/dev/null)" = ".git" ] || return 1
  fi
  AIMHOOMAN_COMMON_DIR=$(PATH="$AIMHOOMAN_TOOL_PATH" git rev-parse --git-common-dir 2>/dev/null) || return 1
  if [ -e "$AIMHOOMAN_COMMON_DIR/aimhooman/config.json" ] || [ -L "$AIMHOOMAN_COMMON_DIR/aimhooman/config.json" ]; then
    PATH="$AIMHOOMAN_TOOL_PATH" grep -Eq '"profile"[[:space:]]*:[[:space:]]*"strict"' "$AIMHOOMAN_COMMON_DIR/aimhooman/config.json" 2>/dev/null && return 0
    PATH="$AIMHOOMAN_TOOL_PATH" grep -Eq '"profile"[[:space:]]*:[[:space:]]*"(clean|compliance)"' "$AIMHOOMAN_COMMON_DIR/aimhooman/config.json" 2>/dev/null || return 0
  fi
  if [ -n "\${AIMHOOMAN_COMMIT_TREE:-}" ]; then
    aimhooman_policy_strict "\$AIMHOOMAN_COMMIT_TREE:.aimhooman.json" && return 0
  fi
  for AIMHOOMAN_SPEC in ":.aimhooman.json" "HEAD:.aimhooman.json"; do
    aimhooman_policy_strict "$AIMHOOMAN_SPEC" && return 0
  done
  AIMHOOMAN_MERGE_HEAD=$(PATH="$AIMHOOMAN_TOOL_PATH" git rev-parse --git-path MERGE_HEAD 2>/dev/null) || AIMHOOMAN_MERGE_HEAD=
  if [ -n "$AIMHOOMAN_MERGE_HEAD" ] && [ -f "$AIMHOOMAN_MERGE_HEAD" ]; then
    AIMHOOMAN_CR=$(printf '\\r')
    while IFS= read -r AIMHOOMAN_MH || [ -n "$AIMHOOMAN_MH" ]; do
      AIMHOOMAN_MH=\${AIMHOOMAN_MH%"$AIMHOOMAN_CR"}
      case "$AIMHOOMAN_MH" in
        ''|*[!0-9a-fA-F]*) continue ;;
      esac
      aimhooman_policy_strict "$AIMHOOMAN_MH:.aimhooman.json" && return 0
    done < "$AIMHOOMAN_MERGE_HEAD"
  fi
${strictTransactionSpecs}  return 1
}
run_aimhooman() {
  if [ ! -f "$AIMHOOMAN_CLI" ]; then
    # A cleaned npx cache or a switched Node version moves the CLI without anyone
    # meaning to disable the guard, so clean and compliance warn and go on. Strict
    # cancels instead of trusting, as it does for a missing interpreter below.
    if aimhooman_strict; then
      echo "aimhooman: the aimhooman CLI is missing; the operation was stopped under the strict profile. Reinstall aimhooman and run 'aimhooman init', or remove the managed hooks." >&2
      return 20
    fi
    echo "aimhooman: guard unavailable (aimhooman CLI is missing); allowing this operation without protection. Reinstall aimhooman or remove the managed hooks." >&2
    return 0
  fi
  if [ ! -f "$AIMHOOMAN_NODE" ]; then
    # Both remedies below are Node programs, so on clean and compliance stopping is
    # only fair when a Node exists to run them with. Without one the CLI file is
    # inert: 'init' and 'uninstall' cannot run, and refusing would leave a clean
    # repository unusable except by deleting hooks by hand. Under strict, always
    # fail closed regardless of PATH.
    if command -v node >/dev/null 2>&1; then
      echo "aimhooman: the pinned Node interpreter is missing (\$AIMHOOMAN_NODE); the operation was stopped. Run 'aimhooman init' to re-pin it, or 'aimhooman uninstall' to remove the guard." >&2
      return 20
    fi
    if aimhooman_strict; then
      echo "aimhooman: the pinned Node interpreter is missing (\$AIMHOOMAN_NODE); the operation was stopped under the strict profile. Install Node and run 'aimhooman init' to re-pin it, or remove the managed hooks." >&2
      return 20
    fi
    echo "aimhooman: guard unavailable (no Node interpreter found); allowing this operation without protection. Install Node and run 'aimhooman init' to restore the guard." >&2
    return 0
  fi
  (
    unset NODE_OPTIONS NODE_PATH NODE_REPL_EXTERNAL_MODULE NODE_EXTRA_CA_CERTS
    unset NODE_CHANNEL_FD NODE_CHANNEL_SERIALIZATION_MODE NODE_V8_COVERAGE NODE_DEBUG
    unset LD_PRELOAD LD_LIBRARY_PATH DYLD_INSERT_LIBRARIES DYLD_LIBRARY_PATH
    unset DYLD_FRAMEWORK_PATH DYLD_FALLBACK_LIBRARY_PATH DYLD_FALLBACK_FRAMEWORK_PATH
    unset BASH_ENV ENV CDPATH
    PATH=$AIMHOOMAN_PATH
    AIMHOOMAN_ACTIVE_HOOK=${shq(name)}
    # A V8 compile cache shared by every hook spawn of this installation shaves
    # the module parse/compile cost off each Node start. Node creates the
    # directory when it can and silently disables the cache when it cannot, so
    # an unwritable state directory degrades to the old cold start, never to a
    # hook failure.
    NODE_COMPILE_CACHE=$AIMHOOMAN_COMPILE_CACHE
    export PATH
    export AIMHOOMAN_ACTIVE_HOOK
    export NODE_COMPILE_CACHE
    "$AIMHOOMAN_NODE" "$AIMHOOMAN_CLI" "$@"
    AIMHOOMAN_STATUS=$?
    # The CLI ends with a status below 126. From there on the interpreter was not started or a
    # signal ended it, and what it printed names no remedy. 130 is an interrupt from the keyboard.
    if [ "$AIMHOOMAN_STATUS" -ge 126 ] && [ "$AIMHOOMAN_STATUS" -ne 130 ]; then
      echo "aimhooman: the pinned Node interpreter did not finish (\$AIMHOOMAN_NODE, status $AIMHOOMAN_STATUS); the operation was stopped. If it no longer starts, run 'aimhooman init' with a working Node to re-pin it." >&2
    fi
    exit "$AIMHOOMAN_STATUS"
  )
}
CHAINED=${shq(chainedPath)}
if [ -L "$CHAINED" ]; then
  echo "aimhooman: chained hook is a symlink; run 'aimhooman init' after restoring the original hook" >&2
  exit 126
fi
{
AIMHOOMAN_RAN_CHAINED=
if [ -x "$CHAINED" ]; then
  AIMHOOMAN_RAN_CHAINED=1
${chainedInvocation}
fi
${phaseShortCircuit}${preAimFilter}${aimInvocation}
}
`;
    const fingerprint = hookFingerprint(template);
    return template.replace(FINGERPRINT_PLACEHOLDER, fingerprint);
}

function inspectHook(content, expectedName) {
    const text = String(content);
    const header = new RegExp(
        `^#!\\/bin\\/sh(?: -p)?\\n${escapeRegExp(MARKER)} \\(${escapeRegExp(expectedName)}\\)\\n` +
        `# aimhooman-hook-version: (\\d+)\\n` +
        '# aimhooman-hook-fingerprint: ([a-f0-9]{64})\\n' +
        '# aimhooman-cli-base64url: ([A-Za-z0-9_-]*)\\n' +
        '(?:# aimhooman-node-base64url: ([A-Za-z0-9_-]*)\\n)?' +
        '(?:# aimhooman-path-base64url: ([A-Za-z0-9_-]*)\\n)?'
    );
    const match = text.match(header);
    if (!match) return { valid: false, reason: 'managed header is missing or malformed' };
    const version = Number(match[1]);
    const fingerprint = match[2];
    const normalized = text.replace(
        `# aimhooman-hook-fingerprint: ${fingerprint}`,
        `# aimhooman-hook-fingerprint: ${FINGERPRINT_PLACEHOLDER}`
    );
    if (hookFingerprint(normalized) !== fingerprint) {
        return { valid: false, reason: 'managed hook fingerprint does not match' };
    }
    if (version !== HOOK_FORMAT_VERSION) {
        return {
            valid: false,
            version,
            fingerprint,
            reason: `unsupported managed hook version ${match[1]}`,
        };
    }
    const cliPath = decodeMetadata(match[3]);
    const nodePath = decodeMetadata(match[4]);
    const pathValue = decodeMetadata(match[5]);
    if (cliPath === null || nodePath === null || pathValue === null) {
        return { valid: false, reason: 'managed CLI metadata is invalid' };
    }
    const nativePathAssignment = `AIMHOOMAN_PATH=${shq(pathValue)}\n`;
    const shellPathAssignment = `AIMHOOMAN_PATH=${shq(hookPathForShell(pathValue))}\n`;
    const shellPathCompatible = text.includes(shellPathAssignment);
    if (
        !isAbsolute(cliPath)
        || !isAbsolute(nodePath)
        || !text.includes(`AIMHOOMAN_CLI=${shq(cliPath)}\n`)
        || !text.includes(`AIMHOOMAN_NODE=${shq(nodePath)}\n`)
        || (!shellPathCompatible && !text.includes(nativePathAssignment))
    ) {
        return { valid: false, reason: 'managed CLI metadata does not match the dispatcher' };
    }
    return {
        valid: true,
        owned: true,
        version,
        fingerprint,
        cliPath,
        nodePath,
        pathValue,
        shellPathCompatible,
    };
}

// Git executes hooks with a POSIX shell even on Windows. Keep the native PATH
// in authenticated metadata for diagnostics, but render drive and UNC entries
// in the form Git for Windows' shell accepts. MSYS converts the exported value
// back to a native PATH when the dispatcher starts the embedded Node binary.
export function hookPathForShell(pathValue, platform = process.platform) {
    const value = String(pathValue || '');
    if (platform !== 'win32') return value;
    return value.split(';').filter(Boolean).map((directory) => {
        const normalized = directory.replace(/\\/g, '/');
        const extendedUnc = normalized.match(/^\/\/\?\/UNC\/(.+)$/i);
        if (extendedUnc) return `//${extendedUnc[1]}`;
        const drive = normalized.match(/^(?:\/\/\?\/)?([A-Za-z]):(?:\/(.*))?$/);
        if (drive) {
            return `/${drive[1].toLowerCase()}${drive[2] === undefined ? '' : `/${drive[2]}`}`;
        }
        return normalized.startsWith('/') ? normalized : '';
    }).filter(Boolean).join(':');
}

function hookFingerprint(content) {
    return createHash('sha256').update(content, 'utf8').digest('hex');
}

function ownedHook(content, name) {
    const inspected = inspectHook(content, name);
    return inspected.valid || legacyHook(content, name);
}

// ownedByRepo decides whether this repository may rewrite or remove a dispatcher.
// Inside our own .git the fingerprint settles it: we wrote the file, and no
// second repository can own anything there. The baked chained path only earns a
// vote where the hooks directory can genuinely be shared — two repositories may
// point core.hooksPath at one directory, and then it is the only way to tell the
// installs apart. Comparing paths everywhere means a renamed repository stops
// recognising the guard it installed itself, with no way to re-pin or remove it.
function ownedByRepo(repo, dir, content, name, chainedPath) {
    if (!ownedHook(content, name)) return false;
    if (insideGitDir(repo, dir)) return true;
    // Match the encoded assignment rather than a decoded value: the ^CHAINED=(.*)$
    // that assignmentValue uses stops at a newline or carriage return, and JS
    // excludes both from `.`, so a repository path containing either made a
    // dispatcher written seconds earlier fail to recognise itself. Anchoring on
    // the first assignment keeps this the same byte-exact check it has always
    // been — the fingerprint is a plain checksum anyone can recompute, so this
    // comparison is what actually establishes who wrote the file.
    return namesChained(content, chainedPath);
}

function namesChained(content, chainedPath) {
    const chained = `\nCHAINED=${shq(chainedPath)}\n`;
    const first = content.indexOf('\nCHAINED=');
    return first !== -1 && content.startsWith(chained, first);
}

function decodeMetadata(value) {
    if (typeof value !== 'string') return null;
    const decoded = Buffer.from(value, 'base64url').toString('utf8');
    return Buffer.from(decoded, 'utf8').toString('base64url') === value ? decoded : null;
}

// Recognize only the exact pre-fingerprint dispatcher so an existing install
// can be upgraded without treating an arbitrary copied marker as ownership.
function legacyHook(content, name) {
    if (!Object.hasOwn(LEGACY_MANAGED, name)) return false;
    const cli = assignmentValue(content, 'AIMHOOMAN_CLI');
    const chained = assignmentValue(content, 'CHAINED');
    if (cli === null || chained === null) return false;
    return content === legacyHookScript(name, LEGACY_MANAGED[name], cli, chained);
}

function assignmentValue(content, key) {
    const match = String(content).match(new RegExp(`^${key}=(.*)$`, 'm'));
    if (!match || !match[1].startsWith("'") || !match[1].endsWith("'")) return null;
    return match[1].slice(1, -1).split("'\\''").join("'");
}

function legacyHookScript(name, cmd, cliPath, chainedPath) {
    return `#!/bin/sh
${MARKER} (${name})
# Managed by aimhooman. Remove with: aimhooman uninstall
AIMHOOMAN_CLI=${shq(cliPath)}
run_aimhooman() {
  if [ -f "$AIMHOOMAN_CLI" ] && command -v node >/dev/null 2>&1; then
    node "$AIMHOOMAN_CLI" "$@"
  elif command -v aimhooman >/dev/null 2>&1; then
    aimhooman "$@"
  else
    echo "aimhooman: not found; skipping guard (npm i -g @rmyndharis/aimhooman)" >&2
    return 0
  fi
}
run_aimhooman ${cmd} || exit $?
CHAINED=${shq(chainedPath)}
if [ -x "$CHAINED" ]; then
  "$CHAINED" "$@" || exit $?
fi
`;
}

function regularReadableFile(path) {
    try {
        if (!statSync(path).isFile()) return false;
        accessSync(path, constants.R_OK);
        return true;
    } catch {
        return false;
    }
}

function regularExecutableFile(path) {
    try {
        if (!statSync(path).isFile()) return false;
        accessSync(path, process.platform === 'win32' ? constants.F_OK : constants.X_OK);
        return true;
    } catch {
        return false;
    }
}

export function pathCommandReachable(
    command,
    pathValue = process.env.PATH,
    platform = process.platform,
) {
    // Node launches Git without a command shell. Windows batch files listed in
    // PATHEXT are therefore not valid substitutes for git.exe, even though a
    // shell lookup would find them.
    const extensions = platform === 'win32' ? ['.exe'] : [''];
    const pathDelimiter = platform === 'win32' ? ';' : delimiter;
    for (const directory of String(pathValue || '').split(pathDelimiter).filter(Boolean)) {
        for (const extension of extensions) {
            const candidate = join(directory, command + extension);
            try {
                if (!statSync(candidate, { throwIfNoEntry: false })?.isFile()) continue;
                accessSync(candidate, platform === 'win32' ? constants.F_OK : constants.X_OK);
                return true;
            } catch {
                /* keep looking */
            }
        }
    }
    return false;
}

export function hookFileExecutable(stat, platform = process.platform) {
    if (!stat?.isFile?.()) return false;
    // Bit-mask approximation (any exec bit set). This diverges from git's
    // euid-aware access(X_OK) only for group/world-only exec modes (e.g. 0o770
    // set by a sharing tool) in shared-ownership repos — out of scope for this
    // tool, which writes 0o755 hooks for individual developers. git enforces the
    // real exec check at hook time; this is a diagnostic only. regularExecutableFile
    // uses accessSync(X_OK) where a live path is available.
    return platform === 'win32' || Boolean(stat.mode & 0o111);
}

function escapeRegExp(value) {
    return String(value).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function shq(s) {
    return "'" + String(s).replace(/'/g, `'\\''`) + "'";
}
