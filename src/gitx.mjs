import { execFileSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import {
    closeSync, fstatSync, mkdtempSync, openSync, readdirSync, readFileSync, readSync, realpathSync, rmSync,
    statSync, unlinkSync, writeFileSync, writeSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { isAbsolute, join, resolve } from 'node:path';
import { transient } from './atomic-write.mjs';
import { gitEnvironment, childLimit } from './git-environment.mjs';

export class GitRevisionError extends Error {
    constructor(revision, detail, cause) {
        super(`Git revision "${revision}": ${detail}`);
        this.name = 'GitRevisionError';
        this.revision = revision;
        if (cause) this.cause = cause;
    }
}

export class GitTargetReadError extends Error {
    constructor(target, path, detail, cause) {
        super(`Git target "${target}" path "${path}": ${detail}`);
        this.name = 'GitTargetReadError';
        this.target = target;
        this.path = path;
        if (cause) this.cause = cause;
    }
}

// What a pipe to a child surely takes before the child has read any of it: 8 KiB on macOS.
const PIPE_ROOM = 8 * 1024;

// An input as a file open at its start, or undefined where one cannot be had. The file loses
// its name before the input is in it: a check that the hook's deadline cuts off runs no
// finally block, and would leave it. Windows keeps the pipe: the stall was measured on macOS,
// and a file there may not be removable while it is open.
function inputFile(bytes) {
    if (process.platform === 'win32') return undefined;
    const path = join(tmpdir(), `aimhooman-input-${randomUUID()}`);
    let file;
    transient.set(path);
    try {
        file = openSync(path, 'wx+', 0o600);
        unlinkSync(path);
        // Each write names its place, which leaves the start of the file to its reader.
        for (let at = 0; at < bytes.length;) at += writeSync(file, bytes, at, bytes.length - at, at);
        return file;
    } catch {
        if (file !== undefined) closeSync(file);
        return undefined;
    } finally {
        transient.delete(path);
    }
}

// gitBuf is the shared plumbing spawn; history-scan and scan-session build
// their wrappers on it. maxBuffer is a parameter because history scans
// legitimately stream larger outputs than the 64 MiB staged-view default.
export function gitBuf(args, cwd, input, maxBuffer = 64 * 1024 * 1024) {
    const run = (stdin, given) => execFileSync('git', args, {
        cwd,
        env: gitEnvironment(),
        encoding: 'buffer',
        maxBuffer,
        ...childLimit(),
        // Capture stderr into the thrown error (pipe) instead of letting git's
        // raw stderr leak to the user's terminal alongside aimhooman's own
        // diagnostics — without an explicit stdio, execFileSync echoes the
        // child's stderr before it checks the exit status, so git's raw output
        // reaches the terminal even on success. stdin is ignored unless input
        // is supplied.
        stdio: [stdin, 'pipe', 'pipe'],
        ...given,
    });
    if (input === undefined) return run('ignore');
    // A text as its bytes: beside encoding 'buffer' the pipe takes none.
    const bytes = typeof input === 'string' ? Buffer.from(input) : input;
    // A longer input is written while Git reads it, and on macOS that write now and then does
    // not end before the time of the call is over, as it did not for unstagePaths. A file has
    // no room to run out of.
    const file = bytes.length > PIPE_ROOM ? inputFile(bytes) : undefined;
    if (file === undefined) return run('pipe', { input: bytes });
    try {
        return run(file);
    } finally {
        closeSync(file);
    }
}

function gitStr(args, cwd) {
    return gitBuf(args, cwd).toString('utf8').trim();
}

// Whether the installed Git ships this command, or null when it cannot be asked.
let shipped = null;
export function gitShips(name) {
    try {
        shipped ??= gitStr(['--list-cmds=main']).split('\n');
        return shipped.includes(name);
    } catch {
        return null;
    }
}

function nulStrings(buf) {
    return buf.toString('utf8').split('\0').filter(Boolean);
}

const FULL_OID = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/i;

// Objects never change, so what a full object ID names and what a path holds in a
// commit stay true for as long as a repository handle lives. A scan of many commits
// asks the same questions again for every parent and for HEAD; a branch name or a
// symbolic ref can move and is never kept here.
const remembered = new WeakMap();
export function memoFor(repo, kind) {
    let kinds = remembered.get(repo);
    if (!kinds) {
        kinds = new Map();
        remembered.set(repo, kinds);
    }
    if (!kinds.has(kind)) kinds.set(kind, new Map());
    return kinds.get(kind);
}

function assertRevision(revision, label) {
    if (typeof revision !== 'string' || !revision || revision.startsWith('-')) {
        throw new TypeError(`${label} must be a non-empty Git revision`);
    }
}

function assertOid(oid) {
    if (typeof oid !== 'string' || !/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/i.test(oid)) {
        throw new TypeError('oid must be a full Git object ID');
    }
}

function typeForMode(mode) {
    if (mode === '160000') return 'commit';
    if (mode === '040000') return 'tree';
    return 'blob';
}

export function objectMetadata(repo, oids, { maxBuffer, strict = true } = {}) {
    const unique = [...new Set(oids.filter(Boolean))];
    if (!unique.length) return new Map();
    const output = gitBuf(
        ['cat-file', '--batch-check=%(objectname) %(objecttype) %(objectsize)'],
        repo.root,
        Buffer.from(unique.join('\n') + '\n'),
        maxBuffer,
    ).toString('utf8').trimEnd().split('\n');
    const metadata = new Map();

    for (let i = 0; i < unique.length; i++) {
        const fields = (output[i] || '').split(' ');
        if (fields[1] === 'missing') {
            metadata.set(unique[i], { type: null, size: null });
        } else if (fields.length === 3 && /^\d+$/.test(fields[2])) {
            metadata.set(unique[i], { type: fields[1], size: Number(fields[2]) });
        } else if (strict) {
            throw new Error('unexpected output from git cat-file --batch-check');
        }
    }
    return metadata;
}

function enrichEntries(repo, entries) {
    const metadata = objectMetadata(
        repo,
        entries.filter((entry) => entry.mode !== '160000').map((entry) => entry.oid),
    );
    // Gitlinks (mode 160000) pin a commit of another repository. Enrich them
    // from the local object store when the pin happens to be there, but never
    // let the read fail the scan: in a partial clone asking cat-file about a
    // pin that is not local triggers a promisor fetch that aborts the whole
    // batch ("not our ref"), surfacing as an EPIPE. A failed read leaves the
    // mode-derived type in place with no size.
    try {
        const gitlinks = objectMetadata(
            repo,
            entries.filter((entry) => entry.mode === '160000').map((entry) => entry.oid),
        );
        for (const [oid, object] of gitlinks) metadata.set(oid, object);
    } catch { /* best effort — see above */ }
    return entries.map((entry) => {
        const object = metadata.get(entry.oid) || { type: null, size: null };
        return {
            ...entry,
            type: object.type || entry.type || typeForMode(entry.mode),
            size: object.size,
        };
    });
}

// parseRawDiff decodes the NUL-delimited records of `git diff --raw -z`.
// diff-tree emits the same grammar, so history-scan shares this parser;
// `source` names the producing subcommand so each error message keeps
// identifying the git invocation that actually ran.
export function parseRawDiff(buffer, source) {
    const fields = nulStrings(buffer);
    const entries = [];

    for (let i = 0; i < fields.length;) {
        const header = fields[i++];
        const match = /^:(\d+) (\d+) ([0-9a-f]+) ([0-9a-f]+) ([ACMRTD])(\d*)$/.exec(header);
        if (!match || i >= fields.length) {
            throw new Error(`unexpected output from git ${source}`);
        }
        const sourcePath = fields[i++];
        let path = sourcePath;
        if (match[5] === 'R' || match[5] === 'C') {
            if (i >= fields.length) throw new Error(`unexpected rename output from git ${source}`);
            path = fields[i++];
        }
        const deleted = match[5] === 'D';
        const modeOnly = match[5] === 'M' && match[3] === match[4];
        entries.push({
            path,
            ...(path === sourcePath ? {} : { sourcePath }),
            oid: deleted ? null : match[4],
            mode: deleted ? null : match[2],
            type: deleted ? 'deleted' : typeForMode(match[2]),
            status: match[5],
            ...(modeOnly ? { modeOnly: true } : {}),
        });
    }

    return entries;
}

// diff.ignoreSubmodules, or ignore = all in .gitmodules, leaves submodules out of every diff,
// and the worktree of an agent added by accident is one.
export const SHOW_SUBMODULES = '--ignore-submodules=none';

function diffEntries(repo, args, renameThreshold = null) {
    const entries = parseRawDiff(gitBuf([
        'diff', '--raw', '--no-abbrev', SHOW_SUBMODULES,
        renameThreshold === null ? '--find-renames' : `--find-renames=${renameThreshold}`,
        '-z', '--diff-filter=ACMRTD', ...args, '--',
    ], repo.root), 'diff --raw');
    return enrichEntries(repo, entries);
}

// physicalDir is the spelling Git itself works in: it resolves symlinks and
// lengthens Windows 8.3 names before printing --show-toplevel, so a relative
// --git-common-dir has to be anchored on the physical directory rather than on
// the caller's spelling of it. Falling back to resolve() keeps a directory we
// cannot stat behaving exactly as it did before.
function physicalDir(dir) {
    try {
        return realpathSync.native(dir);
    } catch {
        return resolve(dir);
    }
}

// openRepo resolves the repository containing cwd. Throws if not a repo.
export function isDirectory(path) {
    try {
        return statSync(path).isDirectory();
    } catch {
        return false;
    }
}

export function openRepo(cwd = process.cwd()) {
    // Node reports a working directory that is not there as a Git that is not installed.
    if (!isDirectory(cwd)) throw new Error(`there is no directory ${cwd} yet; make it first, on a line of its own`);
    // One rev-parse invocation, not three: this runs inside every Git hook
    // spawn, and each git subprocess costs ~13ms of the commit-time budget.
    // The flags print in request order, one value per line.
    const lines = gitStr(
        ['rev-parse', '--show-toplevel', '--absolute-git-dir', '--git-common-dir'],
        cwd,
    ).split('\n');
    if (lines.length !== 3) {
        // A newline inside the repository path breaks the multi-flag output
        // into extra lines; one flag per call is immune to that.
        const root = gitStr(['rev-parse', '--show-toplevel'], cwd);
        const gitDir = gitStr(['rev-parse', '--absolute-git-dir'], root);
        let commonDir = gitStr(['rev-parse', '--git-common-dir'], root);
        if (!isAbsolute(commonDir)) commonDir = join(root, commonDir);
        return {
            root,
            gitDir,
            commonDir,
            stateDir: join(commonDir, 'aimhooman'),
            excludeFile: join(commonDir, 'info', 'exclude'),
        };
    }
    const [root, gitDir, commonRaw] = lines;
    // Only --git-common-dir comes back relative, and it is relative to the cwd
    // the command ran in, never to the toplevel. Anchor the plain-'.git' case
    // (a main worktree from any cwd spelling) on git's own canonical root —
    // the same spelling the three-call version produced — instead of
    // realpath'ing through the cwd: git lengthens 8.3 names on Windows and
    // resolves symlinked cwds on macOS, and matching it keeps one spelling
    // per repository. Anything else (a subdir's ../.git, an uncommon layout)
    // resolves against the invoking cwd, which is the same directory.
    let commonDir;
    if (isAbsolute(commonRaw)) {
        commonDir = commonRaw;
    } else if (commonRaw === '.git') {
        commonDir = join(root, commonRaw);
    } else {
        commonDir = resolve(physicalDir(cwd), commonRaw);
    }
    return {
        root,
        gitDir,
        commonDir,
        // Shared by linked worktrees, which is why it hangs off commonDir rather
        // than gitDir. Every released version has written here.
        stateDir: join(commonDir, 'aimhooman'),
        excludeFile: join(commonDir, 'info', 'exclude'),
    };
}

// stagedEntries snapshots index changes, including deletion metadata. Rename
// and copy entries use the destination path; object IDs keep blob reads stable.
export function stagedEntries(repo) {
    return diffEntries(repo, ['--cached']);
}

// stagedPaths is the path-only view of staged index changes. It reads names
// directly (git diff --name-only) so it neither spends a cat-file --batch-check
// round-trip nor throws on an object git cannot resolve — path rules only need
// the path. Rename/copy entries report their destination, matching stagedEntries.
export function stagedPaths(repo) {
    return nulStrings(gitBuf([
        'diff', '--cached', '--name-only', SHOW_SUBMODULES, '--find-renames', '-z', '--diff-filter=ACMRTD', '--',
    ], repo.root));
}

// mergeHeads lists the commits a merge in progress is bringing in (MERGE_HEAD
// holds one per line, several for an octopus). None when no merge is under way.
export function mergeHeads(repo) {
    try {
        return readFileSync(join(repo.gitDir, 'MERGE_HEAD'), 'utf8').split(/\s+/)
            .filter((oid) => /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/i.test(oid));
    } catch {
        return [];
    }
}

// stagedPathsDifferingFrom lists the paths whose staged state is not what the
// commit holds: a path left out has the commit's version in the index, or is
// absent from both. Renames are not paired: the old and the new path are each listed.
export function stagedPathsDifferingFrom(repo, commit) {
    assertOid(commit);
    return nulStrings(gitBuf(['diff', '--cached', '--name-only', SHOW_SUBMODULES, '--no-renames', '-z', commit, '--'], repo.root));
}

// stagedEntriesAgainst snapshots the staged index diff against a specific commit
// (such as a MERGE_HEAD parent), enriched with blob metadata.
export function stagedEntriesAgainst(repo, commit) {
    assertOid(commit);
    return diffEntries(repo, ['--cached', commit]);
}

// ignoredByPatterns lists untracked, ignored paths under the given pathspecs.
// Passing pathspecs keeps git's directory pruning effective: a bare
// `ls-files --others --ignored` walks the whole worktree and costs ~150ms on
// a large one, while anchored pathspecs answer in ~15ms.
export function ignoredByPatterns(repo, pathspecs) {
    if (!pathspecs.length) return [];
    return nulStrings(gitBuf([
        'ls-files', '--others', '--ignored', '--exclude-standard', '-z', '--', ...pathspecs,
    ], repo.root));
}

// stagedTreeSha writes the index to a tree object and returns its SHA, the same
// value `git write-tree` produces in the commit-msg dispatcher. Used by the
// pre-commit/commit-msg marker dedup: pre-commit records this sha when it
// scans clean, and commit-msg skips its duplicate tree scan when the sha still
// matches. The index is unchanged between the two hooks in a normal commit, so
// the sha is stable; any staging mutation invalidates it automatically.
export function stagedTreeSha(repo) {
    return gitStr(['write-tree'], repo.root);
}

// Unmerged index entries have only stages 1-3 and are omitted by the ordinary
// cached diff. Expose their paths so callers cannot mistake a conflicted index
// for a complete, clean staged snapshot.
export function unmergedPaths(repo) {
    const paths = new Set();
    for (const record of nulStrings(gitBuf(['ls-files', '--unmerged', '-z'], repo.root))) {
        const tab = record.indexOf('\t');
        const metadata = tab < 0 ? '' : record.slice(0, tab);
        const path = tab < 0 ? '' : record.slice(tab + 1);
        if (!/^\d+ [0-9a-f]+ [1-3]$/.test(metadata) || !path) {
            throw new Error('unexpected unmerged index entry');
        }
        paths.add(path);
    }
    return [...paths];
}

// stagedRenameSources identifies low-similarity rename sources for selected
// destinations. Git does not record a rename in the index, so this conservative
// second pass prevents clean-mode repair from leaving only the deletion staged.
export function stagedRenameSources(repo, destinations) {
    const selected = new Set(destinations);
    if (!selected.size) return [];
    const entries = diffEntries(repo, ['--cached'], '1%');
    const sources = new Set(entries
        .filter((entry) => entry.status === 'R' && selected.has(entry.path) && entry.sourcePath)
        .map((entry) => entry.sourcePath));

    // Git stores no rename relation in the index. A zero-similarity rename is
    // indistinguishable from one staged add plus one or more staged deletes, so
    // there is no exact source to recover. When a blocked destination remains an
    // add even at the lowest similarity threshold, conservatively restore every
    // staged deletion. This may unstage an unrelated deletion, but it never lets
    // automatic repair silently commit half of a possible rename. That threshold
    // carries a % sign because git reads a bare 1 as the fraction 0.1, so -M1
    // asks for 10% and leaves a 3%-similar rename here as an add plus a delete.
    if (entries.some((entry) => entry.status === 'A' && selected.has(entry.path))) {
        for (const entry of entries) {
            if (entry.status === 'D') sources.add(entry.path);
        }
    }
    return [...sources];
}

// readStagedPath distinguishes an absent index path from an unreadable index or
// object. The returned object ID pins the bytes used by policy resolution.
export function readStagedPath(repo, path) {
    assertGitPath(path);
    const target = 'staged';
    let records;
    try {
        // The --literal-pathspecs flag rather than :(top,literal) magic: magic
        // parsing is disabled by GIT_LITERAL_PATHSPECS in the environment, which
        // would leave the pathspec a literal filename no repository contains, so
        // git matched nothing and the read reported the policy absent. cwd is
        // already repo.root, which is what the top magic was for.
        records = nulStrings(gitBuf([
            '--literal-pathspecs', 'ls-files', '--stage', '-z', '--', path,
        ], repo.root));
    } catch (error) {
        throw new GitTargetReadError(target, path, gitErrorDetail(error), error);
    }
    if (!records.length) return missingPath(target, path);

    let selected = null;
    let unmerged = false;
    for (const record of records) {
        const tab = record.indexOf('\t');
        const match = /^(\d+) ([0-9a-f]+) ([0-3])$/.exec(record.slice(0, tab));
        if (tab < 0 || !match || record.slice(tab + 1) !== path) {
            throw new GitTargetReadError(target, path, 'unexpected index entry');
        }
        if (match[3] === '0') selected = { mode: match[1], oid: match[2] };
        else unmerged = true;
    }
    if (unmerged || !selected) {
        throw new GitTargetReadError(target, path, 'path has unmerged index stages');
    }
    return presentPath(repo, target, path, selected);
}

// readCommitPath resolves revision to a commit first. Only a missing path is a
// normal fallback; an invalid revision or an object read error is reported.
export function readCommitPath(repo, revision, path) {
    assertGitPath(path);
    const commits = memoFor(repo, 'commits');
    let oid = commits.get(revision);
    if (!oid) {
        try {
            assertRevision(revision, 'revision');
            oid = gitBuf([
                'rev-parse', '--verify', '--quiet', '--end-of-options', `${revision}^{commit}`,
            ], repo.root).toString('utf8').trim();
        } catch (error) {
            if (error instanceof TypeError || error?.status === 1) {
                throw new GitRevisionError(revision, 'does not resolve to a commit', error);
            }
            throw new GitTargetReadError(`commit:${revision}`, path, gitErrorDetail(error), error);
        }
        if (!FULL_OID.test(oid)) {
            throw new GitTargetReadError(`commit:${revision}`, path, 'Git returned an invalid commit object ID');
        }
        if (FULL_OID.test(revision)) commits.set(revision, oid);
    }
    const paths = memoFor(repo, 'paths');
    const key = `${oid}\0${path}`;
    const known = paths.get(key);
    if (known) return { ...known, content: known.content && Buffer.from(known.content) };
    const read = readTreePath(repo, oid, path);
    paths.set(key, read);
    return { ...read, content: read.content && Buffer.from(read.content) };
}

function readTreePath(repo, oid, path) {
    const target = `commit:${oid}`;
    let records;
    try {
        records = nulStrings(gitBuf([
            '--literal-pathspecs', 'ls-tree', '--full-tree', '-z', oid, '--', path,
        ], repo.root));
    } catch (error) {
        throw new GitTargetReadError(target, path, gitErrorDetail(error), error);
    }
    if (!records.length) return missingPath(target, path);
    if (records.length !== 1) {
        throw new GitTargetReadError(target, path, 'Git returned more than one tree entry');
    }
    const tab = records[0].indexOf('\t');
    const match = /^(\d+) (\w+) ([0-9a-f]+)$/.exec(records[0].slice(0, tab));
    if (tab < 0 || !match || records[0].slice(tab + 1) !== path) {
        throw new GitTargetReadError(target, path, 'unexpected tree entry');
    }
    if (match[2] !== 'blob') {
        const error = new GitTargetReadError(target, path, `expected a blob, found ${match[2]}`);
        error.entry = { type: match[2], mode: match[1], oid: match[3] };
        throw error;
    }
    return presentPath(repo, target, path, { mode: match[1], oid: match[3] });
}

export function hashBlob(repo, content) {
    let oid;
    try {
        oid = gitBuf(['hash-object', '--stdin'], repo.root, content).toString('utf8').trim();
        assertOid(oid);
    } catch (error) {
        throw new GitTargetReadError('worktree', '.aimhooman.json', gitErrorDetail(error), error);
    }
    return oid;
}

function assertGitPath(path) {
    if (typeof path !== 'string' || !path || path.includes('\0')) {
        throw new TypeError('path must be a non-empty Git path');
    }
}

function missingPath(target, path) {
    return { status: 'missing', target, path, oid: null, content: null };
}

function presentPath(repo, target, path, entry) {
    let content;
    try {
        content = gitBuf(['cat-file', 'blob', entry.oid], repo.root);
    } catch (error) {
        throw new GitTargetReadError(target, path, gitErrorDetail(error), error);
    }
    return {
        status: 'present',
        target,
        path,
        oid: entry.oid,
        mode: entry.mode,
        content,
    };
}

function gitErrorDetail(error) {
    const stderr = Buffer.isBuffer(error?.stderr)
        ? error.stderr.toString('utf8').trim()
        : String(error?.stderr || '').trim();
    return stderr || error?.message || 'Git read failed';
}

// trackedEntries snapshots every index entry. A resolved path has one stage-zero
// entry; an unresolved path keeps all stage 1/2/3 candidates so content scanning
// cannot miss a blob that exists only on one side of a conflict.
export function trackedEntries(repo) {
    const records = nulStrings(gitBuf(['ls-files', '--stage', '-z'], repo.root));
    const entries = [];
    for (const record of records) {
        const tab = record.indexOf('\t');
        const match = /^(\d+) ([0-9a-f]+) ([0-3])$/.exec(record.slice(0, tab));
        if (tab < 0 || !match) throw new Error('unexpected output from git ls-files --stage');
        entries.push({
            path: record.slice(tab + 1),
            oid: match[2],
            mode: match[1],
            type: typeForMode(match[1]),
            stage: Number(match[3]),
        });
    }
    return enrichEntries(repo, entries);
}

// withIndexFromTree exposes an immutable tree through Git's staged-index APIs.
// It is used by commit-msg after the dispatcher snapshots the would-be commit
// tree, so a chained hook cannot switch the policy by mutating the live index.
export function withIndexFromTree(repo, treeOid, fn) {
    assertOid(treeOid);
    if (typeof fn !== 'function') throw new TypeError('fn must be a function');
    let type;
    try {
        type = gitStr(['cat-file', '-t', treeOid], repo.root);
    } catch (error) {
        if (error?.status === 128) throw new GitRevisionError(treeOid, 'does not resolve to a tree', error);
        throw error;
    }
    if (type !== 'tree') throw new GitRevisionError(treeOid, `must identify a Git tree, not a ${type}`);

    // Whoever commits can write here. The state directory may belong to another user of the clone.
    // A check that was killed left its index behind, and none runs for an hour.
    for (const name of readdirSync(repo.gitDir)) {
        if (!name.startsWith('aimhooman-index-')) continue;
        const left = join(repo.gitDir, name);
        try {
            if (Date.now() - statSync(left).mtimeMs > 3_600_000) rmSync(left, { recursive: true, force: true });
        } catch { /* removed by another check, or not ours to remove */ }
    }
    const temporary = mkdtempSync(join(repo.gitDir, 'aimhooman-index-'));
    const index = join(temporary, 'index');
    const previous = process.env.GIT_INDEX_FILE;
    process.env.GIT_INDEX_FILE = index;
    try {
        gitBuf(['read-tree', treeOid], repo.root);
        return fn();
    } finally {
        if (previous === undefined) delete process.env.GIT_INDEX_FILE;
        else process.env.GIT_INDEX_FILE = previous;
        rmSync(temporary, { recursive: true, force: true });
    }
}

// gatedTips lists the local branch tips this guard has already cleared. Only
// refs/heads/* qualifies, because it is the only namespace cmdRefcheck gates;
// the refs under review are excluded, since Git already publishes them at the
// `committed` phase and a ref must never serve as its own proof.
function gatedTips(repo, reviewing) {
    return gitBuf(['for-each-ref', '--format=%(refname) %(objectname)', 'refs/heads/'], repo.root)
        .toString('utf8')
        .split('\n')
        .filter(Boolean)
        .map((line) => line.split(' '))
        .filter(([name, oid]) => name && oid && !reviewing.has(name))
        .map(([, oid]) => oid);
}

// The local branches whose history holds the commit.
function branchesContaining(repo, oid) {
    assertOid(oid);
    return gitBuf(['for-each-ref', '--format=%(refname)', '--contains', oid, 'refs/heads/'], repo.root)
        .toString('utf8')
        .split('\n')
        .filter(Boolean);
}

// introducedCommits returns each commit added by a proposed branch update.
// Reachability through refs/heads/* is trusted because those commits passed this
// same guard when their branch was written; every other namespace is not. Using
// `--not --all` would let an ignored tag or remote ref pre-poison reachability
// and suppress the scan, so tips come from refs/heads/* alone. A newly created
// branch is measured against those tips instead of its full ancestry, which
// would otherwise rescan the entire repository on every `git checkout -b`;
// ordinary updates scan exactly old..new. Ordinary updates do not subtract the
// other branch tips: a branch made before the guard, or with its hooks
// switched off, never passed it, and trusting it would wave its commits into
// a guarded branch. A creation with no other branch to measure against, a
// clone or a first pull, is measured against the remote-tracking refs when
// refcheck passes firstBranchFromRemotes: the fetch that wrote them ran first,
// so it scans what no remote holds instead of every commit ever made, while
// commits made here are still scanned. pushcheck does not pass it.
export function introducedCommits(repo, updates, { firstBranchFromRemotes = false } = {}) {
    const commits = [];
    const seen = new Set();
    const reviewing = new Set(updates.map((update) => update?.ref).filter(Boolean));
    // A push also names what it publishes, which must not vouch for itself:
    // git push origin wip:other would otherwise measure wip against wip. A
    // source that names no branch (wip~0, a commit id) rules out every branch
    // that holds the commit.
    for (const update of updates) {
        if (typeof update?.source !== 'string') continue;
        const branch = update.source === 'HEAD' ? symbolicHead(repo) : update.source;
        if (branch.startsWith('refs/heads/')) reviewing.add(branch);
        else for (const name of branchesContaining(repo, update.newObjectId)) reviewing.add(name);
    }
    const gated = gatedTips(repo, reviewing);
    let fetched;
    for (const update of updates) {
        const oldObjectId = update?.oldObjectId;
        const newObjectId = update?.newObjectId;
        assertOid(oldObjectId);
        assertOid(newObjectId);
        // A creation with no other branch to measure against takes what a fetch holds away.
        // The tips go in on stdin: as arguments, 780 of them are too many on Windows.
        const listCreation = () => {
            const known = gated.length || !firstBranchFromRemotes ? gated : (fetched ??= fetchEvidence(repo));
            return gitBuf(['rev-list', '--reverse', '--stdin'], repo.root, Buffer.from(`${newObjectId}\n${without(known)}`));
        };
        let raw;
        try {
            raw = /^0+$/.test(oldObjectId)
                ? listCreation()
                : gitBuf(['rev-list', '--reverse', newObjectId, `^${oldObjectId}`], repo.root);
        } catch (error) {
            // pre-push hands over the remote's view of the ref, and githooks(5)
            // warns that remote object may not exist locally — a force-push over
            // a remote that moved and was never fetched. Git cannot subtract an
            // absent commit, so measure like a creation against the gated tips:
            // a superset scan, never a skipped one. Any failure while the old
            // object is present locally keeps failing closed.
            if (/^0+$/.test(oldObjectId) || objectExists(repo, oldObjectId)) throw error;
            raw = listCreation();
        }
        const resolved = raw
            .toString('utf8')
            .trim()
            .split('\n')
            .filter(Boolean);
        // Nothing guards refs/remotes, so the tip's own change is checked even
        // when a remote-tracking ref holds it, as a clone always was. The tip a
        // shallow clone cut its history at has no parent here to diff against,
        // so that one is left to the history it came with.
        if (firstBranchFromRemotes && !gated.length && /^0+$/.test(oldObjectId)
            && !resolved.includes(newObjectId) && !shallowBoundary(repo, newObjectId)) {
            resolved.push(newObjectId);
        }
        for (const commit of resolved) {
            if (!seen.has(commit)) {
                seen.add(commit);
                commits.push(commit);
            }
        }
    }
    return commits;
}

// shallowBoundary reports whether a shallow clone cut its history at the commit.
function shallowBoundary(repo, oid) {
    try {
        return readFileSync(join(repo.commonDir, 'shallow'), 'utf8').split(/\r?\n/).includes(oid);
    } catch {
        return false;
    }
}

// objectExists reports whether the object store holds the given oid. Only a
// clean "no" from git counts as absent; any other failure reads as present so
// callers keep failing closed.
function objectExists(repo, oid) {
    try {
        gitBuf(['cat-file', '-e', oid], repo.root);
        return true;
    } catch (error) {
        return typeof error?.status !== 'number';
    }
}

// refObjectId returns the object a ref holds, or null when the ref does not
// exist. The name must match exactly: for a missing branch rev-parse goes on
// to guess refs/tags/<ref> and the like. Any other failure throws.
export function refObjectId(repo, ref) {
    const listed = gitBuf(['for-each-ref', '--format=%(refname) %(objectname)', ref], repo.root)
        .toString('utf8')
        .split('\n');
    for (const line of listed) {
        const at = line.lastIndexOf(' ');
        if (at > 0 && line.slice(0, at) === ref) return line.slice(at + 1);
    }
    return null;
}

// The all-zero object ID of this repository while the branch HEAD names has no commit yet,
// else null: what Git hands the hooks as the old value of the ref the first commit creates,
// and what a review of the change staged for that commit names as its head.
export function unbornHead(repo) {
    if (!symbolicHead(repo)) return null;
    try {
        gitBuf(['rev-parse', '--verify', '--quiet', 'HEAD^{commit}'], repo.root);
        return null;
    } catch (error) {
        if (error?.status !== 1) return null;
    }
    return '0'.repeat(gitBuf(['hash-object', '--stdin'], repo.root, '').toString('utf8').trim().length);
}

// symbolicHead names the ref HEAD points to, or '' while HEAD is detached or
// cannot be read yet (a clone writes its remote-tracking refs first). Nothing
// commits through a HEAD Git cannot read.
export function symbolicHead(repo) {
    try {
        return gitStr(['symbolic-ref', '-q', 'HEAD'], repo.root);
    } catch {
        return '';
    }
}

const FETCH_REFLOG = /^(?:fetch|pull|clone)\b/;
// <old> <new> <name> <<email>> <time> <zone>, then a tab and the message when there is one.
const REFLOG_LINE = /^\S+ ([0-9a-f]{40}|[0-9a-f]{64}) [^<>]*<[^<>]*> \d+ [+-]\d{4}(?:\t(.*))?$/;
const REFLOG_TAIL = 64 * 1024;

// The newest entries of a reflog, read from the end: a ref that moves often has years of
// them. The first line of the window can be cut, and then it does not match.
function recentReflog(file) {
    const fd = openSync(file, 'r');
    try {
        const size = fstatSync(fd).size;
        const length = Math.min(size, REFLOG_TAIL);
        const buffer = Buffer.alloc(length);
        readSync(fd, buffer, 0, length, size - length);
        return buffer.toString('utf8').split('\n').filter(Boolean);
    } finally {
        closeSync(fd);
    }
}

// The commits a fetch, a pull or a clone recorded for one remote-tracking ref, or null
// when its reflog has no entry to read (a clone writes none for the refs it creates, and
// a repository without reflogs, a bare one, the reftable backend or one with
// core.logAllRefUpdates off, has none at all).
function recordedFetches(repo, name) {
    let lines;
    try {
        lines = recentReflog(join(repo.commonDir, 'logs', name));
    } catch {
        return null;
    }
    const entries = lines.map((line) => REFLOG_LINE.exec(line)).filter(Boolean);
    if (!entries.length) return null;
    return entries.filter((entry) => FETCH_REFLOG.test(entry[2] ?? '')).map((entry) => entry[1]);
}

// The commits that a fetch brought in, as far as the remote-tracking refs tell: nothing
// guards refs/remotes, so what counts is what a fetch, a pull or a clone recorded in a
// ref's reflog, and where nothing was recorded, the commit the ref holds. A push, a rename
// or git update-ref writes entries of its own, and what they set proves nothing: a ref
// made by hand holds nothing, while what a fetch recorded stays recorded when a later push
// moves the ref on. A symbolic ref (origin/HEAD) holds only what its own entries record,
// since it may name a ref that was made by hand. The message can be given to update-ref
// too, so this keeps out what was made without a thought, not what was forged. Reading the
// reflogs costs a pass over them, so a loop over many commits asks once and hands the
// answer to fetchedCommit.
export function fetchEvidence(repo) {
    let listed;
    try {
        listed = gitBuf(['for-each-ref', '--format=%(refname)%09%(objectname)%09%(symref)', 'refs/remotes'], repo.root)
            .toString('utf8').split('\n').filter(Boolean).map((line) => line.split('\t'));
    } catch {
        return [];
    }
    const tips = new Set();
    for (const [name, oid, symref] of listed) {
        const recorded = recordedFetches(repo, name);
        if (recorded) recorded.forEach((tip) => tips.add(tip));
        else if (!symref && oid) tips.add(oid);
    }
    if (!tips.size) return [];
    // An entry can name a commit that was pruned since; one such oid would fail the walk.
    try {
        return gitBuf(['cat-file', '--batch-check=%(objectname) %(objecttype)'], repo.root, Buffer.from(`${[...tips].join('\n')}\n`))
            .toString('utf8').split('\n')
            .filter((line) => / (?:commit|tag)$/.test(line))
            .map((line) => line.slice(0, line.indexOf(' ')));
    } catch {
        return [];
    }
}

// The stdin lines that take what the tips hold away from a rev-list walk.
function without(tips) {
    return tips.map((tip) => `^${tip}\n`).join('');
}

// fetchedCommit reports whether the commit came from elsewhere: a
// remote-tracking ref a fetch wrote holds it, or one of tips does (the
// remote-tracking refs the same transaction writes, FETCH_HEAD). A local branch
// or tag does not count, since a commit the final guard refused can be given one. A tip or a
// ref Git cannot walk (a pruned object, a tag of a tree, an empty ref file left
// by a crash) only narrows what counts as fetched.
export function fetchedCommit(repo, oid, tips = [], evidence = fetchEvidence(repo)) {
    assertOid(oid);
    const reached = (extra) => gitBuf(
        ['rev-list', '-n', '1', '--stdin'],
        repo.root,
        Buffer.from(`${oid}\n${without([...evidence, ...extra])}`),
    ).toString('utf8').trim() !== oid;
    try {
        return reached(tips);
    } catch {
        try {
            return reached([]);
        } catch {
            return false;
        }
    }
}

// What changes the identity for one command: -c user.email, GIT_COMMITTER_EMAIL, EMAIL.
const IDENTITY_OVERRIDE = /^(?:GIT_(?:COMMITTER|AUTHOR)_|GIT_CONFIG_(?:PARAMETERS|COUNT|KEY_\d+|VALUE_\d+)$|EMAIL$)/;

// localCommitters are the addresses Git commits with here: the one in the
// configuration and, when the command being checked carries its own (git -c
// user.email=x merge, GIT_COMMITTER_EMAIL=x git merge), the one in effect for
// it. A commit made by either was made here, so an address given to the update
// does not turn the commits made here into someone else's. Without an identity
// there is none, and nothing can be told apart.
export function localCommitters(repo) {
    const environment = gitEnvironment();
    const configured = Object.fromEntries(Object.entries(environment).filter(([name]) => !IDENTITY_OVERRIDE.test(name)));
    const runs = Object.keys(configured).length === Object.keys(environment).length ? [environment] : [environment, configured];
    const addresses = new Set();
    for (const env of runs) {
        try {
            const ident = execFileSync('git', ['var', 'GIT_COMMITTER_IDENT'], {
                cwd: repo.root,
                env,
                encoding: 'utf8',
                ...childLimit(),
                stdio: ['ignore', 'pipe', 'ignore'],
            });
            const address = /<([^<>]*)>/.exec(ident)?.[1];
            if (address) addresses.add(address.toLowerCase());
        } catch { /* no identity here */ }
    }
    return addresses;
}

// fetchHeld names the commits among oids that a fetch holds, in one call: an update
// can bring in hundreds. old, when the update has one, bounds what the walk lists to
// what the update introduces. A ref or a tip Git cannot walk only narrows what counts
// as fetched, as it does for one commit.
export function fetchHeld(repo, oids, tips = [], old = null) {
    oids.forEach(assertOid);
    if (!oids.length) return new Set();
    // The commits and the tips go in on stdin, so a pull of thousands cannot run out
    // of argument space (about 780 commits on Windows).
    const evidence = fetchEvidence(repo);
    const lists = (extra) => gitBuf(
        ['rev-list', '--stdin'],
        repo.root,
        Buffer.from(`${oids.join('\n')}\n${old ? `^${old}\n` : ''}${without([...evidence, ...extra])}`),
    ).toString('utf8').split('\n').filter(Boolean);
    let unfetched;
    try {
        unfetched = lists(tips);
    } catch {
        try {
            unfetched = lists([]);
        } catch {
            return new Set();
        }
    }
    const left = new Set(unfetched);
    return new Set(oids.filter((oid) => !left.has(oid)));
}

// committerAddresses reads the address each commit was committed under, lower
// case, in one call: an update can bring in hundreds. A commit Git cannot read
// is left out, and counts as committed here.
export function committerAddresses(repo, oids) {
    const addresses = new Map();
    if (!oids.length) return addresses;
    oids.forEach(assertOid);
    try {
        const listed = gitBuf(
            ['log', '--no-walk=unsorted', '--no-show-signature', '--format=%H %ce', '--stdin'],
            repo.root,
            Buffer.from(`${oids.join('\n')}\n`),
        ).toString('utf8');
        for (const line of listed.split('\n')) {
            const space = line.indexOf(' ');
            if (space > 0) addresses.set(line.slice(0, space), line.slice(space + 1).toLowerCase());
        }
    } catch {
        return new Map();
    }
    return addresses;
}

// onLocalBranch reports whether a branch already holds the commit. It only keeps
// a review from printing twice, so a ref Git cannot walk answers no.
export function onLocalBranch(repo, oid) {
    assertOid(oid);
    try {
        return gitBuf(['rev-list', '-n', '1', oid, '--not', '--branches'], repo.root).toString('utf8').trim() !== oid;
    } catch {
        return false;
    }
}

// Whether a fetch came from this repository itself (git pull . side, git fetch
// ../here): what it brings was made here, not fetched.
function fetchedFromHere(repo, line) {
    const at = line.lastIndexOf(' of ');
    if (at < 0) return false;
    const location = line.slice(at + 4).trim();
    // A % that escapes nothing is itself, as Git reads it.
    const path = location.startsWith('file://')
        ? location.slice('file://'.length).replace(/(?:%[0-9a-f]{2})+/gi, (bytes) => Buffer.from(bytes.replaceAll('%', ''), 'hex').toString())
        : location;
    // A host name or a scheme is another machine.
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(path) || /^[^/\\:]+@[^:]+:/.test(path)) return false;
    const own = [repo.root, repo.gitDir, repo.commonDir].map(physicalDir);
    // Git records the address without the .git it ends with.
    return ['', '.git'].some((end) => own.includes(physicalDir(resolve(repo.root, `${path}${end}`))));
}

// fetchHeadObjects lists the object IDs FETCH_HEAD records for what another
// repository sent, or none.
export function fetchHeadObjects(repo) {
    try {
        return readFileSync(join(repo.gitDir, 'FETCH_HEAD'), 'utf8').split('\n')
            .filter((line) => !fetchedFromHere(repo, line))
            .map((line) => /^([0-9a-f]{40}|[0-9a-f]{64})\t/.exec(line)?.[1])
            .filter(Boolean);
    } catch {
        return [];
    }
}

// gitConfig returns a git config value, or '' if unset.
export function gitConfig(root, key) {
    try {
        return gitStr(['config', '--get', key], root);
    } catch {
        return '';
    }
}

const NUL = Buffer.from([0]);

// A name that is not UTF-8 is read with a mark in the place of each byte that is none, and Git
// knows the path by its bytes alone. They are looked up among the staged names.
function stagedNameBytes(repo, paths) {
    const marked = new Set(paths.filter((path) => path.includes('\uFFFD')));
    const names = paths.filter((path) => !marked.has(path)).map((path) => Buffer.from(path));
    if (!marked.size) return names;
    const staged = gitBuf(['diff', '--cached', '--name-only', SHOW_SUBMODULES, '--no-renames', '-z', '--'], repo.root);
    for (let start = 0, end; (end = staged.indexOf(0, start)) !== -1; start = end + 1) {
        const name = staged.subarray(start, end);
        if (marked.has(name.toString('utf8'))) names.push(name);
    }
    return names;
}

// unstagePaths removes the given paths from the index (non-blocking).
// HEAD-safe: `git restore --staged` needs HEAD, so on the initial commit
// (no HEAD yet) it falls back to `git rm --cached`.
export function unstagePaths(repo, paths) {
    if (!paths.length) return [];
    const opts = {
        cwd: repo.root,
        env: gitEnvironment(),
        ...childLimit(),
        stdio: ['ignore', 'ignore', 'pipe'],
    };
    let hasHead = true;
    try {
        // Deliberately not `opts`: rev-parse never reads stdin, so feeding it the
        // pathspec makes git exit before draining the pipe, and a pathspec over the
        // ~64 KiB pipe buffer fails the write with EPIPE. That read as "no HEAD" and
        // sent a repository that has one down the `rm --cached` branch, staging the
        // deletion of every tracked path this was asked to restore.
        execFileSync('git', ['rev-parse', '--verify', 'HEAD'], {
            cwd: repo.root,
            env: gitEnvironment(),
            ...childLimit(),
            stdio: ['ignore', 'ignore', 'pipe'],
        });
    } catch (error) {
        // Only git's own verdict may select the branch. An unborn HEAD exits 128;
        // a timeout or a missing git carries no exit status, and guessing "no HEAD"
        // there would delete instead of restore. Fail closed and let the caller stop
        // the commit rather than silently rewrite the index.
        if (typeof error?.status !== 'number') throw error;
        hasHead = false;
    }
    // The pathspec list goes to git in a file, not down its stdin. A repair that
    // unstages a few hundred paths outgrows the pipe buffer (64 KiB, and 16 KiB
    // to start with on macOS), and past that point the synchronous write has to
    // interleave with git's reads. That interleave can stall, and a stall inside
    // execFileSync is not a slow call: it runs to GIT_TIMEOUT_MS and then fails
    // the repair outright. A file has no buffer to fill, and it keeps the whole
    // unstage in one git invocation, which is what makes it atomic.
    const listDir = mkdtempSync(join(tmpdir(), 'aimhooman-pathspec-'));
    const listFile = join(listDir, 'paths');
    writeFileSync(listFile, Buffer.concat(stagedNameBytes(repo, paths).map((name) => Buffer.concat([name, NUL]))));
    try {
        if (hasHead) {
            execFileSync('git', [
                '--literal-pathspecs', 'restore', '--staged',
                `--pathspec-from-file=${listFile}`, '--pathspec-file-nul',
            ], opts);
        } else {
            // -f waives only the check that the staged blob still matches the file
            // on disk. With no HEAD that check has nothing else to pass against, so
            // an artifact appended to between `git add` and `git commit` could never
            // be unstaged. --cached leaves the worktree alone either way, and the
            // sibling `restore --staged` branch enforces no equivalent check.
            execFileSync('git', [
                '--literal-pathspecs', 'rm', '--cached', '-f', '--quiet', '--ignore-unmatch',
                `--pathspec-from-file=${listFile}`, '--pathspec-file-nul',
            ], opts);
        }
    } finally {
        rmSync(listDir, { recursive: true, force: true });
    }
    return paths;
}
