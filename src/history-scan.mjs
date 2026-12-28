import { execFileSync } from 'node:child_process';
import { readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { ArgumentError } from './args.mjs';
import { GitRevisionError, SHOW_SUBMODULES, gitBuf, memoFor, objectMetadata, parseRawDiff } from './gitx.mjs';
import { gitEnvironment, childLimit } from './git-environment.mjs';

// History scans stream whole-commit diffs and trees, which can outgrow gitx's
// 64 MiB staged-view default, so every wrapper here widens maxBuffer.
const HISTORY_MAX_BUFFER = 128 * 1024 * 1024;

function gitBuffer(repo, args, input) {
    return gitBuf(args, repo.root, input, HISTORY_MAX_BUFFER);
}

function gitString(repo, args) {
    return gitBuffer(repo, args).toString('utf8').trim();
}

// Not folded into gitString: encoding 'utf8' makes a failed spawn throw with
// string (not Buffer) stdout/stderr, and collapsing the two would change that
// error shape for callers that wrap and rethrow it.
function gitStringQuiet(repo, args) {
    return execFileSync('git', args, {
        cwd: repo.root,
        env: gitEnvironment(),
        encoding: 'utf8',
        maxBuffer: HISTORY_MAX_BUFFER,
        ...childLimit(),
        stdio: ['ignore', 'pipe', 'pipe'],
    }).trim();
}

// Deliberately stricter than gitx's assertRevision: history revisions arrive
// from the command line, so control characters are rejected as well.
function assertRevision(value, label) {
    if (typeof value !== 'string' || !value || value.startsWith('-') || /[\u0000-\u001f\u007f]/.test(value)) {
        throw new ArgumentError(`${label} must be a non-empty Git revision`);
    }
}

export function parseHistoryRange(value) {
    assertRevision(value, 'range');
    const match = /^(.+?)(\.\.\.?)(.+)$/.exec(value);
    if (!match || match[1].includes('..') || match[3].includes('..')
        || match[1].endsWith('.') || match[3].startsWith('.')) {
        throw new ArgumentError('range must contain both endpoints exactly once, for example base..head');
    }
    const [, base, operator, head] = match;
    assertRevision(base, 'range base');
    assertRevision(head, 'range head');
    return { base, head, operator };
}

export function resolveCommit(repo, revision) {
    assertRevision(revision, 'commit');
    const commits = memoFor(repo, 'commits');
    if (commits.has(revision)) return commits.get(revision);
    let commit;
    try {
        commit = gitStringQuiet(repo, [
            'rev-parse', '--verify', '--quiet', '--end-of-options', `${revision}^{commit}`,
        ]);
    } catch (error) {
        if (error?.status === 1) {
            throw new GitRevisionError(revision, 'does not resolve to a commit', error);
        }
        throw error;
    }
    if (!/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/i.test(commit)) {
        throw new GitRevisionError(revision, 'Git returned an invalid commit object ID');
    }
    if (/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/i.test(revision)) commits.set(revision, commit);
    return commit;
}

export function commitMessage(repo, revision, resolvedCommit) {
    const commit = resolvedCommit || resolveCommit(repo, revision);
    const object = gitBuffer(repo, ['cat-file', 'commit', commit]);
    const separator = object.indexOf(Buffer.from('\n\n'));
    return {
        commit,
        message: separator < 0 ? '' : object.subarray(separator + 2).toString('utf8'),
    };
}

export function commitParents(repo, revision) {
    const commit = resolveCommit(repo, revision);
    const line = gitString(repo, ['rev-list', '--parents', '-n', '1', commit]);
    const [, ...parents] = line.split(' ');
    return { commit, parents, shallowBoundary: isShallowBoundary(repo, commit) };
}

export function commitChanges(repo, revision, resolvedCommit, resolvedParents) {
    // `resolvedParents || []` conflated "omitted" with "root commit": a merge
    // passed via the 3-arg form would diff against nothing and silently scan as
    // empty. Re-derive parents when the caller passed a commit but no parents.
    const { commit, parents } = resolvedCommit
        ? { commit: resolvedCommit, parents: resolvedParents ?? commitParents(repo, revision).parents }
        : commitParents(repo, revision);
    const comparisons = parents.length ? parents : [null];
    const grouped = new Map();
    // What each parent's diff holds, as path, object and mode. A merge answers for
    // what it adds beyond the commits it merges, so an entry one parent already has
    // the same way is left to the commit that made it — unless both parents diverged
    // from their merge base and the merge chose one side over the other.
    const signature = (entry) => [entry.path, entry.oid || '', entry.mode || ''].join('\0');
    const perParent = [];
    const diffPathsByParent = [];

    for (const parent of comparisons) {
        const args = [
            'diff-tree', '--no-commit-id', '--raw', '--no-abbrev', '-r', '-z',
            '--find-renames', '--diff-filter=ACMRTD', SHOW_SUBMODULES,
        ];
        if (!parent) args.push('--root', commit);
        else args.push(parent, commit);
        args.push('--');
        const seen = new Set();
        const diffPaths = new Set();
        perParent.push(seen);
        diffPathsByParent.push(diffPaths);
        for (const entry of parseCommitDiff(gitBuffer(repo, args))) {
            seen.add(signature(entry));
            diffPaths.add(entry.path);
            if (entry.status === 'R' && entry.sourcePath) diffPaths.add(entry.sourcePath);
            const key = [entry.path, entry.sourcePath || '', entry.oid || '', entry.mode || '', entry.status].join('\0');
            const current = grouped.get(key);
            if (current) {
                if (parent && !current.parents.includes(parent)) current.parents.push(parent);
                if (current.modeOnly && !entry.modeOnly) delete current.modeOnly;
            } else {
                grouped.set(key, {
                    ...entry,
                    commit,
                    parents: parent ? [parent] : [],
                });
            }
        }
    }

    const caches = { mergeBaseCache: new Map(), baseDiffCache: new Map() };
    const shouldKeep = (entry) => {
        if (perParent.every((seen) => seen.has(signature(entry)))) return true;
        if (parents.length <= 1) return false;
        const matchingIndices = [];
        const differingIndices = [];
        for (let i = 0; i < parents.length; i += 1) {
            if (diffPathsByParent[i].has(entry.path)) differingIndices.push(i);
            else matchingIndices.push(i);
        }
        if (!matchingIndices.length) return true;
        const pathsToCheck = entry.status === 'R' && entry.sourcePath
            ? [entry.path, entry.sourcePath]
            : [entry.path];
        return matchingIndices.every((matchIdx) => differingIndices.some((diffIdx) => (
            parentsDivergedOnPaths(repo, parents[matchIdx], parents[diffIdx], pathsToCheck, caches)
        )));
    };

    const entries = [...grouped.values()]
        .filter(shouldKeep)
        .sort(compareEntries);
    const metadata = objectMetadata(
        repo,
        entries.filter((entry) => entry.type === 'blob').map((entry) => entry.oid),
        { maxBuffer: HISTORY_MAX_BUFFER, strict: false },
    );
    for (const entry of entries) {
        const object = entry.type === 'blob' ? metadata.get(entry.oid) : null;
        entry.size = object?.type === 'blob' ? object.size : null;
    }
    return {
        commit,
        parents,
        entries,
    };
}

export function commitSnapshot(repo, revision) {
    const { commit, parents, shallowBoundary } = commitParents(repo, revision);
    const { message } = commitMessage(repo, commit, commit);
    const changes = commitChanges(repo, commit, commit, parents).entries;
    return { commit, parents, shallowBoundary, message, changes };
}

export function historyRange(repo, value) {
    const parsed = parseHistoryRange(value);
    const bootstrap = isZeroObjectId(parsed.base);
    const baseCommit = bootstrap ? parsed.base : resolveCommit(repo, parsed.base);
    const headCommit = resolveCommit(repo, parsed.head);
    let scanBase = baseCommit;
    if (!bootstrap && parsed.operator === '...') {
        try {
            scanBase = gitStringQuiet(repo, ['merge-base', baseCommit, headCommit]);
        } catch (error) {
            if (error?.status === 1) {
                throw new GitRevisionError(value, 'range endpoints do not share a merge base', error);
            }
            throw error;
        }
        if (!/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/i.test(scanBase)) {
            throw new GitRevisionError(value, 'Git returned an invalid merge base');
        }
    }
    const revision = bootstrap ? headCommit : `${scanBase}..${headCommit}`;
    const lines = gitString(repo, ['rev-list', '--reverse', '--topo-order', '--parents', revision]);
    // rev-list --parents emits "<commit> <parent1> <parent2> ..." per line, so
    // each commit's parents arrive with the walk at no extra cost. Commit bodies
    // (changes, message) are fetched lazily by the scanner per commit rather
    // than held in memory for the whole range up front.
    const commits = lines ? lines.split('\n').map((line) => {
        const [commit, ...parents] = line.split(' ');
        return { commit, parents };
    }) : [];
    // A shallow clone (e.g. CI fetch-depth: 1) may not contain every commit in
    // the range, so completeness cannot be proven. Callers warn or fail closed.
    const shallow = gitStringQuiet(repo, ['rev-parse', '--is-shallow-repository']) === 'true';
    const reversed = !bootstrap
        && baseCommit !== headCommit
        && commits.length === 0
        && isAncestor(repo, headCommit, scanBase);
    return {
        input: value,
        operator: parsed.operator,
        base: baseCommit,
        scanBase,
        head: headCommit,
        bootstrap,
        shallow,
        reversed,
        commits,
    };
}

// selectPushBase picks the base a push scan starts from. The first push of a
// branch reports an all-zero `before`, and scanning from the root would judge
// history the default branch already carries, so a branch starts at its merge
// base with origin/<default branch>; null means it adds no commits. An orphan
// branch and the default branch itself still scan from the root.
export function selectPushBase({ before, head, refName, defaultBranch, cwd }) {
    const repo = { root: cwd };
    const resolvedHead = resolveCommit(repo, head);
    if (!isZeroObjectId(before)) {
        try {
            return resolveCommit(repo, before);
        } catch {
            // A force-push can replace the ref with an unrelated root while the
            // event's `before` object is no longer fetchable. Scanning from the
            // empty-history sentinel covers every commit reachable from the new
            // head instead of trusting an unavailable boundary.
            return '0'.repeat(resolvedHead.length);
        }
    }

    if (refName && defaultBranch && refName !== defaultBranch) {
        try {
            const defaultHead = resolveCommit(repo, `refs/remotes/origin/${defaultBranch}`);
            const common = gitString(repo, ['merge-base', defaultHead, resolvedHead]);
            return common === resolvedHead ? null : common;
        } catch {
            // An orphan branch has no common commit. Its root history must be scanned.
        }
    }
    return '0'.repeat(resolvedHead.length);
}

// The answer changes only when Git rewrites or removes the shallow file, so one
// answer serves a whole scan of commits, and a deepened clone is asked again.
function isShallowRepository(repo) {
    let marker = 'none';
    try {
        const stat = statSync(join(repo.commonDir, 'shallow'));
        marker = `${stat.ino}:${stat.size}:${stat.mtimeMs}`;
    } catch {
        // No shallow file: the marker stays 'none'.
    }
    const known = memoFor(repo, 'shallow');
    if (known.get('marker') !== marker) {
        known.set('value', gitStringQuiet(repo, ['rev-parse', '--is-shallow-repository']) === 'true');
        known.set('marker', marker);
    }
    return known.get('value');
}

function isShallowBoundary(repo, commit) {
    if (!isShallowRepository(repo)) return false;
    let contents;
    try {
        contents = readFileSync(join(repo.commonDir, 'shallow'), 'utf8');
    } catch (error) {
        if (error?.code === 'ENOENT') {
            throw new Error('Git reports a shallow repository but its shallow boundary file is missing', {
                cause: error,
            });
        }
        throw error;
    }
    return contents.split(/\r?\n/).includes(commit);
}

function isAncestor(repo, ancestor, descendant) {
    try {
        execFileSync('git', ['merge-base', '--is-ancestor', ancestor, descendant], {
            cwd: repo.root,
            env: gitEnvironment(),
            stdio: ['ignore', 'ignore', 'pipe'],
            ...childLimit(),
        });
        return true;
    } catch (error) {
        if (error?.status === 1) return false;
        throw error;
    }
}

function isZeroObjectId(value) {
    return /^(?:0{40}|0{64})$/.test(value);
}

export function parentsDivergedOnPaths(repo, matchParent, diffParent, paths, caches = {}) {
    const mergeBaseCache = caches.mergeBaseCache ?? new Map();
    const baseDiffCache = caches.baseDiffCache ?? new Map();
    const bases = pairwiseMergeBases(repo, matchParent, diffParent, mergeBaseCache);
    if (!bases) return false;
    const baseDiffs = [];
    for (const base of bases) {
        const changedInMatch = diffChangedPaths(repo, base, matchParent, baseDiffCache);
        const changedInDiff = diffChangedPaths(repo, base, diffParent, baseDiffCache);
        if (!changedInMatch || !changedInDiff) return false;
        baseDiffs.push({ changedInMatch, changedInDiff });
    }
    return paths.some((path) => (
        (baseDiffs.every(({ changedInDiff }) => changedInDiff.has(path))
            && baseDiffs.some(({ changedInMatch }) => changedInMatch.has(path)))
        || (baseDiffs.some(({ changedInDiff, changedInMatch }) => changedInDiff.has(path) && !changedInMatch.has(path))
            && baseDiffs.some(({ changedInDiff, changedInMatch }) => changedInMatch.has(path) && !changedInDiff.has(path)))
    ));
}

function pairwiseMergeBases(repo, left, right, cache) {
    const key = left < right ? `${left}\0${right}` : `${right}\0${left}`;
    if (cache.has(key)) return cache.get(key);
    let bases = null;
    try {
        const output = gitStringQuiet(repo, ['merge-base', '--all', left, right]);
        const parsed = output ? output.split(/\r?\n/).filter(Boolean) : [];
        if (parsed.length && parsed.every((oid) => /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/i.test(oid))) {
            bases = parsed;
        }
    } catch (error) {
        if (error?.status !== 1 && !isShallowRepository(repo)) throw error;
    }
    cache.set(key, bases);
    return bases;
}

function diffChangedPaths(repo, base, parent, cache) {
    if (base === parent) return new Set();
    const key = `${base}\0${parent}`;
    if (cache.has(key)) return cache.get(key);
    let output;
    try {
        output = gitBuffer(repo, [
            'diff-tree', '--no-commit-id', '--raw', '--no-abbrev', '-r', '-z',
            '--no-renames', '--diff-filter=ACMRTD', SHOW_SUBMODULES, base, parent, '--',
        ]);
    } catch (error) {
        if (isShallowRepository(repo)) {
            cache.set(key, null);
            return null;
        }
        throw error;
    }
    const changed = new Set();
    for (const entry of parseCommitDiff(output)) {
        changed.add(entry.path);
    }
    cache.set(key, changed);
    return changed;
}

// The raw-diff grammar parser is shared with gitx. Entries here additionally
// start with size: null, which commitChanges backfills with real blob sizes
// from one batched cat-file per commit.
function parseCommitDiff(buffer) {
    return parseRawDiff(buffer, 'diff-tree').map((entry) => ({ ...entry, size: null }));
}

function compareEntries(left, right) {
    return compareText(left.path, right.path)
        || compareText(String(left.oid), String(right.oid))
        || compareText(left.status, right.status);
}

function compareText(left, right) {
    return left < right ? -1 : left > right ? 1 : 0;
}
