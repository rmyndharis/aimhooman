import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, existsSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { openRepo, stagedPaths, stagedTreeSha } from '../src/gitx.mjs';
import {
    authoredHere,
    dispatchHooksChanged,
    precommitCleanMatches,
    recordPrecommitClean,
    recordReviewsShown,
    repairStagedBlocks,
    resolveIntroduced,
    scanProposedCommits,
    warnIncompleteOnce,
} from '../src/guard.mjs';

function freshRepo() {
    const dir = mkdtempSync(join(tmpdir(), 'aim-guard-'));
    execFileSync('git', ['init', '-q'], { cwd: dir });
    execFileSync('git', ['config', 'user.email', 't@t'], { cwd: dir });
    execFileSync('git', ['config', 'user.name', 't'], { cwd: dir });
    writeFileSync(join(dir, 'README.md'), 'base\n');
    execFileSync('git', ['add', 'README.md'], { cwd: dir });
    execFileSync('git', ['commit', '-q', '-m', 'init'], { cwd: dir });
    return dir;
}

function git(cwd, args) {
    return execFileSync('git', args, { cwd, encoding: 'utf8' }).trim();
}

// Capture process.stderr for the duration of fn; guard helpers report through
// stderr directly, and asserting on the text is the point of these tests.
function captureStderr(fn) {
    const writes = [];
    const original = process.stderr.write;
    process.stderr.write = (chunk) => { writes.push(String(chunk)); return true; };
    try {
        fn();
    } finally {
        process.stderr.write = original;
    }
    return writes.join('');
}

test('the precommit-clean marker matches only the exact tree, profile, and completeness', () => {
    const dir = freshRepo();
    try {
        const repo = openRepo(dir);
        mkdirSync(repo.stateDir, { recursive: true });
        writeFileSync(join(dir, 'work.txt'), 'work\n');
        git(dir, ['add', 'work.txt']);
        const treeSha = stagedTreeSha(repo);

        assert.equal(precommitCleanMatches(repo, treeSha, 'clean'), false, 'no marker yet');
        recordPrecommitClean(repo, 'clean');
        assert.equal(precommitCleanMatches(repo, treeSha, 'clean'), true);
        assert.equal(precommitCleanMatches(repo, treeSha, 'strict'), false, 'profile is part of the key');
        assert.equal(precommitCleanMatches(repo, 'f'.repeat(40), 'clean'), false, 'tree is part of the key');

        writeFileSync(join(repo.stateDir, 'precommit-clean.json'), '{corrupt');
        assert.equal(precommitCleanMatches(repo, treeSha, 'clean'), false, 'corrupt marker falls back to scanning');
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('recordPrecommitClean degrades silently when the tree sha cannot be computed', () => {
    const dir = mkdtempSync(join(tmpdir(), 'aim-guard-norepo-'));
    try {
        const state = join(dir, 'state');
        mkdirSync(state);
        // Not a git repository: stagedTreeSha throws, the marker must not be
        // written, and the caller must not see an error.
        recordPrecommitClean({ root: dir, stateDir: state }, 'clean');
        assert.equal(existsSync(join(state, 'precommit-clean.json')), false);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('dispatchHooksChanged reports missing dispatchers only on the dispatcher path', () => {
    const dir = freshRepo();
    const previous = process.env.AIMHOOMAN_ACTIVE_HOOK;
    try {
        const repo = openRepo(dir);
        delete process.env.AIMHOOMAN_ACTIVE_HOOK;
        assert.equal(dispatchHooksChanged(repo, 'clean'), false, 'no-op outside a dispatcher');

        // No aimhooman hooks are installed, so every required guard is missing.
        process.env.AIMHOOMAN_ACTIVE_HOOK = 'reference-transaction';
        const finalOut = captureStderr(() => {
            assert.equal(dispatchHooksChanged(repo, 'clean'), true);
        });
        assert.match(finalOut, /final Git guards changed/);

        process.env.AIMHOOMAN_ACTIVE_HOOK = 'pre-commit';
        const strictOut = captureStderr(() => {
            assert.equal(dispatchHooksChanged(repo, 'strict'), true);
        });
        assert.match(strictOut, /strict Git guards changed/);
        const requiredOut = captureStderr(() => {
            assert.equal(dispatchHooksChanged(repo, 'clean'), true);
        });
        assert.match(requiredOut, /required Git guards changed/);
    } finally {
        if (previous === undefined) delete process.env.AIMHOOMAN_ACTIVE_HOOK;
        else process.env.AIMHOOMAN_ACTIVE_HOOK = previous;
        rmSync(dir, { recursive: true, force: true });
    }
});

test('warnIncompleteOnce prints once per tree and gap, and every time without a tree', () => {
    const dir = freshRepo();
    try {
        const repo = openRepo(dir);
        mkdirSync(repo.stateDir, { recursive: true });
        const scan = { stats: { skipped: { 'size-limit': 1 }, skippedPaths: {} } };
        const first = captureStderr(() => warnIncompleteOnce(repo, 'a'.repeat(40), scan));
        assert.match(first, /scan incomplete/);
        const repeat = captureStderr(() => warnIncompleteOnce(repo, 'a'.repeat(40), scan));
        assert.equal(repeat, '', 'the identical gap stays silent');

        const widened = { stats: { skipped: { 'size-limit': 2 }, skippedPaths: {} } };
        const changed = captureStderr(() => warnIncompleteOnce(repo, 'a'.repeat(40), widened));
        assert.match(changed, /scan incomplete/, 'a different gap prints again');

        const untracked = captureStderr(() => warnIncompleteOnce(repo, null, widened));
        assert.match(untracked, /scan incomplete/, 'no tree sha means no dedup');
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('repairStagedBlocks unstages the blocked paths and reports an emptied index', () => {
    const dir = freshRepo();
    try {
        const repo = openRepo(dir);
        writeFileSync(join(dir, '.claude.json'), '{"session":1}\n');
        writeFileSync(join(dir, 'keep.txt'), 'keep\n');
        git(dir, ['add', '-f', '.claude.json', 'keep.txt']);
        const partial = repairStagedBlocks(repo, [{ path: '.claude.json' }], ['.claude.json']);
        assert.equal(partial.emptied, false, 'other work stays staged, so the commit may proceed');
        assert.deepEqual(partial.collateral, [], 'nothing beyond the blocked path was taken');
        assert.deepEqual(stagedPaths(repo), ['keep.txt']);
        assert.ok(existsSync(join(dir, '.claude.json')), 'the worktree file survives');

        git(dir, ['restore', '--staged', 'keep.txt']);
        git(dir, ['add', '-f', '.claude.json']);
        const emptied = repairStagedBlocks(repo, [{ path: '.claude.json' }], ['.claude.json']);
        assert.equal(emptied.emptied, true, 'the repair removed everything that was staged');
        assert.deepEqual(stagedPaths(repo), []);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('resolveIntroduced separates locally authored tips from imported history', () => {
    const dir = freshRepo();
    try {
        const repo = openRepo(dir);
        const branch = git(dir, ['symbolic-ref', 'HEAD']);
        const parent = git(dir, ['rev-parse', 'HEAD']);
        writeFileSync(join(dir, 'work.txt'), 'work\n');
        git(dir, ['add', 'work.txt']);
        // At the prepared phase a commit Git just wrote is held by no ref yet.
        const head = git(dir, ['commit-tree', git(dir, ['write-tree']), '-p', parent, '-m', 'work']);

        const ordinary = resolveIntroduced(repo, [
            { oldObjectId: parent, newObjectId: head, ref: branch },
        ]);
        assert.equal(ordinary.length, 1);
        const [revision, contexts, authoredLocally] = ordinary[0];
        assert.equal(revision, head);
        assert.equal(authoredLocally, true, 'one new commit on a non-zero tip is locally authored');
        assert.ok(
            contexts.some((context) => context.storedTransition === 'staged'),
            'the direct tip carries the staged review context',
        );

        // A created ref is measured against the gated tips; the ref under
        // review must not vouch for itself, so the whole ancestry is new here.
        const creation = resolveIntroduced(repo, [
            { oldObjectId: '0'.repeat(40), newObjectId: head, ref: branch },
        ], { includeStagedContexts: false });
        assert.deepEqual(creation.map(([oid]) => oid).sort(), [parent, head].sort());
        assert.equal(
            creation.every(([, , local]) => local === true),
            true,
            'commits this identity made, held by no fetch, are read whatever the shape of the update',
        );
        // What a fetch holds is imported history, whoever committed it.
        git(dir, ['update-ref', 'refs/remotes/origin/main', head]);
        const imported = resolveIntroduced(repo, [
            { oldObjectId: '0'.repeat(40), newObjectId: head, ref: branch },
        ], { includeStagedContexts: false });
        assert.equal(imported.every(([, , local]) => local === false), true, 'a branch made from fetched history');
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('resolveIntroduced counts a merge made here and a commit with no history as authored here', () => {
    const dir = freshRepo();
    try {
        const repo = openRepo(dir);
        const branch = git(dir, ['symbolic-ref', 'HEAD']);
        const base = git(dir, ['rev-parse', 'HEAD']);
        const tree = git(dir, ['rev-parse', 'HEAD^{tree}']);
        const side = git(dir, ['commit-tree', tree, '-p', base, '-m', 'side work']);
        git(dir, ['update-ref', 'refs/heads/side', side]);
        // At the prepared phase a commit Git just wrote is held by no ref yet.
        const merge = git(dir, ['commit-tree', tree, '-p', base, '-p', side, '-m', 'merge side']);
        const root = git(dir, ['commit-tree', tree, '-m', 'orphan root']);
        const authored = (update) => new Map(
            resolveIntroduced(repo, [update], { includeStagedContexts: false })
                .map(([oid, , local]) => [oid, local]),
        );
        const mergeUpdate = { oldObjectId: base, newObjectId: merge, ref: branch };
        const rootUpdate = { oldObjectId: '0'.repeat(40), newObjectId: root, ref: 'refs/heads/orphan' };

        const merged = authored(mergeUpdate);
        assert.equal(merged.get(merge), true, 'a merge on the old tip is written here');
        assert.equal(merged.get(side), true, 'a commit this identity made is read when a merge brings it in');
        assert.equal(authored(rootUpdate).get(root), true, 'an initial or orphan commit enters alone');
        assert.equal(authored({ ...mergeUpdate, forced: true }).get(merge), true, 'a forced move is read like any other');

        // A local branch or tag proves nothing: a refused commit can be given one.
        git(dir, ['update-ref', 'refs/heads/keep', merge]);
        git(dir, ['update-ref', 'refs/tags/keep', root]);
        assert.equal(authored(mergeUpdate).get(merge), true, 'a merge a local branch holds');
        assert.equal(authored(rootUpdate).get(root), true, 'a root a tag holds');
        // A fetch into a local branch writes the remote-tracking ref in the same
        // transaction, and a fetch by URL writes FETCH_HEAD alone.
        const fetched = (update, fetchedTips) => new Map(
            resolveIntroduced(repo, [update], { includeStagedContexts: false, fetchedTips })
                .map(([oid, , local]) => [oid, local]),
        );
        assert.equal(fetched(mergeUpdate, [merge]).get(merge), false, 'a merge fetched with it');
        assert.equal(fetched(rootUpdate, [root]).get(root), false, 'a root fetched with it');
        // A clone or a checkout of a fetched branch finds the remote-tracking ref.
        git(dir, ['update-ref', 'refs/remotes/origin/main', merge]);
        git(dir, ['update-ref', 'refs/remotes/origin/pages', root]);
        assert.equal(authored(mergeUpdate).get(merge), false, 'a fast-forward to a fetched merge');
        assert.equal(authored(mergeUpdate).get(side), false, 'the commits a fetched merge brings in are fetched too');
        assert.equal(authored(rootUpdate).get(root), false, 'a branch made from a fetched root');
        // One commit on the old tip counts whatever holds it, while this
        // identity committed it: a refused commit can be given any ref.
        const lone = git(dir, ['commit-tree', tree, '-p', base, '-m', 'one more']);
        const one = { oldObjectId: base, newObjectId: lone, ref: branch };
        git(dir, ['update-ref', 'refs/remotes/origin/one', lone]);
        assert.equal(fetched(one, [lone]).get(lone), true, 'one commit by this identity');
        // Someone else's: a fetch has to hold one commit, while a merge or a
        // root is theirs whatever holds it, since fetched history outlives FETCH_HEAD.
        const mate = (...args) => execFileSync('git', ['commit-tree', tree, ...args], {
            cwd: dir,
            encoding: 'utf8',
            env: { ...process.env, GIT_COMMITTER_NAME: 'Mate', GIT_COMMITTER_EMAIL: 'mate@example.com' },
        }).trim();
        const theirs = mate('-p', base, '-m', 'theirs');
        const single = { oldObjectId: base, newObjectId: theirs, ref: branch };
        assert.equal(authored(single).get(theirs), true, 'nothing fetched holds it');
        git(dir, ['update-ref', 'refs/heads/mine', theirs]);
        assert.equal(authored(single).get(theirs), true, 'a local branch is not a fetch');
        git(dir, ['update-ref', 'refs/remotes/origin/theirs', theirs]);
        assert.equal(authored(single).get(theirs), false, 'a pull of one commit someone else made');
        const theirMerge = mate('-p', base, '-p', side, '-m', 'their merge');
        assert.equal(authored({ oldObjectId: base, newObjectId: theirMerge, ref: branch }).get(theirMerge), false);
        const theirRoot = mate('-m', 'their root');
        assert.equal(authored({ oldObjectId: '0'.repeat(40), newObjectId: theirRoot, ref: 'refs/heads/o' }).get(theirRoot), false);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('authoredHere reads what it cannot place, and lets a fetch decide when there is no identity', () => {
    const dir = freshRepo();
    try {
        const repo = openRepo(dir);
        const zero = '0'.repeat(40);
        const base = git(dir, ['rev-parse', 'HEAD']);
        const tree = git(dir, ['rev-parse', 'HEAD^{tree}']);
        const by = (email, ...args) => execFileSync('git', ['commit-tree', tree, ...args], {
            cwd: dir,
            encoding: 'utf8',
            env: { ...process.env, GIT_COMMITTER_NAME: 'N', GIT_COMMITTER_EMAIL: email },
        }).trim();
        const mine = by('t@t', '-p', base, '-m', 'mine');
        const mine2 = by('t@t', '-p', mine, '-m', 'mine two');
        const theirs = by('mate@example.com', '-p', mine2, '-m', 'theirs');
        const theirs2 = by('mate@example.com', '-p', theirs, '-m', 'theirs two');

        assert.deepEqual(authoredHere(repo, { oldObjectId: base }, [], []), []);
        // Several commits: someone else's committer is enough, this identity's is read.
        assert.deepEqual(authoredHere(repo, { oldObjectId: base }, [mine, mine2, theirs], []), [mine, mine2]);
        // A fetch holds mine and mine2 here, as a pull from another machine would.
        git(dir, ['update-ref', 'refs/remotes/origin/main', mine2]);
        assert.deepEqual(authoredHere(repo, { oldObjectId: zero }, [mine, mine2, theirs], []), []);
        // One commit needs both: the committer and a fetch.
        assert.deepEqual(authoredHere(repo, { oldObjectId: base }, [theirs2], []), [theirs2], 'no fetch holds it');
        assert.deepEqual(authoredHere(repo, { oldObjectId: base }, [theirs2], [theirs2]), []);
        // A commit Git cannot read leaves every committer unread: all of them are read, none skipped.
        const missing = 'c'.repeat(40);
        assert.deepEqual(
            authoredHere(repo, { oldObjectId: zero }, [mine, missing, theirs2], []).sort(),
            [mine, missing, theirs2].sort(),
        );

        // Without a name or an address nothing is told apart by committer, so a fetch decides.
        git(dir, ['config', 'user.useConfigOnly', 'true']);
        git(dir, ['config', 'user.email', '']);
        git(dir, ['config', 'user.name', '']);
        assert.deepEqual(authoredHere(repo, { oldObjectId: base }, [theirs2], []), [theirs2]);
        assert.deepEqual(authoredHere(repo, { oldObjectId: base }, [theirs2], [theirs2]), []);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('scanProposedCommits names an advisory review for a commit made here, once', () => {
    const dir = freshRepo();
    try {
        const repo = openRepo(dir);
        mkdirSync(repo.stateDir, { recursive: true });
        writeFileSync(join(dir, 'AGENTS.md'), '# Agent instructions\n');
        git(dir, ['add', 'AGENTS.md']);
        // At the prepared phase a commit Git just wrote is on no branch yet.
        const tree = git(dir, ['write-tree']);
        const head = git(dir, ['commit-tree', tree, '-p', 'HEAD', '-m', 'agents']);
        const context = [{ head, storedTransition: head, scanTransition: head }];
        const notice = (authoredLocally, options = {}) => {
            let code;
            const stderr = captureStderr(() => {
                code = scanProposedCommits(repo, [[head, context, authoredLocally]], { limits: {}, rejectNote: null, ...options });
            });
            assert.equal(code, 0, stderr);
            return stderr;
        };
        assert.match(notice(true), /REVIEW +generic\.agent-instructions/);
        assert.equal(notice(false), '', 'a commit from elsewhere is not the developer\'s to review');
        assert.match(notice(true, { afterPrecommit: true }), /REVIEW/, 'no hook printed it');
        recordReviewsShown(repo, tree);
        assert.equal(notice(true, { afterPrecommit: true }), '', 'a hook already named this tree');
        recordReviewsShown(repo, 'another tree');
        git(dir, ['update-ref', 'refs/heads/held', head]);
        assert.equal(notice(true, { afterPrecommit: true }), '', 'a branch already holds this commit');
        assert.equal(notice(true, { printReviews: false }), '');
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('scanProposedCommits vetoes residue with the caller note and warns on a size-limit gap', () => {
    const dir = freshRepo();
    try {
        const repo = openRepo(dir);
        mkdirSync(repo.stateDir, { recursive: true });
        writeFileSync(join(dir, '.claude.json'), '{"session":1}\n');
        git(dir, ['add', '-f', '.claude.json']);
        git(dir, ['commit', '-q', '-m', 'residue']);
        const residue = git(dir, ['rev-parse', 'HEAD']);
        const context = (oid) => [{ head: oid, storedTransition: oid, scanTransition: oid }];

        let code;
        const vetoed = captureStderr(() => {
            code = scanProposedCommits(repo, [[residue, context(residue), true]], {
                limits: {},
                rejectNote: (revision) => `stopped ${revision}\n`,
            });
        });
        assert.equal(code, 10);
        assert.match(vetoed, /claude\.session-state/);
        assert.ok(vetoed.includes(`stopped ${residue}`), 'the caller note prints after the findings');

        git(dir, ['reset', '--hard', '-q', 'HEAD~1']);
        writeFileSync(join(dir, 'big.txt'), 'x'.repeat(4096));
        git(dir, ['add', 'big.txt']);
        git(dir, ['commit', '-q', '-m', 'big clean file']);
        const oversized = git(dir, ['rev-parse', 'HEAD']);
        let warnedCode;
        const warned = captureStderr(() => {
            warnedCode = scanProposedCommits(repo, [[oversized, context(oversized), true]], {
                limits: { maxFileBytes: 16 },
                rejectNote: null,
            });
        });
        assert.equal(warnedCode, 0, 'a size-limit-only gap warns and continues on clean');
        assert.match(warned, /scan incomplete/);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('warnIncompleteOnce creates stateDir when missing (global-hooks clone)', () => {
    const dir = freshRepo();
    try {
        const repo = openRepo(dir);
        assert.equal(existsSync(repo.stateDir), false);
        const scan = { stats: { skipped: { 'size-limit': 1 }, skippedPaths: {} } };
        const first = captureStderr(() => warnIncompleteOnce(repo, 'b'.repeat(40), scan));
        assert.match(first, /scan incomplete/);
        assert.equal(existsSync(join(repo.stateDir, 'incomplete-notice.json')), true);
        const second = captureStderr(() => warnIncompleteOnce(repo, 'b'.repeat(40), scan));
        assert.equal(second, '', 'second warning for the same tree must be deduplicated');
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('scanProposedCommits deduplicates refused-commits entries and suppresses commitTree stderr', () => {
    const dir = freshRepo();
    try {
        const repo = openRepo(dir);
        writeFileSync(join(dir, '.claude.json'), '{"session":1}\n');
        git(dir, ['add', '-f', '.claude.json']);
        git(dir, ['commit', '-q', '-m', 'residue']);
        const residue = git(dir, ['rev-parse', 'HEAD']);
        const context = [{ head: residue, storedTransition: residue, scanTransition: residue }];

        for (let i = 0; i < 3; i += 1) {
            let code;
            captureStderr(() => {
                code = scanProposedCommits(repo, [[residue, context, true]], {
                    limits: {},
                    afterPrecommit: true,
                    rejectNote: null,
                });
            });
            assert.equal(code, 10);
        }
        const ledger = readFileSync(join(repo.stateDir, 'refused-commits'), 'utf8').trim().split('\n');
        assert.deepEqual(ledger, [residue], 'refused-commits must not append duplicate SHAs');

        // Stale alternates make git write to stderr on rev-parse; commitTree must not leak it.
        git(dir, ['reset', '--hard', '-q', 'HEAD~1']);
        writeFileSync(join(dir, 'AGENTS.md'), '# instructions\n');
        git(dir, ['add', 'AGENTS.md']);
        git(dir, ['commit', '-q', '-m', 'agents']);
        const agents = git(dir, ['rev-parse', 'HEAD']);
        writeFileSync(join(dir, '.git', 'objects', 'info', 'alternates'), `${join(dir, 'gone', 'objects')}\n`);
        const out = captureStderr(() => {
            scanProposedCommits(repo, [[agents, [{ head: agents, storedTransition: agents, scanTransition: agents }], true]], {
                limits: {},
                afterPrecommit: true,
                rejectNote: null,
            });
        });
        assert.doesNotMatch(out, /alternates|object directory .* does not exist/i);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});
