import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, existsSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { openRepo, stagedPaths, stagedTreeSha, unbornHead } from '../src/gitx.mjs';
import { saveConfig, saveOverrides } from '../src/state.mjs';
import {
    authoredHere,
    dispatchHooksChanged,
    precommitCleanMatches,
    receivedHere,
    recordPrecommitClean,
    recordReviewsShown,
    repairStagedBlocks,
    resolveIntroduced,
    scanProposedCommits,
    warnIncompleteOnce,
} from '../src/guard.mjs';

// What a fetch writes into the reflog of a remote-tracking ref; one made without it was made by hand.
const FETCHED = 'fetch origin: fast-forward';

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
        git(dir, ['update-ref', '-m', FETCHED, 'refs/remotes/origin/main', head]);
        const imported = resolveIntroduced(repo, [
            { oldObjectId: '0'.repeat(40), newObjectId: head, ref: branch },
        ], { includeStagedContexts: false });
        assert.equal(imported.every(([, , local]) => local === false), true, 'a branch made from fetched history');
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('resolveIntroduced lets a review name the tip a ref held or HEAD, not only the new tip', () => {
    const dir = freshRepo();
    try {
        const repo = openRepo(dir);
        const branch = git(dir, ['symbolic-ref', 'HEAD']);
        const parent = git(dir, ['rev-parse', 'HEAD']);
        const tree = git(dir, ['rev-parse', 'HEAD^{tree}']);
        const side = git(dir, ['commit-tree', tree, '-p', parent, '-m', 'side work']);
        const tip = git(dir, ['commit-tree', tree, '-p', side, '-m', 'more work']);
        git(dir, ['update-ref', 'refs/heads/other', side]);
        const headsOf = (update, introduced) => {
            const [, contexts] = resolveIntroduced(repo, [update], { includeStagedContexts: false })
                .find(([revision]) => revision === introduced);
            assert.ok(contexts.every((context) => (
                context.storedTransition === introduced && context.scanTransition === introduced
            )));
            return contexts.map((context) => context.head);
        };
        // A new tip is written again each time a merge or a rebase is tried; the others stay.
        assert.deepEqual(headsOf({ oldObjectId: parent, newObjectId: tip, ref: branch }, side), [tip, parent]);
        assert.deepEqual(headsOf({ oldObjectId: '0'.repeat(40), newObjectId: tip, ref: 'refs/heads/new' }, tip), [tip, parent]);
        assert.deepEqual(headsOf({ oldObjectId: side, newObjectId: tip, ref: 'refs/heads/other' }, tip), [tip, side, parent]);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('resolveIntroduced offers the staged review to an amend by the tip it replaces and the parent, and to nothing else', () => {
    const dir = freshRepo();
    try {
        const repo = openRepo(dir);
        const branch = git(dir, ['symbolic-ref', 'HEAD']);
        const parent = git(dir, ['rev-parse', 'HEAD']);
        const tree = git(dir, ['rev-parse', 'HEAD^{tree}']);
        const made = git(dir, ['commit-tree', tree, '-p', parent, '-m', 'made']);
        const amended = git(dir, ['commit-tree', tree, '-p', parent, '-m', 'made, reworded']);
        const other = git(dir, ['commit-tree', tree, '-m', 'a root commit']);
        const stagedHeads = (update) => resolveIntroduced(repo, [update])
            .find(([revision]) => revision === update.newObjectId)[1]
            .filter((context) => context.storedTransition === 'staged')
            .map((context) => context.head);
        // A commit made on top of the tip is built from what the index held there.
        assert.deepEqual(stagedHeads({ oldObjectId: parent, newObjectId: made, ref: branch }), [parent]);
        // An amend rests on the parent of the tip it replaces: a review names either.
        assert.deepEqual(stagedHeads({ oldObjectId: made, newObjectId: amended, ref: branch }), [made, parent]);
        // A commit with other parents, or none, is built on nothing the old tip held.
        const grafted = git(dir, ['commit-tree', tree, '-p', made, '-p', other, '-m', 'merge']);
        assert.deepEqual(stagedHeads({ oldObjectId: made, newObjectId: grafted, ref: branch }), [made]);
        assert.deepEqual(stagedHeads({ oldObjectId: made, newObjectId: other, ref: branch }), []);
        assert.deepEqual(stagedHeads({ oldObjectId: other, newObjectId: made, ref: branch }), []);
        // Nothing to replace on a new branch.
        assert.deepEqual(stagedHeads({ oldObjectId: '0'.repeat(40), newObjectId: amended, ref: 'refs/heads/new' }), []);
        // A root rests on nothing: an amend of one names the tip it replaces or the empty history.
        const reworded = git(dir, ['commit-tree', tree, '-m', 'a root commit, reworded']);
        assert.deepEqual(stagedHeads({ oldObjectId: other, newObjectId: reworded, ref: branch }), [other, '0'.repeat(40)]);
        // The first commit of a branch that HEAD names has no tip to name; another new ref does not get one.
        assert.deepEqual(stagedHeads({ oldObjectId: '0'.repeat(40), newObjectId: other, ref: 'refs/heads/new' }), []);
        assert.deepEqual(stagedHeads({ oldObjectId: '0'.repeat(40), newObjectId: other, ref: branch }), []);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('unbornHead names the empty history only while the branch HEAD names has no commit', () => {
    const dir = mkdtempSync(join(tmpdir(), 'aim-guard-'));
    try {
        execFileSync('git', ['init', '-q'], { cwd: dir });
        execFileSync('git', ['config', 'user.email', 't@t'], { cwd: dir });
        execFileSync('git', ['config', 'user.name', 't'], { cwd: dir });
        const repo = openRepo(dir);
        assert.equal(unbornHead(repo), '0'.repeat(40));
        writeFileSync(join(dir, 'a.txt'), 'a\n');
        git(dir, ['add', 'a.txt']);
        git(dir, ['commit', '-q', '-m', 'first']);
        assert.equal(unbornHead(repo), null);
        // A branch of its own that holds nothing yet is the case again, whatever else the repository holds.
        git(dir, ['checkout', '-q', '--orphan', 'fresh']);
        assert.equal(unbornHead(repo), '0'.repeat(40));
        // A detached HEAD whose commit is missing is damage, not the first commit of a branch.
        writeFileSync(join(dir, '.git', 'HEAD'), `${'1'.repeat(40)}\n`);
        assert.equal(unbornHead(repo), null);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('resolveIntroduced offers the staged review to the first commit of the branch HEAD names, and to no other', () => {
    const dir = mkdtempSync(join(tmpdir(), 'aim-guard-'));
    try {
        execFileSync('git', ['init', '-q'], { cwd: dir });
        execFileSync('git', ['config', 'user.email', 't@t'], { cwd: dir });
        execFileSync('git', ['config', 'user.name', 't'], { cwd: dir });
        const repo = openRepo(dir);
        const branch = git(dir, ['symbolic-ref', 'HEAD']);
        const tree = git(dir, ['write-tree']);
        const root = git(dir, ['commit-tree', tree, '-m', 'first']);
        const child = git(dir, ['commit-tree', tree, '-p', root, '-m', 'second']);
        const zeros = '0'.repeat(40);
        const stagedHeads = (update) => resolveIntroduced(repo, [update])
            .find(([revision]) => revision === update.newObjectId)[1]
            .filter((context) => context.storedTransition === 'staged')
            .map((context) => context.head);
        assert.deepEqual(stagedHeads({ oldObjectId: zeros, newObjectId: root, ref: branch }), [zeros]);
        assert.deepEqual(stagedHeads({ oldObjectId: zeros, newObjectId: root, ref: 'refs/heads/other' }), []);
        assert.deepEqual(stagedHeads({ oldObjectId: zeros, newObjectId: child, ref: branch }), [], 'a tip with history is received, not first');
        // Once the branch has a commit, a root made for it is no first commit, nor is one for a new ref.
        git(dir, ['update-ref', branch, root]);
        const orphan = git(dir, ['commit-tree', tree, '-m', 'an orphan']);
        assert.deepEqual(stagedHeads({ oldObjectId: zeros, newObjectId: orphan, ref: branch }), []);
        assert.deepEqual(stagedHeads({ oldObjectId: zeros, newObjectId: orphan, ref: 'refs/heads/other' }), []);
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
        git(dir, ['update-ref', '-m', FETCHED, 'refs/remotes/origin/main', merge]);
        git(dir, ['update-ref', '-m', FETCHED, 'refs/remotes/origin/pages', root]);
        assert.equal(authored(mergeUpdate).get(merge), false, 'a fast-forward to a fetched merge');
        assert.equal(authored(mergeUpdate).get(side), false, 'the commits a fetched merge brings in are fetched too');
        assert.equal(authored(rootUpdate).get(root), false, 'a branch made from a fetched root');
        // One commit on the old tip counts whatever holds it, while this
        // identity committed it: a refused commit can be given any ref.
        const lone = git(dir, ['commit-tree', tree, '-p', base, '-m', 'one more']);
        const one = { oldObjectId: base, newObjectId: lone, ref: branch };
        git(dir, ['update-ref', '-m', FETCHED, 'refs/remotes/origin/one', lone]);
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
        git(dir, ['update-ref', '-m', FETCHED, 'refs/remotes/origin/theirs', theirs]);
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
        git(dir, ['update-ref', '-m', FETCHED, 'refs/remotes/origin/main', mine2]);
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

// A commit someone else made: the tree carries a path the profiles keep out.
function commitBy(dir, email, parent, files, message) {
    const index = join(dir, '.git', 'received-index');
    const env = {
        ...process.env,
        GIT_INDEX_FILE: index,
        GIT_COMMITTER_NAME: 'N',
        GIT_COMMITTER_EMAIL: email,
        GIT_AUTHOR_NAME: 'N',
        GIT_AUTHOR_EMAIL: email,
    };
    try {
        execFileSync('git', ['read-tree', parent], { cwd: dir, env });
        for (const [path, text] of Object.entries(files)) {
            const blob = execFileSync('git', ['hash-object', '-w', '--stdin'], { cwd: dir, env, input: text, encoding: 'utf8' }).trim();
            execFileSync('git', ['update-index', '--add', '--cacheinfo', `100644,${blob},${path}`], { cwd: dir, env });
        }
        const tree = execFileSync('git', ['write-tree'], { cwd: dir, env, encoding: 'utf8' }).trim();
        return execFileSync('git', ['commit-tree', tree, '-p', parent, '-m', message], { cwd: dir, env, encoding: 'utf8' }).trim();
    } finally {
        rmSync(index, { force: true });
    }
}

test('receivedHere names the commits someone else made that a fetch holds, and no others', () => {
    const dir = freshRepo();
    try {
        const repo = openRepo(dir);
        const base = git(dir, ['rev-parse', 'HEAD']);
        const mine = commitBy(dir, 't@t', base, { 'a.txt': 'a\n' }, 'mine');
        const theirs = commitBy(dir, 'mate@example.com', mine, { 'b.txt': 'b\n' }, 'theirs');
        const theirs2 = commitBy(dir, 'mate@example.com', theirs, { 'c.txt': 'c\n' }, 'theirs two');
        const introduced = [mine, theirs, theirs2];
        const received = (fetchedTips = [], oldObjectId = base) => [...receivedHere(repo, { oldObjectId }, introduced, fetchedTips)].sort();

        assert.deepEqual(received(), [], 'nothing fetched holds them');
        assert.deepEqual([...receivedHere(repo, { oldObjectId: base }, [], [])], []);
        git(dir, ['update-ref', 'refs/heads/mine', theirs2]);
        assert.deepEqual(received(), [], 'a local branch is not a fetch');
        git(dir, ['update-ref', '-m', FETCHED, 'refs/remotes/origin/main', theirs2]);
        assert.deepEqual(received(), [theirs, theirs2].sort(), 'this identity\'s own commit is not received, even held');
        assert.deepEqual(received([], '0'.repeat(40)), [theirs, theirs2].sort(), 'a creation reads the same');
        git(dir, ['update-ref', '-d', 'refs/remotes/origin/main']);
        assert.deepEqual(received([theirs]), [theirs], 'a tip of the same transaction counts as a fetch');

        // Without a name or an address nothing is told apart by committer, so a fetch decides.
        git(dir, ['config', 'user.useConfigOnly', 'true']);
        git(dir, ['config', 'user.email', '']);
        git(dir, ['config', 'user.name', '']);
        assert.deepEqual(received([theirs2]), [mine, theirs, theirs2].sort());
        assert.deepEqual(received(), []);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('resolveIntroduced calls a commit received by who made it and what holds it, whatever the shape of the update', () => {
    const dir = freshRepo();
    try {
        const repo = openRepo(dir);
        const branch = git(dir, ['symbolic-ref', 'HEAD']);
        const base = git(dir, ['rev-parse', 'HEAD']);
        const mine = commitBy(dir, 't@t', base, { 'a.txt': 'a\n' }, 'mine');
        const theirs = commitBy(dir, 'mate@example.com', mine, { 'b.txt': 'b\n' }, 'theirs');
        const more = commitBy(dir, 'mate@example.com', theirs, { 'c.txt': 'c\n' }, 'more');
        const flags = (oldObjectId, newObjectId, options = {}) => new Map(resolveIntroduced(
            repo,
            [{ oldObjectId, newObjectId, ref: branch }],
            { includeStagedContexts: false, ...options },
        ).map(([oid, , authored, received]) => [oid, { authored, received }]));
        const both = (authored, received) => ({ authored, received });

        // Nothing fetched holds them: nobody here received anything.
        const unfetched = flags(base, more);
        assert.deepEqual([...unfetched.values()].map((flag) => flag.received), [false, false, false]);
        git(dir, ['update-ref', '-m', FETCHED, 'refs/remotes/origin/main', more]);

        // A teammate's commit is received alone or in a row; the same address on another machine never is.
        assert.deepEqual(flags(mine, theirs).get(theirs), both(false, true), 'one commit');
        assert.deepEqual(flags(base, more).get(theirs), both(false, true), 'one of several');
        assert.deepEqual(flags(base, more).get(more), both(false, true));
        assert.deepEqual(flags(base, mine).get(mine), both(true, false), 'one commit of mine that a fetch holds');
        assert.deepEqual(flags(base, more).get(mine), both(false, false), 'one of several of mine that a fetch holds');

        // What this clone refused keeps its place, whoever made it.
        mkdirSync(repo.stateDir, { recursive: true });
        writeFileSync(join(repo.stateDir, 'refused-commits'), `${theirs}\n`);
        assert.deepEqual(flags(mine, theirs).get(theirs), both(true, false), 'one commit');
        assert.deepEqual(flags(base, more).get(theirs), both(true, false), 'one of several');
        // An update that asks for no authorship tells nothing.
        assert.deepEqual(flags(base, more, { authorship: false }).get(more), both(false, false));
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('resolveIntroduced for a push reads a commit unless someone else made it and a fetch holds it', () => {
    const dir = freshRepo();
    try {
        const repo = openRepo(dir);
        const base = git(dir, ['rev-parse', 'HEAD']);
        const mine = commitBy(dir, 't@t', base, { 'a.txt': 'a\n' }, 'mine');
        const theirs = commitBy(dir, 'mate@example.com', base, { 'b.txt': 'b\n' }, 'theirs');
        const merge = commitBy(dir, 't@t', mine, { 'm.txt': 'm\n' }, 'on top');
        const flags = (tip) => new Map(resolveIntroduced(repo, [{
            oldObjectId: '0'.repeat(40), newObjectId: tip, ref: 'refs/heads/topic', source: 'topic',
        }], { includeStagedContexts: false, authorship: 'received' }).map(([oid, , local]) => [oid, local]));

        assert.equal(flags(theirs).get(theirs), true, 'no fetch holds it: the developer answers for it');
        git(dir, ['update-ref', '-m', FETCHED, 'refs/remotes/origin/main', theirs]);
        assert.equal(flags(theirs).get(theirs), false, 'someone else made it and a remote holds it');
        assert.equal(flags(merge).get(mine), true, 'a commit by this identity is read');
        git(dir, ['update-ref', '-m', FETCHED, 'refs/remotes/origin/mine', mine]);
        assert.equal(flags(merge).get(mine), true, 'even when a remote holds it');
        // A refused commit keeps its place in the ledger whoever committed it.
        mkdirSync(repo.stateDir, { recursive: true });
        writeFileSync(join(repo.stateDir, 'refused-commits'), `${theirs}\n`);
        assert.equal(flags(theirs).get(theirs), true);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('scanProposedCommits reads on past received commits that a review acknowledges, and stops at a gap', () => {
    const dir = freshRepo();
    try {
        const repo = openRepo(dir);
        mkdirSync(repo.stateDir, { recursive: true });
        saveConfig(repo.stateDir, { profile: 'strict' });
        const base = git(dir, ['rev-parse', 'HEAD']);
        const one = commitBy(dir, 'mate@example.com', base, { 'AGENTS.md': 'one\n' }, 'rules, one');
        const two = commitBy(dir, 'mate@example.com', one, { 'AGENTS.md': 'two\n' }, 'rules, two');
        const three = commitBy(dir, 'mate@example.com', two, { '.claude/settings.local.json': '{}\n' }, 'settings');
        git(dir, ['update-ref', '-m', FETCHED, 'refs/remotes/origin/main', three]);
        const scan = (revisions, options = {}) => {
            let code;
            const stderr = captureStderr(() => {
                code = scanProposedCommits(repo, revisions.map((revision) => [
                    revision, [{ head: revision, storedTransition: revision, scanTransition: revision }], false,
                ]), {
                    limits: {}, afterPrecommit: true, receivedAdvisory: true, rejectNote: (revision) => `stopped ${revision}\n`, ...options,
                });
            });
            return { code, stderr, named: [...stderr.matchAll(/BLOCK +\S+ \[commit ([0-9a-f]{12})\]/g)].map((found) => found[1]) };
        };
        // A refusal that a review answers reads on, so one retry covers every such commit.
        const reviewed = scan([one, two]);
        assert.equal(reviewed.code, 10, reviewed.stderr);
        assert.deepEqual(reviewed.named, [one.slice(0, 12), two.slice(0, 12)]);
        assert.equal(reviewed.stderr.split(`stopped ${one}`).length - 1, 1, 'the note comes once, for the first');
        assert.equal(reviewed.stderr.includes(`stopped ${two}`), false);
        // One that only an allow answers ends the read: nothing the review above names is lost, and
        // the rest is read again after the allow.
        const mixed = scan([one, three, two]);
        assert.equal(mixed.code, 10, mixed.stderr);
        assert.deepEqual(mixed.named, [one.slice(0, 12), three.slice(0, 12)]);
        // A scan with a gap says so and stops, as before.
        const gap = scan([one, two], { limits: { maxTotalBytes: 1 } });
        assert.equal(gap.named.length, 1, gap.stderr);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('scanProposedCommits names what a commit received from elsewhere carries, and only off strict', () => {
    const dir = freshRepo();
    try {
        const repo = openRepo(dir);
        mkdirSync(repo.stateDir, { recursive: true });
        const base = git(dir, ['rev-parse', 'HEAD']);
        const received = commitBy(dir, 'mate@example.com', base, { '.claude/settings.local.json': '{}\n' }, 'settings by mistake');
        const context = [{ head: received, storedTransition: received, scanTransition: received }];
        const scan = (authoredLocally, options = {}) => {
            let code;
            const stderr = captureStderr(() => {
                code = scanProposedCommits(repo, [[received, context, authoredLocally]], {
                    limits: {},
                    afterPrecommit: true,
                    rejectNote: (revision) => `stopped ${revision}\n`,
                    ...options,
                });
            });
            return { code, stderr };
        };

        git(dir, ['update-ref', '-m', FETCHED, 'refs/remotes/origin/main', received]);
        const named = scan(false, { receivedAdvisory: true });
        assert.equal(named.code, 0, named.stderr);
        assert.match(named.stderr, /came in from elsewhere/);
        assert.match(named.stderr, /REVIEW +claude\.local-settings \[commit /);
        assert.match(named.stderr, /1 finding: 0 blocks, 1 review/);
        assert.doesNotMatch(named.stderr, /BLOCK|fix:|stopped /);
        assert.equal(scan(false).code, 10, 'a guard that does not ask for it keeps the veto');
        // The fourth element says whether it came in from elsewhere: a commit that is neither written
        // here nor received (the same address on another machine) keeps the veto.
        const tuple = (receivedFlag) => {
            let code;
            const stderr = captureStderr(() => {
                code = scanProposedCommits(repo, [[received, context, false, receivedFlag]], {
                    limits: {}, afterPrecommit: true, receivedAdvisory: true,
                });
            });
            return { code, stderr };
        };
        assert.equal(tuple(true).code, 0);
        assert.equal(tuple(false).code, 10, 'not received: stopped');
        assert.match(tuple(false).stderr, /made elsewhere and can only be changed there/);
        assert.equal(scan(true, { receivedAdvisory: true }).code, 10, 'a commit made here is refused');

        // The size of the scan budget does not turn a received commit into a pass: a gap still stops.
        const gap = scan(false, { receivedAdvisory: true, limits: { maxTotalBytes: 1 } });
        assert.equal(gap.code, 31, gap.stderr);

        git(dir, ['update-ref', '-d', 'refs/remotes/origin/main']);
        assert.equal(scan(false, { receivedAdvisory: true }).code, 10, 'nothing fetched holds it, so it is not taken as received');

        git(dir, ['update-ref', '-m', FETCHED, 'refs/remotes/origin/main', received]);
        saveConfig(repo.stateDir, { profile: 'strict' });
        const refused = scan(false, { receivedAdvisory: true });
        assert.equal(refused.code, 10);
        assert.match(refused.stderr, /BLOCK +claude\.local-settings/);
        assert.match(refused.stderr, /made elsewhere and can only be changed there; 'aimhooman allow <path>' lets a path through here/);
        assert.doesNotMatch(refused.stderr, /fix:/, 'the repair advice assumes a staged path');
        assert.ok(refused.stderr.includes(`stopped ${received}`));
        const mine = scan(true, { receivedAdvisory: true });
        assert.equal(mine.code, 10);
        assert.match(mine.stderr, /fix: git restore --staged/, 'a commit made here keeps its repair advice');
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('precommit-clean invalidates when HEAD, overrides.json, or local rules change', () => {
    const dir = freshRepo();
    try {
        const repo = openRepo(dir);
        mkdirSync(repo.stateDir, { recursive: true });
        writeFileSync(join(dir, 'work.txt'), 'work\n');
        git(dir, ['add', 'work.txt']);
        const treeSha = stagedTreeSha(repo);

        recordPrecommitClean(repo, 'clean');
        assert.equal(precommitCleanMatches(repo, treeSha, 'clean'), true);

        // Moving HEAD (even with an identical tree) invalidates the clean marker.
        const headTree = git(dir, ['rev-parse', 'HEAD^{tree}']);
        const parent = git(dir, ['rev-parse', 'HEAD']);
        const nextHead = git(dir, ['commit-tree', headTree, '-p', parent, '-m', 'empty move']);
        git(dir, ['update-ref', 'HEAD', nextHead]);
        assert.equal(precommitCleanMatches(repo, treeSha, 'clean'), false);

        recordPrecommitClean(repo, 'clean');
        assert.equal(precommitCleanMatches(repo, treeSha, 'clean'), true);

        // Changing overrides.json invalidates the clean marker.
        saveOverrides(repo.stateDir, { allow: [{ target: 'README.md' }], deny: [] });
        assert.equal(precommitCleanMatches(repo, treeSha, 'clean'), false);

        recordPrecommitClean(repo, 'clean');
        assert.equal(precommitCleanMatches(repo, treeSha, 'clean'), true);

        // Adding or modifying a local rule pack invalidates the clean marker.
        mkdirSync(join(repo.stateDir, 'rules'), { recursive: true });
        writeFileSync(join(repo.stateDir, 'rules', 'custom.json'), '[]\n');
        assert.equal(precommitCleanMatches(repo, treeSha, 'clean'), false);

        recordPrecommitClean(repo, 'clean');
        assert.equal(precommitCleanMatches(repo, treeSha, 'clean'), true);

        // Creating MERGE_HEAD invalidates a non-merge clean marker with the same HEAD and tree.
        writeFileSync(join(repo.gitDir, 'MERGE_HEAD'), `${nextHead}\n`);
        assert.equal(precommitCleanMatches(repo, treeSha, 'clean'), false);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('reviews-shown.json is removed only when its recorded tree matches the scanned commit tree', () => {
    const dir = freshRepo();
    try {
        const repo = openRepo(dir);
        mkdirSync(repo.stateDir, { recursive: true });
        saveConfig(repo.stateDir, { profile: 'clean' });
        const base = git(dir, ['rev-parse', 'HEAD']);
        const c1 = commitBy(dir, 't@t', base, { 'AGENTS.md': '# one\n' }, 'review one');
        const c2 = commitBy(dir, 't@t', base, { 'AGENTS.md': '# one\n', 'extra.txt': 'x\n' }, 'review two');
        const t1 = git(dir, ['rev-parse', `${c1}^{tree}`]);
        const shownPath = join(repo.stateDir, 'reviews-shown.json');

        recordReviewsShown(repo, t1);
        assert.equal(existsSync(shownPath), true);

        const mismatched = captureStderr(() => {
            assert.equal(scanProposedCommits(repo, [[c2, [], true]], { afterPrecommit: true }), 0);
        });
        assert.match(mismatched, /REVIEW +generic\.agent-instructions/);
        assert.equal(existsSync(shownPath), true, 'mismatched tree must preserve reviews-shown.json');

        const matched = captureStderr(() => {
            assert.equal(scanProposedCommits(repo, [[c1, [], true]], { afterPrecommit: true }), 0);
        });
        assert.equal(matched, '');
        assert.equal(existsSync(shownPath), false, 'matching tree consumes and removes reviews-shown.json');
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('refused-commits retention stays bounded to 1000 entries and keeps the newest commits', () => {
    const dir = freshRepo();
    try {
        const repo = openRepo(dir);
        mkdirSync(repo.stateDir, { recursive: true });
        saveConfig(repo.stateDir, { profile: 'strict' });
        const refusedPath = join(repo.stateDir, 'refused-commits');
        const prior = Array.from({ length: 1005 }, (_, index) => `${String(index).padStart(40, '0')}`);
        writeFileSync(refusedPath, `${prior.join('\n')}\n`);

        const base = git(dir, ['rev-parse', 'HEAD']);
        const bad = commitBy(dir, 't@t', base, { '.claude/settings.local.json': '{}\n' }, 'bad commit');
        captureStderr(() => {
            assert.equal(scanProposedCommits(repo, [[bad, [], true]], { afterPrecommit: true }), 10);
        });

        const stored = readFileSync(refusedPath, 'utf8').trim().split('\n');
        assert.equal(stored.length, 1000);
        assert.equal(stored[0], prior[6]);
        assert.equal(stored.includes(prior[0]), false);
        assert.equal(stored.includes(prior[5]), false);
        assert.equal(stored.at(-1), bad);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});
