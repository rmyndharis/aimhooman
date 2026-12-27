import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const CLI = join(process.cwd(), 'bin/aimhooman.mjs');
const ARTIFACT = '.claude/settings.local.json';

function git(cwd, args) {
    return execFileSync('git', args, { cwd, encoding: 'utf8' }).trim();
}

function run(cwd, args, env = {}) {
    return spawnSync('git', args, { cwd, encoding: 'utf8', env: { ...process.env, ...env } });
}

function aimhooman(cwd, args, env = {}) {
    return spawnSync(process.execPath, [CLI, ...args], { cwd, encoding: 'utf8', env: { ...process.env, ...env } });
}

// A remote, a teammate's clone of it, and a clone with the guards installed (with no
// profile named, the one the project's policy asks for). files are committed with the
// first commit, so the clone starts out holding them.
function team(profile, files = {}) {
    const base = mkdtempSync(join(tmpdir(), 'aim-received-'));
    const remote = join(base, 'remote.git');
    git(base, ['init', '-q', '--bare', remote]);
    git(remote, ['symbolic-ref', 'HEAD', 'refs/heads/main']);
    const mate = join(base, 'mate');
    mkdirSync(mate);
    git(mate, ['init', '-q']);
    git(mate, ['checkout', '-q', '-b', 'main']);
    git(mate, ['config', 'user.email', 'mate@example.invalid']);
    git(mate, ['config', 'user.name', 'Mate']);
    git(mate, ['remote', 'add', 'origin', remote]);
    writeFileSync(join(mate, 'README.md'), 'base\n');
    writeFileSync(join(mate, 'shared.txt'), 'one\n');
    for (const [name, text] of Object.entries(files)) writeFileSync(join(mate, name), text);
    git(mate, ['add', 'README.md', 'shared.txt', ...Object.keys(files)]);
    git(mate, ['commit', '-q', '-m', 'base']);
    git(mate, ['push', '-q', '-u', 'origin', 'main']);
    const me = join(base, 'me');
    git(base, ['clone', '-q', remote, me]);
    git(me, ['config', 'user.email', 'me@example.invalid']);
    git(me, ['config', 'user.name', 'Me']);
    const init = aimhooman(me, profile ? ['init', '--profile', profile] : ['init']);
    assert.equal(init.status, 0, init.stderr);
    return { base, remote, mate, me };
}

// The teammate commits a path the guards keep out, then ordinary work on top.
function mateAddsArtifact(mate, { remove = false } = {}) {
    mkdirSync(join(mate, '.claude'), { recursive: true });
    writeFileSync(join(mate, ARTIFACT), '{}\n');
    writeFileSync(join(mate, 'feature.js'), 'feature\n');
    git(mate, ['add', '-f', ARTIFACT, 'feature.js']);
    git(mate, ['commit', '-q', '-m', 'feature']);
    if (remove) {
        git(mate, ['rm', '-q', '--cached', ARTIFACT]);
        git(mate, ['commit', '-q', '-m', 'drop local settings']);
    }
    writeFileSync(join(mate, 'more.js'), 'more\n');
    git(mate, ['add', 'more.js']);
    git(mate, ['commit', '-q', '-m', 'more']);
    git(mate, ['push', '-q', 'origin', 'main']);
}

function tracked(dir, path) {
    return git(dir, ['ls-tree', '-r', '--name-only', 'HEAD']).split('\n').includes(path);
}

for (const profile of ['clean', 'compliance']) {
    test(`${profile}: a pull over history that carries a blocked path goes through and names it`, () => {
        const { base, mate, me } = team(profile);
        try {
            mateAddsArtifact(mate);
            const before = git(me, ['rev-parse', 'HEAD']);
            const pull = run(me, ['pull', '--ff-only']);
            assert.equal(pull.status, 0, pull.stderr);
            assert.notEqual(git(me, ['rev-parse', 'HEAD']), before, 'the branch moved');
            assert.equal(tracked(me, ARTIFACT), true);
            assert.equal(git(me, ['status', '--porcelain']), '', 'no half-written tree is left behind');
            assert.match(pull.stderr, /came in from elsewhere/);
            assert.match(pull.stderr, /REVIEW +claude\.local-settings/);
            assert.doesNotMatch(pull.stderr, /BLOCK|fix: |rejected before refs changed/);
        } finally {
            rmSync(base, { recursive: true, force: true });
        }
    });
}

test('clean: a pull passes history that added a blocked path and removed it again', () => {
    const { base, mate, me } = team('clean');
    try {
        mateAddsArtifact(mate, { remove: true });
        const pull = run(me, ['pull', '--ff-only']);
        assert.equal(pull.status, 0, pull.stderr);
        assert.equal(tracked(me, ARTIFACT), false);
        assert.match(pull.stderr, /claude\.local-settings/, 'the commit that added it is named');
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('strict: the same pull is refused, without advice that cannot apply, and allow lets it in', () => {
    const { base, mate, me } = team('strict');
    try {
        mateAddsArtifact(mate);
        const before = git(me, ['rev-parse', 'HEAD']);
        const refused = run(me, ['pull', '--ff-only']);
        assert.notEqual(refused.status, 0);
        assert.equal(git(me, ['rev-parse', 'HEAD']), before, 'the branch did not move');
        assert.match(refused.stderr, /BLOCK +claude\.local-settings/);
        assert.match(refused.stderr, /made elsewhere and can only be changed there; 'aimhooman allow <path>' lets a path through here/);
        assert.doesNotMatch(refused.stderr, /git restore --staged/);
        assert.match(refused.stderr, /git rebase --abort/, 'the note names how to end what was running');
        run(me, ['reset', '-q', '--hard', 'HEAD']);

        const allowed = aimhooman(me, ['allow', ARTIFACT, '--reason', 'tracked upstream']);
        assert.equal(allowed.status, 0, allowed.stderr);
        const pull = run(me, ['pull', '--ff-only']);
        assert.equal(pull.status, 0, pull.stderr);
        assert.equal(tracked(me, ARTIFACT), true);
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('clean: a merge of received history keeps what the other side holds and leaves the index alone', () => {
    const { base, mate, me } = team('clean');
    try {
        writeFileSync(join(me, 'mine.js'), 'mine\n');
        git(me, ['add', 'mine.js']);
        git(me, ['commit', '-q', '-m', 'my work']);
        mateAddsArtifact(mate);
        const pull = run(me, ['pull', '--no-rebase', '--no-edit']);
        assert.equal(pull.status, 0, pull.stderr);
        assert.equal(git(me, ['rev-list', '--parents', '-n', '1', 'HEAD']).split(' ').length, 3, 'a merge commit');
        assert.equal(tracked(me, ARTIFACT), true, 'the merge keeps the file the other side added');
        assert.equal(tracked(me, 'mine.js'), true);
        assert.equal(git(me, ['status', '--porcelain']), '', 'no staged deletion is left behind');
        assert.doesNotMatch(pull.stderr, /unstaged \d+ file/);
        assert.match(pull.stderr, /came in from elsewhere/);
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('clean: a conflicting merge finished by hand goes through with the other side\'s path', () => {
    const { base, mate, me } = team('clean');
    try {
        mateAddsArtifact(mate);
        writeFileSync(join(mate, 'shared.txt'), 'one\nmate\n');
        git(mate, ['commit', '-q', '-am', 'mate edits shared']);
        git(mate, ['push', '-q', 'origin', 'main']);
        writeFileSync(join(me, 'shared.txt'), 'one\nme\n');
        git(me, ['commit', '-q', '-am', 'my edit']);
        const merge = run(me, ['pull', '--no-rebase', '--no-edit']);
        assert.notEqual(merge.status, 0, 'the content conflict stops the merge');
        assert.equal(existsSync(join(me, '.git', 'MERGE_HEAD')), true);
        writeFileSync(join(me, 'shared.txt'), 'one\nme\nmate\n');
        git(me, ['add', 'shared.txt']);
        const commit = run(me, ['commit', '--no-edit']);
        assert.equal(commit.status, 0, commit.stderr);
        assert.equal(tracked(me, ARTIFACT), true);
        assert.doesNotMatch(commit.stderr, /unstaged \d+ file/);
        assert.equal(git(me, ['status', '--porcelain']), '');
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('clean: a merge still repairs a path that neither side holds', () => {
    const { base, me } = team('clean');
    try {
        const main = git(me, ['branch', '--show-current']);
        writeFileSync(join(me, 'one.txt'), 'one\n');
        git(me, ['add', 'one.txt']);
        git(me, ['commit', '-q', '-m', 'one']);
        git(me, ['checkout', '-q', '-b', 'side', 'HEAD~1']);
        writeFileSync(join(me, 'two.txt'), 'two\n');
        git(me, ['add', 'two.txt']);
        git(me, ['commit', '-q', '-m', 'two']);
        git(me, ['checkout', '-q', main]);
        const started = run(me, ['merge', '--no-commit', '--no-ff', 'side']);
        assert.equal(started.status, 0, started.stderr);
        mkdirSync(join(me, '.claude'), { recursive: true });
        writeFileSync(join(me, ARTIFACT), '{}\n');
        git(me, ['add', '-f', ARTIFACT]);
        const commit = run(me, ['commit', '--no-edit']);
        assert.equal(commit.status, 0, commit.stderr);
        assert.equal(tracked(me, ARTIFACT), false, 'repaired out of the merge: neither parent holds it');
        assert.match(commit.stderr, /unstaged 1 file/);
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('clean: a branch rebased onto received history can be pushed', () => {
    const { base, remote, mate, me } = team('clean');
    try {
        git(me, ['checkout', '-q', '-b', 'topic']);
        writeFileSync(join(me, 'topic.js'), 'topic\n');
        git(me, ['add', 'topic.js']);
        git(me, ['commit', '-q', '-m', 'topic work']);
        const first = run(me, ['push', '-q', '-u', 'origin', 'topic']);
        assert.equal(first.status, 0, first.stderr);
        mateAddsArtifact(mate);
        git(me, ['fetch', '-q']);
        const rebase = run(me, ['rebase', 'origin/main']);
        assert.equal(rebase.status, 0, rebase.stderr);
        assert.equal(tracked(me, ARTIFACT), true);
        // The rebase names it when HEAD moves onto it, and not again for the branch update that ends it.
        assert.equal(rebase.stderr.match(/history that came in from elsewhere/g)?.length, 1, rebase.stderr);
        const push = run(me, ['push', '--force-with-lease', 'origin', 'topic']);
        assert.equal(push.status, 0, push.stderr);
        assert.equal(git(remote, ['rev-parse', 'refs/heads/topic']), git(me, ['rev-parse', 'HEAD']));
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('clean: a rebase that only fast-forwards names received history once', () => {
    const { base, mate, me } = team('clean');
    try {
        git(me, ['checkout', '-q', '-b', 'topic']);
        mateAddsArtifact(mate);
        git(me, ['fetch', '-q']);
        const rebase = run(me, ['rebase', 'origin/main']);
        assert.equal(rebase.status, 0, rebase.stderr);
        assert.equal(git(me, ['rev-parse', 'HEAD']), git(me, ['rev-parse', 'origin/main']));
        assert.equal(rebase.stderr.match(/history that came in from elsewhere/g)?.length, 1, rebase.stderr);
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('clean: a path I commit is refused at push even when received history is not', () => {
    const { base, remote, mate, me } = team('clean');
    try {
        mateAddsArtifact(mate);
        const pull = run(me, ['pull', '--ff-only']);
        assert.equal(pull.status, 0, pull.stderr);
        mkdirSync(join(me, '.claude'), { recursive: true });
        writeFileSync(join(me, ARTIFACT), '{"edited":true}\n');
        // The hooks stay off for this commit, so only the final guard and pre-push can stop it.
        git(me, ['add', '-f', ARTIFACT]);
        const made = run(me, ['-c', 'core.hooksPath=/dev/null', 'commit', '-q', '-m', 'edit the tracked settings']);
        assert.equal(made.status, 0, made.stderr);
        const push = run(me, ['push', 'origin', 'main']);
        assert.notEqual(push.status, 0, 'a change to the path made here is not received history');
        assert.match(push.stderr, /BLOCK +claude\.local-settings/);
        assert.notEqual(git(remote, ['rev-parse', 'refs/heads/main']), git(me, ['rev-parse', 'HEAD']));
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('clean: a cherry-pick of a received commit that adds a blocked path is refused and says how to end it', () => {
    const { base, mate, me } = team('clean');
    try {
        mateAddsArtifact(mate);
        git(me, ['fetch', '-q']);
        const before = git(me, ['rev-parse', 'HEAD']);
        const pick = run(me, ['cherry-pick', 'origin/main~1']);
        assert.notEqual(pick.status, 0);
        assert.equal(git(me, ['rev-parse', 'HEAD']), before);
        assert.match(pick.stderr, /BLOCK +claude\.local-settings/);
        for (const command of ['merge', 'rebase', 'cherry-pick', 'revert', 'am']) {
            assert.match(pick.stderr, new RegExp(`git ${command} --abort`));
        }
        run(me, ['cherry-pick', '--abort']);
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('the merge hook leaves the index alone off strict and stops a merge on strict', () => {
    for (const [profile, status] of [['clean', 0], ['compliance', 0], ['strict', 10]]) {
        const { base, me } = team(profile);
        try {
            mkdirSync(join(me, '.claude'), { recursive: true });
            writeFileSync(join(me, ARTIFACT), '{}\n');
            git(me, ['add', '-f', ARTIFACT]);
            const hook = aimhooman(me, ['precommit'], { AIMHOOMAN_ACTIVE_HOOK: 'pre-merge-commit' });
            assert.equal(hook.status, status, `${profile}: ${hook.stderr}`);
            if (profile === 'strict') {
                assert.match(hook.stderr, /aimhooman allow <path>/);
                assert.match(hook.stderr, /git merge --abort/);
            } else {
                assert.equal(git(me, ['diff', '--cached', '--name-only']), ARTIFACT, `${profile}: nothing is unstaged`);
                assert.equal(hook.stderr, '');
            }
        } finally {
            rmSync(base, { recursive: true, force: true });
        }
    }
});

test('strict: a merge finished by hand is stopped with the way out when the other side holds a blocked path', () => {
    const { base, mate, me } = team('strict');
    try {
        writeFileSync(join(me, 'mine.js'), 'mine\n');
        git(me, ['add', 'mine.js']);
        git(me, ['commit', '-q', '-m', 'my work']);
        mateAddsArtifact(mate);
        git(me, ['fetch', '-q', 'origin']);
        const merge = run(me, ['merge', '--no-commit', '--no-ff', 'origin/main']);
        assert.equal(merge.status, 0, merge.stderr);
        const commit = run(me, ['commit', '-q', '-m', 'merge the other side']);
        assert.notEqual(commit.status, 0, commit.stderr);
        assert.match(commit.stderr, /BLOCK +claude\.local-settings/);
        assert.match(commit.stderr, /aimhooman allow <path>/);
        assert.match(commit.stderr, /git merge --abort/);
        run(me, ['merge', '--abort']);
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

// A commit written with plumbing: a teammate named as its committer, a blocked path in its tree.
function forgedCommit(dir) {
    const mate = { GIT_COMMITTER_NAME: 'Mate', GIT_COMMITTER_EMAIL: 'mate@example.invalid' };
    const index = join(dir, '.git', 'forged-index');
    const plumb = (args, env = {}, input) => execFileSync('git', args, {
        cwd: dir,
        encoding: 'utf8',
        input,
        env: { ...process.env, GIT_INDEX_FILE: index, ...env },
    }).trim();
    try {
        const blob = plumb(['hash-object', '-w', '--stdin'], {}, '{}\n');
        plumb(['read-tree', 'HEAD']);
        plumb(['update-index', '--add', '--cacheinfo', `100644,${blob},${ARTIFACT}`]);
        return plumb(['commit-tree', plumb(['write-tree']), '-p', 'HEAD', '-m', 'settings'], mate);
    } finally {
        rmSync(index, { force: true });
    }
}

for (const profile of ['clean', 'compliance']) {
    test(`${profile}: a remote-tracking ref made by hand does not make a commit received`, () => {
        const { base, remote, me } = team(profile);
        try {
            const commit = forgedCommit(me);
            // Nothing guards refs/remotes, and update-ref writes no message for it.
            git(me, ['update-ref', 'refs/remotes/origin/main', commit]);
            const moved = run(me, ['update-ref', 'refs/heads/leak', commit]);
            assert.notEqual(moved.status, 0, 'the branch is not made');
            assert.match(moved.stderr, /BLOCK +claude\.local-settings/);
            assert.equal(run(me, ['rev-parse', '--verify', '-q', 'refs/heads/leak']).status, 1);

            const pushed = run(me, ['push', 'origin', `${commit}:refs/heads/leak`]);
            assert.notEqual(pushed.status, 0, 'nor is it sent');
            assert.match(pushed.stderr, /BLOCK +claude\.local-settings/);
            assert.equal(run(remote, ['rev-parse', '--verify', '-q', 'refs/heads/leak']).status, 1);
        } finally {
            rmSync(base, { recursive: true, force: true });
        }
    });
}

test('clean: the same commit is received once a fetch has written the ref that holds it', () => {
    const { base, mate, me } = team('clean');
    try {
        const commit = forgedCommit(mate);
        git(mate, ['update-ref', 'refs/heads/side', commit]);
        git(mate, ['push', '-q', 'origin', 'side']);
        git(me, ['fetch', '-q', 'origin']);
        const made = run(me, ['branch', 'review', 'origin/side']);
        assert.equal(made.status, 0, made.stderr);
        assert.match(made.stderr, /came in from elsewhere/);
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('strict chosen in this clone stands against a commit that brings a lower policy of its own', () => {
    const { base, mate, me } = team('strict');
    try {
        mkdirSync(join(mate, '.claude'), { recursive: true });
        writeFileSync(join(mate, '.aimhooman.json'), '{"schema_version":1,"profile":"clean"}\n');
        writeFileSync(join(mate, ARTIFACT), '{}\n');
        git(mate, ['add', '-f', '.aimhooman.json', ARTIFACT]);
        git(mate, ['commit', '-q', '-m', 'settings']);
        git(mate, ['push', '-q', 'origin', 'main']);
        const before = git(me, ['rev-parse', 'HEAD']);
        const pull = run(me, ['pull', '--ff-only']);
        assert.notEqual(pull.status, 0);
        assert.equal(git(me, ['rev-parse', 'HEAD']), before);
        assert.match(pull.stderr, /BLOCK +claude\.local-settings/);
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('clean: a project that turned strict stops what a teammate commits after that', () => {
    const { base, mate, me } = team('clean');
    try {
        writeFileSync(join(mate, '.aimhooman.json'), `${JSON.stringify({ schema_version: 1, profile: 'strict' })}\n`);
        git(mate, ['add', '.aimhooman.json']);
        git(mate, ['commit', '-q', '-m', 'ask for strict']);
        mateAddsArtifact(mate);
        // The policy is the first commit to let in; the commits after it answer to what it asks.
        const policy = aimhooman(me, ['allow', '.aimhooman.json', '--reason', 'team policy']);
        assert.equal(policy.status, 0, policy.stderr);
        const before = git(me, ['rev-parse', 'HEAD']);
        const pull = run(me, ['pull', '--ff-only']);
        assert.notEqual(pull.status, 0, pull.stderr);
        assert.equal(git(me, ['rev-parse', 'HEAD']), before, 'the branch did not move');
        assert.match(pull.stderr, /BLOCK +claude\.local-settings/);
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('clean: a pull by address writes no remote-tracking ref, and what it brings in is still received', () => {
    const { base, remote, mate, me } = team('clean');
    try {
        mateAddsArtifact(mate);
        const tracking = git(me, ['rev-parse', 'origin/main']);
        const pull = run(me, ['pull', '--ff-only', remote, 'main']);
        assert.equal(pull.status, 0, pull.stderr);
        assert.equal(git(me, ['rev-parse', 'origin/main']), tracking, 'only FETCH_HEAD holds what came in');
        assert.equal(tracked(me, ARTIFACT), true);
        assert.match(pull.stderr, /came in from elsewhere/);
        assert.doesNotMatch(pull.stderr, /BLOCK|rejected before refs changed/);
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('clean: a branch fetched by address can be pushed on, FETCH_HEAD holding what came in', () => {
    const { base, remote, mate, me } = team('clean');
    try {
        mateAddsArtifact(mate);
        git(me, ['fetch', '-q', remote, 'main']);
        const tip = git(me, ['rev-parse', 'FETCH_HEAD']);
        assert.notEqual(git(me, ['rev-parse', 'origin/main']), tip, 'no remote-tracking ref holds it');
        const made = run(me, ['checkout', '-q', '-b', 'review', tip]);
        assert.equal(made.status, 0, made.stderr);
        const push = run(me, ['push', 'origin', 'review']);
        assert.equal(push.status, 0, push.stderr);
        assert.equal(git(remote, ['rev-parse', 'refs/heads/review']), tip);
        assert.doesNotMatch(push.stderr, /BLOCK|rejected/);
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

for (const atomic of [false, true]) {
    test(`clean: a fetch into a local branch${atomic ? ' in one transaction' : ''} names a blocked path and goes on`, () => {
        const { base, mate, me } = team('clean');
        try {
            mateAddsArtifact(mate);
            const fetch = run(me, ['fetch', ...(atomic ? ['--atomic'] : []), 'origin', 'main:review']);
            assert.equal(fetch.status, 0, fetch.stderr);
            assert.equal(git(me, ['rev-parse', 'review']), git(mate, ['rev-parse', 'HEAD']));
            assert.match(fetch.stderr, /came in from elsewhere/);
            assert.doesNotMatch(fetch.stderr, /BLOCK|rejected/);
        } finally {
            rmSync(base, { recursive: true, force: true });
        }
    });
}

test('strict: a pull by address that brings in a blocked path is refused', () => {
    const { base, remote, mate, me } = team('strict');
    try {
        mateAddsArtifact(mate);
        const before = git(me, ['rev-parse', 'HEAD']);
        const pull = run(me, ['pull', '--ff-only', remote, 'main']);
        assert.notEqual(pull.status, 0);
        assert.equal(git(me, ['rev-parse', 'HEAD']), before);
        assert.match(pull.stderr, /BLOCK +claude\.local-settings/);
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('a commit my other machine made is not received history, whether the pull brings one commit or several', () => {
    for (const [mine, several] of [[true, false], [true, true], [false, false], [false, true]]) {
        const { base, mate, me } = team('clean');
        try {
            // The same address commits on the other machine; a teammate's differs.
            if (mine) git(mate, ['config', 'user.email', 'me@example.invalid']);
            mkdirSync(join(mate, '.claude'), { recursive: true });
            writeFileSync(join(mate, ARTIFACT), '{}\n');
            git(mate, ['add', '-f', ARTIFACT]);
            git(mate, ['commit', '-q', '-m', 'settings']);
            if (several) {
                writeFileSync(join(mate, 'more.js'), 'more\n');
                git(mate, ['add', 'more.js']);
                git(mate, ['commit', '-q', '-m', 'more']);
            }
            git(mate, ['push', '-q', 'origin', 'main']);
            const before = git(me, ['rev-parse', 'HEAD']);
            const pull = run(me, ['pull', '--ff-only']);
            const label = `${mine ? 'my own' : "a teammate's"} ${several ? 'commits' : 'commit'}`;
            if (mine) {
                assert.notEqual(pull.status, 0, `${label}: ${pull.stderr}`);
                assert.equal(git(me, ['rev-parse', 'HEAD']), before, label);
                assert.match(pull.stderr, /BLOCK +claude\.local-settings/, label);
            } else {
                assert.equal(pull.status, 0, `${label}: ${pull.stderr}`);
                assert.equal(tracked(me, ARTIFACT), true, label);
                assert.match(pull.stderr, /came in from elsewhere/, label);
            }
        } finally {
            rmSync(base, { recursive: true, force: true });
        }
    }
});

test('strict chosen in this clone does not floor a policy that a pull brings in, my own commits from another machine included', () => {
    const { base, mate, me } = team('strict');
    try {
        git(mate, ['config', 'user.email', 'me@example.invalid']);
        writeFileSync(join(mate, '.aimhooman.json'), '{"schema_version":1,"profile":"clean"}\n');
        git(mate, ['add', '.aimhooman.json']);
        git(mate, ['commit', '-q', '-m', 'ask for clean']);
        git(mate, ['push', '-q', 'origin', 'main']);
        // A commit made here cannot lower the profile this clone chose; one a fetch brought in is
        // history, and the policy it carries rules.
        const pull = run(me, ['pull', '--ff-only']);
        assert.equal(pull.status, 0, pull.stderr);
        assert.equal(JSON.parse(git(me, ['show', 'HEAD:.aimhooman.json'])).profile, 'clean');
        const before = git(me, ['rev-parse', 'HEAD']);
        writeFileSync(join(me, '.aimhooman.json'), '{"schema_version":1,"profile":"compliance"}\n');
        const here = run(me, ['commit', '-q', '--no-verify', '-am', 'lower it again']);
        assert.notEqual(here.status, 0, here.stderr);
        assert.equal(git(me, ['rev-parse', 'HEAD']), before, 'the final guard stopped it');
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

// The ways a pull lands: it moves the branch, it merges, or it rebases what is local.
const PULLS = {
    'fast-forward': { local: false, args: ['pull', '--ff-only'] },
    merge: { local: true, args: ['pull', '--no-rebase', '--no-edit'] },
    rebase: { local: true, args: ['pull', '--rebase'] },
};

// Work of my own, so that the pull has something to merge or to replay.
function localWork(me, how) {
    if (!PULLS[how].local) return;
    writeFileSync(join(me, 'mine.txt'), 'mine\n');
    git(me, ['add', 'mine.txt']);
    git(me, ['commit', '-q', '-m', 'my work']);
}

// The reviews a refusal prints, as argument lists. A report that names a commit in
// brackets prints the form for that commit, and one that names none the form for the
// staged file. every keeps both, for a commit that is made again on a retry.
function printedReviews(stderr, path, { every = false } = {}) {
    let commit;
    const reviews = [];
    for (const line of stderr.split('\n')) {
        // A report that names several commits prints the advice of each below its own name.
        commit = /\[commit ([0-9a-f]{12})\]/.exec(line)?.[1] ?? commit;
        const found = /^\s*fix: .*?aimhooman ((?:policy-)?review \S.*)$/.exec(line);
        if (!found) continue;
        const forCommit = found[1].includes('<commit>') || found[1].includes('--transition');
        if (!every && forCommit !== Boolean(commit)) continue;
        const text = found[1].replaceAll('<commit>', commit ?? '').replaceAll('<path>', path);
        reviews.push([...text.matchAll(/"([^"]*)"|(\S+)/g)].map((match) => match[1] ?? match[2]));
    }
    return reviews;
}

// Does what a refusal says, as it says it, and tries again. A merge stays in progress
// after a refusal; a pull that moves or rebases is ended and made again.
function pullFollowingAdvice(me, how, path) {
    const refusals = [];
    let result = run(me, PULLS[how].args);
    while (result.status !== 0) {
        refusals.push(result.stderr);
        assert.ok(refusals.length <= 3, `still refused:\n${result.stderr}`);
        const reviews = printedReviews(result.stderr, path);
        assert.ok(reviews.length, `the refusal prints no review for this step:\n${result.stderr}`);
        const merging = existsSync(join(me, '.git', 'MERGE_HEAD'));
        if (!merging) {
            run(me, ['rebase', '--abort']);
            run(me, ['reset', '-q', '--hard', 'HEAD']);
        }
        for (const args of reviews) {
            const review = aimhooman(me, args);
            assert.equal(review.status, 0, `${args.join(' ')}\n${review.stderr}`);
        }
        result = merging ? run(me, ['commit', '--no-edit']) : run(me, PULLS[how].args);
    }
    return { result, refusals };
}

for (const how of Object.keys(PULLS)) {
    test(`a ${how} pull that lowers a strict team policy takes the reviews it prints`, () => {
        const policy = (profile) => `${JSON.stringify({ schema_version: 1, profile })}\n`;
        const { base, mate, me } = team(null, { '.aimhooman.json': policy('strict') });
        try {
            writeFileSync(join(mate, '.aimhooman.json'), policy('clean'));
            git(mate, ['commit', '-q', '-am', 'lower the policy']);
            git(mate, ['push', '-q', 'origin', 'main']);
            localWork(me, how);
            const { result, refusals } = pullFollowingAdvice(me, how, '.aimhooman.json');
            assert.equal(result.status, 0, result.stderr);
            assert.ok(refusals.length >= 1, 'the pull was refused first');
            for (const refusal of refusals) {
                assert.match(refusal, /cannot be downgraded without a bound review/);
                // The tip of a merge or a rebase is not known until it is written, so the review names HEAD.
                assert.doesNotMatch(refusal, /policy-review --head [0-9a-f]{40}/);
                // A bare allow would not acknowledge a policy change.
                assert.doesNotMatch(refusal, /aimhooman allow/);
            }
            assert.equal(JSON.parse(git(me, ['show', 'HEAD:.aimhooman.json'])).profile, 'clean');
        } finally {
            rmSync(base, { recursive: true, force: true });
        }
    });

    test(`a ${how} pull that brings in a strict policy takes the review it prints`, () => {
        const { base, mate, me } = team('clean');
        try {
            writeFileSync(join(mate, '.aimhooman.json'), '{"schema_version":1,"profile":"strict"}\n');
            git(mate, ['add', '.aimhooman.json']);
            git(mate, ['commit', '-q', '-m', 'ask for strict']);
            writeFileSync(join(mate, 'more.js'), 'more\n');
            git(mate, ['add', 'more.js']);
            git(mate, ['commit', '-q', '-m', 'more']);
            git(mate, ['push', '-q', 'origin', 'main']);
            localWork(me, how);
            const { result, refusals } = pullFollowingAdvice(me, how, '.aimhooman.json');
            assert.equal(result.status, 0, result.stderr);
            assert.ok(refusals.length >= 1, 'the pull was refused first');
            assert.ok(
                refusals.some((refusal) => /BLOCK +generic\.project-policy \[commit [0-9a-f]{12}\]/.test(refusal)),
                'a commit a pull brought in is named',
            );
            assert.equal(JSON.parse(git(me, ['show', 'HEAD:.aimhooman.json'])).profile, 'strict');
        } finally {
            rmSync(base, { recursive: true, force: true });
        }
    });
}

test('strict: the review printed for a staged instruction file lets the commit through', () => {
    const { base, me } = team('strict');
    try {
        writeFileSync(join(me, 'AGENTS.md'), '# team rules\n');
        git(me, ['add', 'AGENTS.md']);
        const refused = run(me, ['commit', '-q', '-m', 'add team rules']);
        assert.notEqual(refused.status, 0, refused.stderr);
        assert.match(refused.stderr, /BLOCK +generic\.agent-instructions/);
        const [args, ...rest] = printedReviews(refused.stderr, 'AGENTS.md');
        assert.deepEqual(rest, [], 'one review applies to a staged file');
        const review = aimhooman(me, args);
        assert.equal(review.status, 0, `${args.join(' ')}\n${review.stderr}`);
        const made = run(me, ['commit', '-q', '-m', 'add team rules']);
        assert.equal(made.status, 0, made.stderr);
        assert.equal(tracked(me, 'AGENTS.md'), true);
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('strict: a push reads the message of history that came in from elsewhere, and clean does not', () => {
    for (const profile of ['clean', 'strict']) {
        const { base, remote, mate, me } = team(profile);
        try {
            writeFileSync(join(mate, 'work.js'), 'work\n');
            git(mate, ['add', 'work.js']);
            git(mate, ['commit', '-q', '-m', 'work\n\nCo-authored-by: Claude <noreply@anthropic.com>']);
            git(mate, ['push', '-q', 'origin', 'main:refs/heads/shared']);
            git(me, ['fetch', '-q', 'origin']);
            // A branch made from the teammate's work: the push sends their commit too.
            git(me, ['checkout', '-q', '-b', 'topic', 'origin/shared']);
            writeFileSync(join(me, 'topic.js'), 'topic\n');
            git(me, ['add', 'topic.js']);
            const made = run(me, ['commit', '-q', '-m', 'topic work']);
            assert.equal(made.status, 0, made.stderr);
            const push = run(me, ['push', 'origin', 'topic']);
            if (profile === 'strict') {
                assert.notEqual(push.status, 0, push.stderr);
                assert.match(push.stderr, /Co-authored-by|co-?author/i);
                assert.equal(run(remote, ['rev-parse', '--verify', '-q', 'refs/heads/topic']).status, 1);
            } else {
                assert.equal(push.status, 0, push.stderr);
                assert.equal(git(remote, ['rev-parse', 'refs/heads/topic']), git(me, ['rev-parse', 'HEAD']));
            }
        } finally {
            rmSync(base, { recursive: true, force: true });
        }
    }
});

const policyText = (profile) => `${JSON.stringify({ schema_version: 1, profile })}\n`;

// The teammate commits the files, then ordinary work on top, and pushes.
function mateCommits(mate, files, message) {
    for (const [name, text] of Object.entries(files)) {
        mkdirSync(join(mate, name, '..'), { recursive: true });
        writeFileSync(join(mate, name), text);
        git(mate, ['add', '-f', name]);
    }
    git(mate, ['commit', '-q', '-m', message]);
    writeFileSync(join(mate, 'more.js'), 'more\n');
    git(mate, ['add', 'more.js']);
    git(mate, ['commit', '-q', '-m', 'more']);
    git(mate, ['push', '-q', 'origin', 'main']);
}

for (const how of Object.keys(PULLS)) {
    test(`strict: a ${how} pull over an instruction file takes the review for its commit, and the path stays reviewed`, () => {
        const { base, mate, me } = team('strict');
        try {
            mateCommits(mate, { 'AGENTS.md': '# team rules\n' }, 'team rules');
            localWork(me, how);
            const { result, refusals } = pullFollowingAdvice(me, how, 'AGENTS.md');
            assert.equal(result.status, 0, result.stderr);
            assert.ok(refusals.length >= 1, 'the pull was refused first');
            for (const refusal of refusals) {
                assert.doesNotMatch(refusal, /aimhooman allow/, 'a bare allow would clear the path for every later commit');
            }
            assert.ok(
                refusals.some((refusal) => /BLOCK +generic\.agent-instructions \[commit [0-9a-f]{12}\]/.test(refusal)),
                'a commit a pull brought in is named',
            );
            assert.ok(
                refusals.some((refusal) => refusal.includes('can only be changed there; the review above acknowledges it here')),
                'the note says that the review is the way through',
            );
            if (how === 'merge') {
                assert.ok(
                    refusals.some((refusal) => refusal.includes("the review above acknowledges the path here; 'git merge --abort' ends the merge")),
                    'so does the note on the merge that is waiting for its commit',
                );
            }
            assert.equal(tracked(me, 'AGENTS.md'), true);
            // What was reviewed is the file of that commit, not the path: an edit made here is stopped.
            writeFileSync(join(me, 'AGENTS.md'), '# my rules\n');
            git(me, ['add', 'AGENTS.md']);
            const edit = run(me, ['commit', '-q', '-m', 'my rules']);
            assert.notEqual(edit.status, 0, edit.stderr);
            assert.match(edit.stderr, /BLOCK +generic\.agent-instructions/);
        } finally {
            rmSync(base, { recursive: true, force: true });
        }
    });

    test(`strict: a ${how} pull that brings a nested policy file takes the review that names that file`, () => {
        const { base, mate, me } = team('strict');
        try {
            mateCommits(mate, { 'sub/.aimhooman.json': policyText('strict') }, 'policy for sub');
            localWork(me, how);
            const { result, refusals } = pullFollowingAdvice(me, how, 'sub/.aimhooman.json');
            assert.equal(result.status, 0, result.stderr);
            for (const refusal of refusals) assert.doesNotMatch(refusal, /review \.aimhooman\.json /);
            assert.equal(tracked(me, 'sub/.aimhooman.json'), true);
        } finally {
            rmSync(base, { recursive: true, force: true });
        }
    });
}

test('strict: a pull over several commits that each change an instruction file names them all in one refusal', () => {
    const { base, mate, me } = team('strict');
    try {
        for (const draft of ['one', 'two', 'three']) {
            writeFileSync(join(mate, 'AGENTS.md'), `# team rules, draft ${draft}\n`);
            git(mate, ['add', 'AGENTS.md']);
            git(mate, ['commit', '-q', '-m', `rules, draft ${draft}`]);
        }
        git(mate, ['push', '-q', 'origin', 'main']);
        const refused = run(me, ['pull', '--ff-only']);
        assert.notEqual(refused.status, 0, refused.stderr);
        const named = [...refused.stderr.matchAll(/BLOCK +generic\.agent-instructions \[commit ([0-9a-f]{12})\]/g)].map((found) => found[1]);
        assert.equal(new Set(named).size, 3, refused.stderr);
        assert.equal(refused.stderr.match(/was rejected before refs changed/g).length, 1, 'the veto is said once');
        const reviews = printedReviews(refused.stderr, 'AGENTS.md');
        assert.equal(reviews.length, 3, 'a review for each, bound to its own commit');
        for (const args of reviews) assert.equal(aimhooman(me, args).status, 0);
        const pull = run(me, ['pull', '--ff-only']);
        assert.equal(pull.status, 0, pull.stderr);
        assert.equal(git(me, ['rev-parse', 'HEAD']), git(mate, ['rev-parse', 'HEAD']));
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('strict: a pull over a commit with an instruction file and a blocked path names the review and the allow, each for its path', () => {
    const { base, mate, me } = team('strict');
    try {
        mateCommits(mate, { 'AGENTS.md': '# team rules\n', [ARTIFACT]: '{}\n' }, 'rules and settings');
        const refused = run(me, ['pull', '--ff-only']);
        assert.notEqual(refused.status, 0, refused.stderr);
        assert.match(refused.stderr, /BLOCK +generic\.agent-instructions/);
        assert.match(refused.stderr, /BLOCK +claude\.local-settings/);
        assert.match(
            refused.stderr,
            /the review above acknowledges the paths it covers, and 'aimhooman allow <path>' lets another path through here/,
        );
        const fixes = refused.stderr.split('\n').filter((line) => /^\s*fix:/.test(line));
        assert.equal(fixes.length, 1, 'only the instruction file has a review to print');
        assert.match(fixes[0], /--commit <commit>/);
        const [review] = printedReviews(refused.stderr, 'AGENTS.md');
        assert.equal(aimhooman(me, review).status, 0);
        assert.equal(aimhooman(me, ['allow', ARTIFACT, '--reason', 'tracked upstream']).status, 0);
        const pull = run(me, ['pull', '--ff-only']);
        assert.equal(pull.status, 0, pull.stderr);
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('strict: the first commit of a repository takes the review it prints, and so does an amend of it', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-received-'));
    try {
        const me = join(base, 'me');
        mkdirSync(me);
        git(me, ['init', '-q', '-b', 'main']);
        git(me, ['config', 'user.email', 'me@example.invalid']);
        git(me, ['config', 'user.name', 'Me']);
        const init = aimhooman(me, ['init', '--profile', 'strict']);
        assert.equal(init.status, 0, init.stderr);
        writeFileSync(join(me, 'AGENTS.md'), '# team rules\n');
        git(me, ['add', 'AGENTS.md']);
        const refused = run(me, ['commit', '-q', '-m', 'first']);
        assert.notEqual(refused.status, 0);
        assert.doesNotMatch(refused.stderr, /aimhooman allow/);
        const [review] = printedReviews(refused.stderr, 'AGENTS.md');
        assert.match(review.join(' '), /--head HEAD /, 'HEAD is what the developer types, and it names nothing yet');
        const reviewed = aimhooman(me, review);
        assert.equal(reviewed.status, 0, `${review.join(' ')}\n${reviewed.stderr}`);
        const first = run(me, ['commit', '-q', '-m', 'first']);
        assert.equal(first.status, 0, first.stderr);
        // The commit that replaces it rests on nothing either, so the review still stands for it.
        const amended = run(me, ['commit', '-q', '--amend', '-m', 'first, reworded']);
        assert.equal(amended.status, 0, amended.stderr);
        assert.equal(git(me, ['rev-list', '--count', 'HEAD']), '1');
        // A later change to the file is a change nobody reviewed, and a review of the first commit is not of it.
        writeFileSync(join(me, 'AGENTS.md'), '# team rules\nmore\n');
        git(me, ['add', 'AGENTS.md']);
        const later = run(me, ['commit', '-q', '-m', 'more']);
        assert.notEqual(later.status, 0);
        const [again] = printedReviews(later.stderr, 'AGENTS.md');
        assert.equal(aimhooman(me, again).status, 0);
        assert.equal(run(me, ['commit', '-q', '-m', 'more']).status, 0);
        assert.equal(git(me, ['rev-list', '--count', 'HEAD']), '2');
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('strict: the first commit of an orphan branch takes the review it prints', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-received-'));
    try {
        const me = join(base, 'me');
        mkdirSync(me);
        git(me, ['init', '-q', '-b', 'main']);
        git(me, ['config', 'user.email', 'me@example.invalid']);
        git(me, ['config', 'user.name', 'Me']);
        const init = aimhooman(me, ['init', '--profile', 'strict']);
        assert.equal(init.status, 0, init.stderr);
        writeFileSync(join(me, 'README.md'), 'base\n');
        git(me, ['add', 'README.md']);
        assert.equal(run(me, ['commit', '-q', '-m', 'base']).status, 0);
        git(me, ['checkout', '-q', '--orphan', 'side']);
        git(me, ['rm', '-q', '-rf', '.']);
        writeFileSync(join(me, 'AGENTS.md'), '# side rules\n');
        git(me, ['add', 'AGENTS.md']);
        const refused = run(me, ['commit', '-q', '-m', 'side']);
        assert.notEqual(refused.status, 0);
        const [review] = printedReviews(refused.stderr, 'AGENTS.md');
        const reviewed = aimhooman(me, review);
        assert.equal(reviewed.status, 0, `${review.join(' ')}\n${reviewed.stderr}`);
        const side = run(me, ['commit', '-q', '-m', 'side']);
        assert.equal(side.status, 0, side.stderr);
        assert.equal(git(me, ['rev-list', '--count', 'HEAD']), '1');
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('strict: a first commit made with the hooks skipped takes the review the final guard prints for it', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-received-'));
    try {
        const me = join(base, 'me');
        mkdirSync(me);
        git(me, ['init', '-q', '-b', 'main']);
        git(me, ['config', 'user.email', 'me@example.invalid']);
        git(me, ['config', 'user.name', 'Me']);
        const init = aimhooman(me, ['init', '--profile', 'strict']);
        assert.equal(init.status, 0, init.stderr);
        writeFileSync(join(me, 'AGENTS.md'), '# team rules\n');
        git(me, ['add', 'AGENTS.md']);
        const refused = run(me, ['commit', '-q', '--no-verify', '-m', 'first']);
        assert.notEqual(refused.status, 0);
        assert.match(refused.stderr, /rejected before refs changed/);
        // The commit is made again on a retry, so of the two reviews only the staged one can match it.
        const reviews = printedReviews(refused.stderr, 'AGENTS.md', { every: true });
        assert.ok(reviews.some((args) => args.includes('HEAD') && !args.includes('--commit')), refused.stderr);
        for (const args of reviews) {
            const reviewed = aimhooman(me, args);
            assert.equal(reviewed.status, 0, `${args.join(' ')}\n${reviewed.stderr}`);
        }
        const first = run(me, ['commit', '-q', '--no-verify', '-m', 'first']);
        assert.equal(first.status, 0, first.stderr);
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('strict: the first pull into an empty repository takes the review it prints, which names the tip HEAD does not have yet', () => {
    const base = mkdtempSync(join(tmpdir(), 'aim-received-'));
    try {
        const remote = join(base, 'remote.git');
        git(base, ['init', '-q', '--bare', remote]);
        git(remote, ['symbolic-ref', 'HEAD', 'refs/heads/main']);
        const mate = join(base, 'mate');
        mkdirSync(mate);
        git(mate, ['init', '-q', '-b', 'main']);
        git(mate, ['config', 'user.email', 'mate@example.invalid']);
        git(mate, ['config', 'user.name', 'Mate']);
        git(mate, ['remote', 'add', 'origin', remote]);
        writeFileSync(join(mate, 'README.md'), 'base\n');
        git(mate, ['add', 'README.md']);
        git(mate, ['commit', '-q', '-m', 'base']);
        writeFileSync(join(mate, '.aimhooman.json'), policyText('strict'));
        git(mate, ['add', '.aimhooman.json']);
        git(mate, ['commit', '-q', '-m', 'policy']);
        git(mate, ['push', '-q', 'origin', 'main']);
        const me = join(base, 'me');
        mkdirSync(me);
        git(me, ['init', '-q', '-b', 'main']);
        git(me, ['config', 'user.email', 'me@example.invalid']);
        git(me, ['config', 'user.name', 'Me']);
        git(me, ['remote', 'add', 'origin', remote]);
        const init = aimhooman(me, ['init', '--profile', 'strict']);
        assert.equal(init.status, 0, init.stderr);
        const refused = run(me, ['pull', 'origin', 'main']);
        assert.notEqual(refused.status, 0, refused.stderr);
        assert.doesNotMatch(refused.stderr, /--head HEAD/, 'HEAD names nothing yet');
        const [review] = printedReviews(refused.stderr, '.aimhooman.json');
        assert.match(review.join(' '), /--head [0-9a-f]{40} /);
        const reviewed = aimhooman(me, review);
        assert.equal(reviewed.status, 0, `${review.join(' ')}\n${reviewed.stderr}`);
        const pull = run(me, ['pull', 'origin', 'main']);
        assert.equal(pull.status, 0, pull.stderr);
        assert.equal(git(me, ['rev-parse', 'HEAD']), git(mate, ['rev-parse', 'HEAD']));
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('strict: an amend of a reviewed commit needs no second review, and a changed file takes the one it prints', () => {
    const { base, me } = team('strict');
    try {
        writeFileSync(join(me, 'AGENTS.md'), '# team rules\n');
        git(me, ['add', 'AGENTS.md']);
        const refused = run(me, ['commit', '-q', '-m', 'add team rules']);
        assert.notEqual(refused.status, 0, refused.stderr);
        const [first] = printedReviews(refused.stderr, 'AGENTS.md');
        assert.equal(aimhooman(me, first).status, 0);
        const made = run(me, ['commit', '-q', '-m', 'add team rules']);
        assert.equal(made.status, 0, made.stderr);
        // The same file on the same parent: the review already given covers it.
        const reworded = run(me, ['commit', '-q', '--amend', '-m', 'add the team rules']);
        assert.equal(reworded.status, 0, reworded.stderr);
        // Another file is not covered; the review it prints is the one of the staged file, and it holds.
        writeFileSync(join(me, 'AGENTS.md'), '# team rules, second draft\n');
        git(me, ['add', 'AGENTS.md']);
        const second = run(me, ['commit', '-q', '--amend', '--no-edit']);
        assert.notEqual(second.status, 0, second.stderr);
        const [again] = printedReviews(second.stderr, 'AGENTS.md');
        assert.equal(aimhooman(me, again).status, 0);
        const amended = run(me, ['commit', '-q', '--amend', '--no-edit']);
        assert.equal(amended.status, 0, amended.stderr);
        // A file changed after its review is stopped at the final guard, hooks skipped or not.
        const reviewed = git(me, ['rev-parse', 'HEAD']);
        writeFileSync(join(me, 'AGENTS.md'), '# something else\n');
        git(me, ['add', 'AGENTS.md']);
        const skipped = run(me, ['commit', '-q', '--amend', '--no-edit', '--no-verify']);
        assert.notEqual(skipped.status, 0, skipped.stderr);
        assert.match(skipped.stderr, /rejected before refs changed/);
        assert.equal(git(me, ['rev-parse', 'HEAD']), reviewed, 'the branch did not move');
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('strict: a merge made with the hooks skipped over a lowered team policy takes the reviews it prints', () => {
    const { base, mate, me } = team(null, { '.aimhooman.json': policyText('strict') });
    try {
        writeFileSync(join(mate, '.aimhooman.json'), policyText('clean'));
        git(mate, ['commit', '-q', '-am', 'lower the policy']);
        writeFileSync(join(mate, 'more.js'), 'more\n');
        git(mate, ['add', 'more.js']);
        git(mate, ['commit', '-q', '-m', 'more']);
        git(mate, ['push', '-q', 'origin', 'main']);
        writeFileSync(join(me, 'mine.txt'), 'mine\n');
        git(me, ['add', 'mine.txt']);
        git(me, ['commit', '-q', '-m', 'my work']);
        git(me, ['fetch', '-q', 'origin']);
        let result = run(me, ['merge', '--no-verify', '--no-edit', 'origin/main']);
        let rounds = 0;
        while (result.status !== 0) {
            assert.ok(++rounds <= 4, `still refused:\n${result.stderr}`);
            if (rounds === 1) {
                // The commit that came in is named with the one commit made here that cannot be named ahead.
                assert.match(result.stderr, /policy-review --head HEAD --transition [0-9a-f]{40} /);
                assert.match(result.stderr, /policy-review --head HEAD --staged /);
            }
            const reviews = printedReviews(result.stderr, '.aimhooman.json', { every: true });
            assert.ok(reviews.length, `the refusal prints no review:\n${result.stderr}`);
            for (const args of reviews) {
                const review = aimhooman(me, args);
                assert.equal(review.status, 0, `${args.join(' ')}\n${review.stderr}`);
            }
            result = run(me, ['commit', '--no-verify', '--no-edit']);
        }
        assert.equal(rounds, 1, 'one refusal named the received commit and the merge itself');
        assert.equal(JSON.parse(git(me, ['show', 'HEAD:.aimhooman.json'])).profile, 'clean');
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('strict: a merge that replaces two different strict policies takes one review for each', () => {
    const reading = (spaces) => `{"schema_version":${' '.repeat(spaces)}1,"profile":"strict"}\n`;
    const { base, mate, me } = team(null, { '.aimhooman.json': reading(0) });
    try {
        writeFileSync(join(mate, '.aimhooman.json'), reading(2));
        git(mate, ['commit', '-q', '-am', 'policy, spaced']);
        git(mate, ['push', '-q', 'origin', 'main']);
        writeFileSync(join(me, '.aimhooman.json'), reading(1));
        git(me, ['add', '.aimhooman.json']);
        const mine = run(me, ['commit', '-q', '-m', 'policy, spaced differently']);
        assert.notEqual(mine.status, 0, mine.stderr);
        for (const args of printedReviews(mine.stderr, '.aimhooman.json')) assert.equal(aimhooman(me, args).status, 0);
        assert.equal(run(me, ['commit', '-q', '-m', 'policy, spaced differently']).status, 0);
        git(me, ['fetch', '-q', 'origin']);
        assert.notEqual(run(me, ['merge', '--no-edit', 'origin/main']).status, 0, 'both sides changed the file');
        writeFileSync(join(me, '.aimhooman.json'), policyText('clean'));
        git(me, ['add', '.aimhooman.json']);
        let result = run(me, ['commit', '--no-edit']);
        let rounds = 0;
        while (result.status !== 0) {
            assert.ok(++rounds <= 6, `still refused:\n${result.stderr}`);
            const reviews = printedReviews(result.stderr, '.aimhooman.json', { every: true });
            assert.ok(reviews.length, `the refusal prints no review:\n${result.stderr}`);
            for (const args of reviews) {
                const review = aimhooman(me, args);
                assert.equal(review.status, 0, `${args.join(' ')}\n${review.stderr}`);
            }
            result = run(me, ['commit', '--no-edit']);
        }
        assert.equal(JSON.parse(git(me, ['show', 'HEAD:.aimhooman.json'])).profile, 'clean');
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});

test('git merge -s ours against a strict MERGE_HEAD requires policy-review before committing clean', () => {
    const { base, mate, me } = team(null, { '.aimhooman.json': policyText('clean') });
    try {
        writeFileSync(join(mate, '.aimhooman.json'), policyText('strict'));
        git(mate, ['add', '.aimhooman.json']);
        git(mate, ['commit', '-q', '-m', 'turn strict on remote']);
        git(mate, ['push', '-q', 'origin', 'main']);

        writeFileSync(join(me, 'local.txt'), 'local\n');
        git(me, ['add', 'local.txt']);
        assert.equal(run(me, ['commit', '-q', '-m', 'local work']).status, 0);
        git(me, ['fetch', '-q', 'origin']);

        const blocked = run(me, ['merge', '-s', 'ours', '--no-edit', 'origin/main']);
        assert.notEqual(blocked.status, 0, blocked.stderr);
        assert.match(blocked.stderr, /BLOCK +generic\.project-policy/);
        const reviews = printedReviews(blocked.stderr, '.aimhooman.json', { every: true });
        assert.ok(reviews.some((args) => args.includes('policy-review') && args.includes('--staged')), blocked.stderr);
        for (const args of reviews) {
            const reviewed = aimhooman(me, args);
            assert.equal(reviewed.status, 0, `${args.join(' ')}\n${reviewed.stderr}`);
        }

        const commit = run(me, ['commit', '--no-edit']);
        assert.equal(commit.status, 0, commit.stderr);
        assert.equal(JSON.parse(git(me, ['show', 'HEAD:.aimhooman.json'])).profile, 'clean');
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
});
