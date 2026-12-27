import test from 'node:test';
import assert from 'node:assert';
import { execFileSync } from 'node:child_process';
import { chmodSync, existsSync, mkdtempSync, readFileSync, realpathSync, readdirSync, rmSync, writeFileSync, mkdirSync, symlinkSync, truncateSync, utimesSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, join } from 'node:path';
import {
    GitRevisionError,
    GitTargetReadError,
    committerAddresses,
    fetchedCommit,
    fetchHeadObjects,
    fetchHeld,
    gitBuf,
    introducedCommits,
    localCommitters,
    mergeHeads,
    openRepo,
    parseRawDiff,
    readCommitPath,
    readStagedPath,
    fetchEvidence,
    stagedEntries,
    stagedPaths,
    stagedPathsDifferingFrom,
    stagedRenameSources,
    trackedEntries,
    unmergedPaths,
    unstagePaths,
    withIndexFromTree,
} from '../src/gitx.mjs';
import { loadConfig, loadOverrides, saveConfig, saveOverrides } from '../src/state.mjs';
import { newEngine } from '../src/scan.mjs';
import { scanEntries } from '../src/scan-session.mjs';

// What a fetch writes into the reflog of a remote-tracking ref; one made without it was made by hand.
const FETCHED = 'fetch origin: fast-forward';

function freshRepo() {
    const dir = mkdtempSync(join(tmpdir(), 'aim-gitx-'));
    execFileSync('git', ['init', '-q'], { cwd: dir });
    execFileSync('git', ['config', 'user.email', 't@t'], { cwd: dir });
    execFileSync('git', ['config', 'user.name', 't'], { cwd: dir });
    writeFileSync(join(dir, 'README.md'), 'x');
    execFileSync('git', ['add', 'README.md'], { cwd: dir });
    execFileSync('git', ['commit', '-q', '-m', 'init'], { cwd: dir });
    return dir;
}

function commit(dir, message) {
    execFileSync('git', ['commit', '-q', '-m', message], { cwd: dir });
}

function addWorktree(dir, name) {
    const linked = join(dir, name);
    execFileSync('git', ['worktree', 'add', '-q', '-b', name, linked], { cwd: dir });
    return linked;
}

function absoluteGitDir(dir) {
    return execFileSync('git', ['rev-parse', '--absolute-git-dir'], {
        cwd: dir,
        encoding: 'utf8',
    }).trim();
}

test('main and linked worktrees share per-clone state', () => {
    const dir = freshRepo();
    try {
        const linked = addWorktree(dir, 'linked');
        const mainRepo = openRepo(dir);
        saveConfig(mainRepo.stateDir, { profile: 'strict' });
        saveOverrides(mainRepo.stateDir, {
            allow: [{ target: './README.md' }],
            deny: [{ target: '.env' }],
        });

        const linkedRepo = openRepo(linked);
        assert.equal(linkedRepo.stateDir, mainRepo.stateDir);
        assert.equal(linkedRepo.stateDir, join(mainRepo.commonDir, 'aimhooman'));
        assert.equal(loadConfig(linkedRepo.stateDir).profile, 'strict');
        assert.deepEqual(loadOverrides(linkedRepo.stateDir).allow.map((entry) => entry.target), ['README.md']);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('bare repositories are outside the worktree enforcement boundary', () => {
    const dir = mkdtempSync(join(tmpdir(), 'aim-gitx-bare-'));
    try {
        execFileSync('git', ['init', '--bare', '-q'], { cwd: dir });
        assert.throws(() => openRepo(dir));
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('a submodule has independent state from its superproject', () => {
    const source = freshRepo();
    const parent = freshRepo();
    try {
        writeFileSync(join(source, 'source.txt'), 'submodule source\n');
        execFileSync('git', ['add', 'source.txt'], { cwd: source });
        execFileSync('git', ['commit', '-q', '-m', 'submodule source'], { cwd: source });
        execFileSync('git', [
            '-c', 'protocol.file.allow=always',
            'submodule', 'add', '-q', source, 'vendor/sub',
        ], { cwd: parent });
        const submodule = join(parent, 'vendor', 'sub');
        const parentRepo = openRepo(parent);
        const submoduleRepo = openRepo(submodule);

        assert.notEqual(submoduleRepo.commonDir, parentRepo.commonDir);
        assert.notEqual(submoduleRepo.stateDir, parentRepo.stateDir);
        saveConfig(parentRepo.stateDir, { profile: 'clean' });
        saveConfig(submoduleRepo.stateDir, { profile: 'strict' });
        assert.equal(loadConfig(parentRepo.stateDir).profile, 'clean');
        assert.equal(loadConfig(submoduleRepo.stateDir).profile, 'strict');
    } finally {
        rmSync(parent, { recursive: true, force: true });
        rmSync(source, { recursive: true, force: true });
    }
});

test('unstagePaths removes paths from the index', () => {
    const dir = freshRepo();
    const realCwd = process.cwd();
    process.chdir(dir);
    try {
        mkdirSync(join(dir, '.playwright-mcp'));
        writeFileSync(join(dir, '.playwright-mcp/trace.json'), '{}');
        writeFileSync(join(dir, 'README.md'), 'xx');
        execFileSync('git', ['add', '.playwright-mcp/trace.json', 'README.md'], { cwd: dir });
        const repo = openRepo();
        assert.equal(stagedPaths(repo).length, 2);
        unstagePaths(repo, ['.playwright-mcp/trace.json']);
        assert.equal(stagedPaths(repo).length, 1);
    } finally {
        process.chdir(realCwd);
        rmSync(dir, { recursive: true, force: true });
    }
});

// A name is read as UTF-8, with a mark in the place of each byte that is none. Git is handed
// the bytes the index holds, with a HEAD and without one.
test('unstagePaths removes a path whose name is not UTF-8', () => {
    for (const withHead of [true, false]) {
        const dir = withHead ? freshRepo() : mkdtempSync(join(tmpdir(), 'aim-gitx-bytes-'));
        if (!withHead) execFileSync('git', ['init', '-q'], { cwd: dir });
        const realCwd = process.cwd();
        process.chdir(dir);
        try {
            writeFileSync(join(dir, 'notes.md'), 'xx');
            execFileSync('git', ['add', 'notes.md'], { cwd: dir });
            const blob = execFileSync('git', ['hash-object', '-w', '--stdin'], { cwd: dir, input: '{}', encoding: 'utf8' }).trim();
            const name = Buffer.concat([Buffer.from('.claude/session-'), Buffer.from([0xff]), Buffer.from('.json')]);
            execFileSync('git', ['update-index', '-z', '--index-info'], {
                cwd: dir, input: Buffer.concat([Buffer.from(`100644 ${blob}\t`), name, Buffer.from([0])]),
            });
            const repo = openRepo();
            assert.deepEqual(stagedPaths(repo).sort(), ['.claude/session-\uFFFD.json', 'notes.md']);
            unstagePaths(repo, ['.claude/session-\uFFFD.json']);
            assert.deepEqual(stagedPaths(repo), ['notes.md'], `with HEAD: ${withHead}`);
        } finally {
            process.chdir(realCwd);
            rmSync(dir, { recursive: true, force: true });
        }
    }
});

// A commit killed while its message was judged cannot remove its temporary index. The next
// check removes one that is older than any check runs, and leaves one that may be in use.
test('a temporary index a killed check left is removed by a later one', () => {
    const dir = freshRepo();
    const realCwd = process.cwd();
    process.chdir(dir);
    try {
        const repo = openRepo();
        const old = join(repo.gitDir, 'aimhooman-index-killed');
        const live = join(repo.gitDir, 'aimhooman-index-in-use');
        for (const left of [old, live]) {
            mkdirSync(left);
            writeFileSync(join(left, 'index'), 'x');
        }
        const yesterday = new Date(Date.now() - 24 * 3600 * 1000);
        utimesSync(old, yesterday, yesterday);
        const tree = execFileSync('git', ['rev-parse', 'HEAD^{tree}'], { cwd: dir, encoding: 'utf8' }).trim();
        assert.equal(withIndexFromTree(repo, tree, () => 'ran'), 'ran');
        assert.deepEqual(readdirSync(repo.gitDir).filter((name) => name.startsWith('aimhooman-index-')), ['aimhooman-index-in-use']);
    } finally {
        process.chdir(realCwd);
        rmSync(dir, { recursive: true, force: true });
    }
});

test('unstagePaths works on the initial commit (no HEAD)', () => {
    // Reproduces the no-HEAD bug: `git restore --staged` fails when HEAD
    // does not exist yet. freshRepo() cannot be used — it creates a commit.
    const dir = mkdtempSync(join(tmpdir(), 'aim-gitx-nohead-'));
    execFileSync('git', ['init', '-q'], { cwd: dir });
    execFileSync('git', ['config', 'user.email', 't@t'], { cwd: dir });
    execFileSync('git', ['config', 'user.name', 't'], { cwd: dir });
    mkdirSync(join(dir, '.playwright-mcp'));
    writeFileSync(join(dir, '.playwright-mcp/trace.json'), '{}');
    writeFileSync(join(dir, 'README.md'), 'x');
    execFileSync('git', ['add', '.playwright-mcp/trace.json', 'README.md'], { cwd: dir });
    const realCwd = process.cwd();
    process.chdir(dir);
    try {
        const repo = openRepo();
        assert.equal(stagedPaths(repo).length, 2);
        unstagePaths(repo, ['.playwright-mcp/trace.json']);
        assert.equal(stagedPaths(repo).length, 1);
    } finally {
        process.chdir(realCwd);
        rmSync(dir, { recursive: true, force: true });
    }
});

test('unstagePaths drops an index entry whose file changed on disk (no HEAD)', () => {
    // An agent appends to its session log continuously, so the file moves on
    // after `git add`. With no HEAD there is no tip to compare against, and
    // `git rm --cached` refuses unless the staged blob still matches the file.
    // Retrying never converges: the staged blob is frozen at `git add` time.
    const dir = mkdtempSync(join(tmpdir(), 'aim-gitx-nohead-drift-'));
    execFileSync('git', ['init', '-q'], { cwd: dir });
    execFileSync('git', ['config', 'user.email', 't@t'], { cwd: dir });
    execFileSync('git', ['config', 'user.name', 't'], { cwd: dir });
    mkdirSync(join(dir, '.claude', 'projects'), { recursive: true });
    const session = join(dir, '.claude/projects/session.jsonl');
    writeFileSync(session, '{"turn":1}\n');
    writeFileSync(join(dir, 'README.md'), 'x');
    execFileSync('git', ['add', '.claude/projects/session.jsonl', 'README.md'], { cwd: dir });
    writeFileSync(session, '{"turn":1}\n{"turn":2}\n');
    const realCwd = process.cwd();
    process.chdir(dir);
    try {
        const repo = openRepo();
        unstagePaths(repo, ['.claude/projects/session.jsonl']);
        assert.deepEqual(stagedPaths(repo), ['README.md']);
        assert.equal(readFileSync(session, 'utf8'), '{"turn":1}\n{"turn":2}\n');
    } finally {
        process.chdir(realCwd);
        rmSync(dir, { recursive: true, force: true });
    }
});

test('policy path reads survive GIT_LITERAL_PATHSPECS in the environment', () => {
    // `git --literal-pathspecs <cmd>` sets this for its hooks, so it arrives
    // through ordinary use and not only a hostile environment. It disables
    // pathspec magic globally, which turned `:(top,literal)<path>` into a
    // literal filename no repository contains: git matched nothing and exited
    // 0, and the read could not tell that apart from the policy being absent.
    const dir = freshRepo();
    const previous = process.env.GIT_LITERAL_PATHSPECS;
    process.env.GIT_LITERAL_PATHSPECS = '1';
    try {
        const policy = '{"schema_version":1,"profile":"strict"}\n';
        writeFileSync(join(dir, '.aimhooman.json'), policy);
        execFileSync('git', ['add', '.aimhooman.json'], { cwd: dir });
        const repo = openRepo(dir);
        const staged = readStagedPath(repo, '.aimhooman.json');
        assert.equal(staged.status, 'present');
        assert.equal(staged.content.toString(), policy);

        commit(dir, 'add policy');
        const committed = readCommitPath(repo, 'HEAD', '.aimhooman.json');
        assert.equal(committed.status, 'present');
        assert.equal(committed.content.toString(), policy);
    } finally {
        if (previous === undefined) delete process.env.GIT_LITERAL_PATHSPECS;
        else process.env.GIT_LITERAL_PATHSPECS = previous;
        rmSync(dir, { recursive: true, force: true });
    }
});

test('stagedPaths returns the destination of a staged rename', () => {
    const dir = freshRepo();
    try {
        execFileSync('git', ['config', 'diff.renames', 'false'], { cwd: dir });
        execFileSync('git', ['mv', 'README.md', '.env'], { cwd: dir });
        const repo = openRepo(dir);
        assert.deepEqual(stagedPaths(repo), ['.env']);
        const [entry] = stagedEntries(repo);
        assert.equal(entry.path, '.env');
        assert.equal(entry.sourcePath, 'README.md');
        assert.equal(entry.mode, '100644');
        assert.equal(entry.type, 'blob');
        assert.equal(entry.size, 1);
        assert.match(entry.oid, /^[0-9a-f]{40,64}$/);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('a low-similarity rename pairs its source instead of restoring every staged deletion', () => {
    // Git reads a threshold without a % sign as a fraction, so --find-renames=1
    // is 0.1, or 10%. A 3%-similar rename stays an add plus a delete there,
    // which trips the zero-similarity fallback and drags every unrelated staged
    // deletion back with it. 1% is the real floor and pairs the rename, so the
    // fallback never runs.
    const dir = freshRepo();
    try {
        const shared = Array.from({ length: 200 }, (_, i) => `common line number ${i}\n`);
        writeFileSync(join(dir, 'notes.txt'), shared.join(''));
        writeFileSync(join(dir, 'legacy.js'), 'dead module\n');
        execFileSync('git', ['add', 'notes.txt', 'legacy.js'], { cwd: dir });
        commit(dir, 'add fixture');

        rmSync(join(dir, 'notes.txt'));
        writeFileSync(join(dir, '.env'), shared.slice(0, 10).join('')
            + Array.from({ length: 190 }, (_, i) => `zzzz totally different payload ${i}\n`).join(''));
        execFileSync('git', ['add', '-A'], { cwd: dir });
        execFileSync('git', ['rm', '-q', 'legacy.js'], { cwd: dir });

        const repo = openRepo(dir);
        assert.deepEqual(stagedRenameSources(repo, ['.env']), ['notes.txt']);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('stagedPaths includes staged type changes', () => {
    const dir = freshRepo();
    try {
        rmSync(join(dir, 'README.md'));
        symlinkSync('target', join(dir, 'README.md'));
        execFileSync('git', ['add', 'README.md'], { cwd: dir });
        assert.deepEqual(stagedPaths(openRepo(dir)), ['README.md']);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('trackedEntries retains every blob candidate for an unresolved conflict', () => {
    const dir = freshRepo();
    try {
        const main = execFileSync(
            'git', ['branch', '--show-current'], { cwd: dir, encoding: 'utf8' },
        ).trim();
        writeFileSync(join(dir, 'conflict.txt'), 'base\n');
        execFileSync('git', ['add', 'conflict.txt'], { cwd: dir });
        commit(dir, 'conflict base');

        execFileSync('git', ['checkout', '-q', '-b', 'marker-side'], { cwd: dir });
        writeFileSync(join(dir, 'conflict.txt'), '// generated by AI\n');
        execFileSync('git', ['add', 'conflict.txt'], { cwd: dir });
        commit(dir, 'marker side');

        execFileSync('git', ['checkout', '-q', main], { cwd: dir });
        writeFileSync(join(dir, 'conflict.txt'), 'safe side\n');
        execFileSync('git', ['add', 'conflict.txt'], { cwd: dir });
        commit(dir, 'safe side');
        assert.throws(() => execFileSync('git', ['merge', 'marker-side'], {
            cwd: dir,
            stdio: ['ignore', 'pipe', 'pipe'],
        }));

        const entries = trackedEntries(openRepo(dir))
            .filter((entry) => entry.path === 'conflict.txt');
        assert.deepEqual(entries.map((entry) => entry.stage), [1, 2, 3]);
        assert.deepEqual(unmergedPaths(openRepo(dir)), ['conflict.txt']);
        const scan = scanEntries(openRepo(dir), newEngine('strict'), entries);
        assert.ok(scan.findings.some((finding) => finding.ruleId === 'marker.ai-authored'));
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('target path reads separate missing paths, invalid revisions, and object failures', () => {
    const dir = freshRepo();
    try {
        const repo = openRepo(dir);
        const missingStaged = readStagedPath(repo, '.aimhooman.json');
        const missingCommit = readCommitPath(repo, 'HEAD', '.aimhooman.json');
        assert.equal(missingStaged.status, 'missing');
        assert.equal(missingCommit.status, 'missing');
        assert.match(missingCommit.target, /^commit:[0-9a-f]{40,64}$/);
        assert.throws(
            () => readCommitPath(repo, 'does-not-exist', '.aimhooman.json'),
            GitRevisionError,
        );

        execFileSync('git', [
            'update-index', '--add', '--info-only', '--cacheinfo',
            '100644,1111111111111111111111111111111111111111,.aimhooman.json',
        ], { cwd: dir });
        assert.throws(
            () => readStagedPath(repo, '.aimhooman.json'),
            GitTargetReadError,
        );
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('staged and committed path reads return pinned policy object IDs', () => {
    const dir = freshRepo();
    try {
        const policy = '{"schema_version":1,"profile":"strict"}\n';
        writeFileSync(join(dir, '.aimhooman.json'), policy);
        execFileSync('git', ['add', '.aimhooman.json'], { cwd: dir });
        const repo = openRepo(dir);
        const staged = readStagedPath(repo, '.aimhooman.json');
        assert.equal(staged.status, 'present');
        assert.equal(staged.content.toString(), policy);
        assert.match(staged.oid, /^[0-9a-f]{40,64}$/);

        commit(dir, 'add policy');
        const committed = readCommitPath(repo, 'HEAD', '.aimhooman.json');
        assert.equal(committed.status, 'present');
        assert.equal(committed.oid, staged.oid);
        assert.equal(committed.content.toString(), policy);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('staged deletions retain metadata', () => {
    const dir = freshRepo();
    try {
        execFileSync('git', ['rm', '-q', 'README.md'], { cwd: dir });
        const repo = openRepo(dir);
        assert.deepEqual(stagedEntries(repo), [{
            path: 'README.md',
            oid: null,
            mode: null,
            type: 'deleted',
            status: 'D',
            size: null,
        }]);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('tracked entries read the current index', () => {
    const dir = freshRepo();
    try {
        // Windows rejects control characters in index paths before ls-files can
        // expose them. History-level NUL parsing covers that case separately;
        // this index test keeps a legal but non-trivial Windows path.
        const oddPath = process.platform === 'win32'
            ? 'tracked unicode å and spaces.txt'
            : 'tracked\nname.txt';
        const indexContent = '// ponytail: deferred cleanup\n';
        const oid = execFileSync('git', ['hash-object', '-w', '--stdin'], {
            cwd: dir,
            encoding: 'utf8',
            input: indexContent,
        }).trim();
        execFileSync('git', ['update-index', '-z', '--index-info'], {
            cwd: dir,
            input: Buffer.from(`100644 ${oid}\t${oddPath}\0`),
        });

        const repo = openRepo(dir);
        const entry = trackedEntries(repo).find((candidate) => candidate.path === oddPath);
        assert.equal(entry.stage, 0);
        assert.equal(entry.type, 'blob');
        assert.equal(entry.size, Buffer.byteLength(indexContent));
        const scan = scanEntries(repo, newEngine('strict'), [entry]);
        assert.ok(scan.findings.some((finding) => finding.ruleId === 'marker.corner-cut'));
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

// The companion test below stages the same volume but on paths absent from HEAD,
// where restoring and removing converge on an empty index diff. Tracking them
// first separates the two: restore --staged returns the file to its committed
// content, while rm --cached stages its deletion.
test('unstagePaths restores tracked files rather than deleting them when the pathspec exceeds the pipe buffer', () => {
    const dir = freshRepo();
    try {
        const paths = [];
        for (let i = 0; i < 500; i++) {
            const path = `tracked-${String(i).padStart(3, '0')}-${'x'.repeat(128)}`;
            paths.push(path);
            writeFileSync(join(dir, path), 'committed');
        }
        const pathspecs = Buffer.from(paths.join('\0') + '\0');
        assert.ok(pathspecs.length > 65536, 'fixture must exceed the 64 KiB pipe buffer');
        // Through gitBuf, which hands Git an input of this length as a file.
        const stage = () => gitBuf([
            '--literal-pathspecs', 'add', '--pathspec-from-file=-', '--pathspec-file-nul',
        ], dir, pathspecs);

        stage();
        commit(dir, 'track the fixture');
        for (const path of paths) writeFileSync(join(dir, path), 'staged edit');
        stage();

        const repo = openRepo(dir);
        assert.deepEqual(unstagePaths(repo, paths), paths);

        const deletions = execFileSync('git', [
            'diff', '--cached', '--name-only', '--diff-filter=D',
        ], { cwd: dir, encoding: 'utf8' }).trim();
        assert.equal(deletions, '', 'unstaging must not stage deletions of tracked files');
        assert.deepEqual(stagedPaths(repo), []);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('unstagePaths streams a path collection larger than the Windows command-line limit', () => {
    const dir = freshRepo();
    try {
        const paths = [];
        for (let i = 0; i < 500; i++) {
            const path = `batch-${String(i).padStart(3, '0')}-${'x'.repeat(128)}`;
            paths.push(path);
            writeFileSync(join(dir, path), 'x');
        }
        const pathspecs = Buffer.from(paths.join('\0') + '\0');
        gitBuf([
            '--literal-pathspecs', 'add',
            '--pathspec-from-file=-', '--pathspec-file-nul',
        ], dir, pathspecs);

        const repo = openRepo(dir);
        assert.equal(stagedPaths(repo).length, paths.length);
        assert.deepEqual(unstagePaths(repo, paths), paths);
        assert.deepEqual(stagedPaths(repo), []);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('snapshot entries preserve gitlinks without reading them as blobs', () => {
    const dir = freshRepo();
    try {
        const gitlinkOid = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: dir, encoding: 'utf8' }).trim();
        execFileSync('git', [
            'update-index', '--add', '--cacheinfo', `160000,${gitlinkOid},vendor/submodule`,
        ], { cwd: dir });

        const repo = openRepo(dir);
        const staged = stagedEntries(repo).find((entry) => entry.path === 'vendor/submodule');
        assert.equal(staged.oid, gitlinkOid);
        assert.equal(staged.mode, '160000');
        assert.equal(staged.type, 'commit');
        assert.equal(typeof staged.size, 'number');

        const tracked = trackedEntries(repo).find((entry) => entry.path === 'vendor/submodule');
        assert.equal(tracked.oid, gitlinkOid);
        assert.equal(tracked.mode, '160000');
        assert.equal(tracked.type, 'commit');
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('staged entry metadata reports oversized blobs without reading their content', () => {
    const dir = freshRepo();
    try {
        const size = 65 * 1024 * 1024;
        writeFileSync(join(dir, 'large.bin'), '');
        truncateSync(join(dir, 'large.bin'), size);
        execFileSync('git', ['add', 'large.bin'], { cwd: dir });

        const entry = stagedEntries(openRepo(dir)).find((candidate) => candidate.path === 'large.bin');
        assert.equal(entry.type, 'blob');
        assert.equal(entry.size, size);
        assert.match(entry.oid, /^[0-9a-f]{40,64}$/);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

const ZERO = '0'.repeat(40);

function git(dir, args) {
    return execFileSync('git', args, { cwd: dir, encoding: 'utf8' }).trim();
}

test('creating a branch from an already-gated tip introduces no commits', () => {
    // Every commit reachable from refs/heads/* was gated when that ref was
    // written, so branching off one re-scans nothing. Before this, a new branch
    // had an all-zero old tip and rescanned the entire ancestry on every
    // `git checkout -b`.
    const dir = freshRepo();
    try {
        writeFileSync(join(dir, 'a.txt'), 'a');
        git(dir, ['add', 'a.txt']);
        commit(dir, 'second');
        const tip = git(dir, ['rev-parse', 'HEAD']);

        const introduced = introducedCommits(openRepo(dir), [
            { oldObjectId: ZERO, newObjectId: tip, ref: 'refs/heads/feature' },
        ]);
        assert.deepEqual(introduced, []);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('creating a branch still scans commits that no local branch reaches', () => {
    const dir = freshRepo();
    try {
        const base = git(dir, ['rev-parse', 'HEAD']);
        const tree = git(dir, ['rev-parse', 'HEAD^{tree}']);
        const orphan = git(dir, ['commit-tree', tree, '-p', base, '-m', 'not on any branch']);

        const introduced = introducedCommits(openRepo(dir), [
            { oldObjectId: ZERO, newObjectId: orphan, ref: 'refs/heads/feature' },
        ]);
        assert.deepEqual(introduced, [orphan], 'an unreached commit must still be scanned');
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('a new branch is measured against any number of branches', () => {
    // As arguments the tips ran out of room, at about 780 branches on Windows.
    const dir = freshRepo();
    try {
        const base = git(dir, ['rev-parse', 'HEAD']);
        const tree = git(dir, ['rev-parse', 'HEAD^{tree}']);
        const made = git(dir, ['commit-tree', tree, '-p', base, '-m', 'made here']);
        writeFileSync(join(dir, '.git/packed-refs'), Array.from({ length: 60_000 }, (_, at) => `${base} refs/heads/b${at}\n`).join(''));

        const introduced = introducedCommits(openRepo(dir), [
            { oldObjectId: ZERO, newObjectId: made, ref: 'refs/heads/feature' },
        ]);
        assert.deepEqual(introduced, [made]);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('a tag reaching the proposed tip does not suppress the scan', () => {
    // Tags and remote refs are not gated by aimhooman, so they must never count
    // as proof that a commit was already checked. Only refs/heads/* may.
    const dir = freshRepo();
    try {
        const base = git(dir, ['rev-parse', 'HEAD']);
        const tree = git(dir, ['rev-parse', 'HEAD^{tree}']);
        const smuggled = git(dir, ['commit-tree', tree, '-p', base, '-m', 'smuggled']);
        git(dir, ['tag', 'poison', smuggled]);
        git(dir, ['update-ref', 'refs/remotes/origin/poison', smuggled]);

        const introduced = introducedCommits(openRepo(dir), [
            { oldObjectId: ZERO, newObjectId: smuggled, ref: 'refs/heads/feature' },
        ]);
        assert.deepEqual(introduced, [smuggled], 'an ungated tag must not pre-poison reachability');
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('a branch update that is already visible cannot exclude itself from its own scan', () => {
    // The reference-transaction hook can observe the ref it is being asked about
    // (Git shows it at the `committed` phase, and ref backends differ), so the
    // ref under review must never be used as its own negative.
    const dir = freshRepo();
    try {
        const base = git(dir, ['rev-parse', 'HEAD']);
        const tree = git(dir, ['rev-parse', 'HEAD^{tree}']);
        const proposed = git(dir, ['commit-tree', tree, '-p', base, '-m', 'proposed']);
        git(dir, ['update-ref', 'refs/heads/feature', proposed]);

        const introduced = introducedCommits(openRepo(dir), [
            { oldObjectId: ZERO, newObjectId: proposed, ref: 'refs/heads/feature' },
        ]);
        assert.deepEqual(introduced, [proposed], 'the ref under review must not gate itself');
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('an ordinary update scans commits another local branch carries, remote option or not', () => {
    // A local branch made before the guard, or with its hooks off, never passed
    // it. Its commits are scanned when they reach a guarded branch.
    const dir = freshRepo();
    try {
        const branch = git(dir, ['symbolic-ref', '--short', 'HEAD']);
        const base = git(dir, ['rev-parse', 'HEAD']);
        const tree = git(dir, ['rev-parse', 'HEAD^{tree}']);
        const unguarded = git(dir, ['commit-tree', tree, '-p', base, '-m', 'made with the hooks off']);
        git(dir, ['update-ref', 'refs/heads/side', unguarded]);
        const update = { oldObjectId: base, newObjectId: unguarded, ref: `refs/heads/${branch}` };

        assert.deepEqual(introducedCommits(openRepo(dir), [update], { firstBranchFromRemotes: true }), [unguarded]);
        assert.deepEqual(introducedCommits(openRepo(dir), [update]), [unguarded]);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('with no other local branch, a new ref skips only what a remote-tracking ref holds', () => {
    // A clone or a first pull creates the only branch there is, after the fetch
    // wrote the remote-tracking refs. Measuring it against nothing scanned its
    // whole history; commits no remote holds are still scanned.
    const dir = freshRepo();
    try {
        const branch = git(dir, ['symbolic-ref', '--short', 'HEAD']);
        const base = git(dir, ['rev-parse', 'HEAD']);
        const tree = git(dir, ['rev-parse', 'HEAD^{tree}']);
        const fetched = git(dir, ['commit-tree', tree, '-p', base, '-m', 'fetched']);
        const local = git(dir, ['commit-tree', tree, '-p', fetched, '-m', 'made here']);
        git(dir, ['update-ref', '-m', FETCHED, 'refs/remotes/origin/main', fetched]);
        git(dir, ['update-ref', '-d', `refs/heads/${branch}`]);
        const update = { oldObjectId: ZERO, newObjectId: local, ref: `refs/heads/${branch}` };

        assert.deepEqual(introducedCommits(openRepo(dir), [update], { firstBranchFromRemotes: true }), [local]);
        assert.deepEqual(introducedCommits(openRepo(dir), [update]), [base, fetched, local]);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('a remote-tracking ref holds what a fetch brought in only when a fetch, a pull or a clone wrote it', () => {
    const dir = freshRepo();
    try {
        const base = git(dir, ['rev-parse', 'HEAD']);
        const tree = git(dir, ['rev-parse', 'HEAD^{tree}']);
        const cases = [
            ['a fetch', 'fetch origin: fast-forward', true],
            ['a fetch with options', 'fetch -q --all: storing head', true],
            ['a pull', 'pull --rebase origin main: fast-forward', true],
            ['a clone', 'clone: from https://example.invalid/x.git', true],
            ['git update-ref with no message', undefined, false],
            ['a push', 'update by push', false],
            ['a rename', 'remote: renamed refs/remotes/a/main to refs/remotes/b/main', false],
            ['a message that only starts like a fetch', 'fetching by hand', false],
        ];
        cases.forEach(([label, message, counts], index) => {
            const oid = git(dir, ['commit-tree', tree, '-p', base, '-m', `case ${index}`]);
            git(dir, ['update-ref', ...(message === undefined ? [] : ['-m', message]), `refs/remotes/origin/team/case-${index}`, oid]);
            const repo = openRepo(dir);
            assert.equal(fetchedCommit(repo, oid), counts, label);
            assert.equal(fetchHeld(repo, [oid], [], base).has(oid), counts, `${label} (fetchHeld)`);
        });

        // A repository that keeps no reflog for the ref says nothing either way, as a clone does.
        const kept = git(dir, ['commit-tree', tree, '-p', base, '-m', 'no reflog']);
        git(dir, ['update-ref', 'refs/remotes/origin/quiet', kept]);
        rmSync(join(dir, '.git', 'logs', 'refs', 'remotes', 'origin', 'quiet'));
        assert.equal(fetchedCommit(openRepo(dir), kept), true, 'a ref with no reflog counts');
        const emptied = git(dir, ['commit-tree', tree, '-p', base, '-m', 'empty reflog']);
        git(dir, ['update-ref', 'refs/remotes/origin/emptied', emptied]);
        writeFileSync(join(dir, '.git', 'logs', 'refs', 'remotes', 'origin', 'emptied'), '');
        assert.equal(fetchedCommit(openRepo(dir), emptied), true, 'a ref whose reflog expired counts');

        // Only the newest entry is read: the ref was hand-made before a fetch moved it.
        const moved = git(dir, ['commit-tree', tree, '-p', base, '-m', 'moved']);
        git(dir, ['update-ref', 'refs/remotes/origin/moved', base]);
        git(dir, ['update-ref', '-m', FETCHED, 'refs/remotes/origin/moved', moved]);
        assert.equal(fetchedCommit(openRepo(dir), moved), true, 'a later fetch makes it count');
        const taken = git(dir, ['commit-tree', tree, '-p', base, '-m', 'taken']);
        git(dir, ['update-ref', '-m', FETCHED, 'refs/remotes/origin/taken', base]);
        git(dir, ['update-ref', 'refs/remotes/origin/taken', taken]);
        assert.equal(fetchedCommit(openRepo(dir), taken), false, 'a later hand-made move does not');
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('a symbolic remote-tracking ref holds nothing a hand-made ref it names does not', () => {
    const dir = freshRepo();
    try {
        const base = git(dir, ['rev-parse', 'HEAD']);
        const tree = git(dir, ['rev-parse', 'HEAD^{tree}']);
        const oid = git(dir, ['commit-tree', tree, '-p', base, '-m', 'forged']);
        git(dir, ['update-ref', 'refs/remotes/origin/main', oid]);
        git(dir, ['symbolic-ref', 'refs/remotes/origin/HEAD', 'refs/remotes/origin/main']);
        git(dir, ['symbolic-ref', 'refs/remotes/origin/alias', 'refs/remotes/origin/HEAD']);
        assert.equal(fetchedCommit(openRepo(dir), oid), false);
        assert.deepEqual(fetchEvidence(openRepo(dir)), []);
        // The same names, once a fetch wrote the branch they lead to: the branch counts, they do not need to.
        git(dir, ['update-ref', '-d', 'refs/remotes/origin/main']);
        git(dir, ['update-ref', '-m', FETCHED, 'refs/remotes/origin/main', oid]);
        assert.equal(fetchedCommit(openRepo(dir), oid), true);
        assert.deepEqual(fetchEvidence(openRepo(dir)), [oid]);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('what a fetch recorded stays recorded when a push, a rename or a hand-made move writes over the ref', () => {
    const dir = freshRepo();
    try {
        const base = git(dir, ['rev-parse', 'HEAD']);
        const tree = git(dir, ['rev-parse', 'HEAD^{tree}']);
        const commit = (parent, message) => git(dir, ['commit-tree', tree, '-p', parent, '-m', message]);
        const fetched = commit(base, 'fetched');
        const mine = commit(fetched, 'pushed');
        const taken = commit(mine, 'taken');
        git(dir, ['update-ref', '-m', FETCHED, 'refs/remotes/origin/main', fetched]);
        assert.equal(fetchedCommit(openRepo(dir), fetched), true);
        // A push writes "update by push": the commit it sets proves nothing, the fetch before it still does.
        git(dir, ['update-ref', '-m', 'update by push', 'refs/remotes/origin/main', mine]);
        assert.equal(fetchedCommit(openRepo(dir), fetched), true, 'what the fetch brought in');
        assert.equal(fetchedCommit(openRepo(dir), mine), false, 'what the push set');
        // So does a rename: the entries move with the ref, and the rename adds its own.
        git(dir, ['update-ref', '-m', 'remote: renamed refs/remotes/origin/main to refs/remotes/team/main', 'refs/remotes/team/main', mine]);
        git(dir, ['update-ref', '-d', 'refs/remotes/origin/main']);
        assert.equal(fetchedCommit(openRepo(dir), mine), false);
        // A hand-made move is no more a fetch than it was before one.
        git(dir, ['update-ref', 'refs/remotes/origin/hand', taken]);
        assert.equal(fetchedCommit(openRepo(dir), taken), false);
        assert.deepEqual(fetchEvidence(openRepo(dir)), []);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('a new branch is measured against what a fetch wrote, not a ref made by hand', () => {
    const dir = freshRepo();
    try {
        const branch = git(dir, ['symbolic-ref', '--short', 'HEAD']);
        const base = git(dir, ['rev-parse', 'HEAD']);
        const tree = git(dir, ['rev-parse', 'HEAD^{tree}']);
        const forged = git(dir, ['commit-tree', tree, '-p', base, '-m', 'forged']);
        const tip = git(dir, ['commit-tree', tree, '-p', forged, '-m', 'tip']);
        git(dir, ['update-ref', 'refs/remotes/origin/main', tip]);
        git(dir, ['update-ref', '-d', `refs/heads/${branch}`]);
        const update = { oldObjectId: ZERO, newObjectId: tip, ref: `refs/heads/${branch}` };

        assert.deepEqual(introducedCommits(openRepo(dir), [update], { firstBranchFromRemotes: true }), [base, forged, tip]);
        git(dir, ['update-ref', '-d', 'refs/remotes/origin/main']);
        git(dir, ['update-ref', '-m', FETCHED, 'refs/remotes/origin/main', tip]);
        assert.deepEqual(introducedCommits(openRepo(dir), [update], { firstBranchFromRemotes: true }), [tip]);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('any number of hand-made refs leaves what a fetch recorded counting, and what they hold not', () => {
    const dir = freshRepo();
    try {
        const base = git(dir, ['rev-parse', 'HEAD']);
        const tree = git(dir, ['rev-parse', 'HEAD^{tree}']);
        const oid = git(dir, ['commit-tree', tree, '-p', base, '-m', 'fetched']);
        const forged = git(dir, ['commit-tree', tree, '-p', base, '-m', 'forged']);
        git(dir, ['update-ref', '-m', FETCHED, 'refs/remotes/origin/main', oid]);
        const names = Array.from({ length: 1500 }, (_, index) => `refs/remotes/origin/stale/${'x'.repeat(40)}-${index}`);
        gitBuf(['update-ref', '--stdin'], dir, names.map((name) => `create ${name} ${forged}\n`).join(''));
        assert.deepEqual(fetchEvidence(openRepo(dir)), [oid]);
        assert.equal(fetchedCommit(openRepo(dir), oid), true);
        assert.equal(fetchedCommit(openRepo(dir), forged), false);
        assert.deepEqual(fetchHeld(openRepo(dir), [oid, forged], [], null), new Set([oid]));
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('a recorded fetch of a commit that was pruned does not stop the others from counting', () => {
    const dir = freshRepo();
    try {
        const base = git(dir, ['rev-parse', 'HEAD']);
        const tree = git(dir, ['rev-parse', 'HEAD^{tree}']);
        const oid = git(dir, ['commit-tree', tree, '-p', base, '-m', 'fetched']);
        git(dir, ['update-ref', '-m', FETCHED, 'refs/remotes/origin/main', oid]);
        // An entry that names an object this repository no longer holds.
        const log = join(dir, '.git', 'logs', 'refs', 'remotes', 'origin', 'gone');
        mkdirSync(join(dir, '.git', 'logs', 'refs', 'remotes', 'origin'), { recursive: true });
        writeFileSync(log, `${'0'.repeat(40)} ${'a'.repeat(40)} N <n@e> 1700000000 +0000\tfetch origin: storing head\n`);
        git(dir, ['update-ref', 'refs/remotes/origin/gone', base]);
        assert.deepEqual(fetchEvidence(openRepo(dir)), [oid]);
        assert.equal(fetchedCommit(openRepo(dir), oid), true);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('committer addresses are read for many commits at once, lower case', () => {
    const dir = freshRepo();
    try {
        const repo = openRepo(dir);
        const base = git(dir, ['rev-parse', 'HEAD']);
        const tree = git(dir, ['rev-parse', 'HEAD^{tree}']);
        const by = (email, parent) => execFileSync('git', ['commit-tree', tree, '-p', parent, '-m', email], {
            cwd: dir,
            encoding: 'utf8',
            env: { ...process.env, GIT_COMMITTER_NAME: 'N', GIT_COMMITTER_EMAIL: email },
        }).trim();
        const mate = by('Mate@Example.com', base);
        const mine = by('t@t', mate);
        assert.deepEqual([...localCommitters(repo)], ['t@t']);
        const addresses = committerAddresses(repo, [base, mate, mine]);
        assert.deepEqual([...addresses], [[base, 't@t'], [mate, 'mate@example.com'], [mine, 't@t']]);
        assert.equal(committerAddresses(repo, []).size, 0);
        // A commit Git cannot read leaves the others unread rather than guessed.
        assert.equal(committerAddresses(repo, [base, 'a'.repeat(40)]).size, 0);
        assert.throws(() => committerAddresses(repo, ['HEAD']), /full Git object ID/);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('the addresses Git commits with here are lower case, and an address given to one command is one of them', () => {
    const dir = freshRepo();
    try {
        const repo = openRepo(dir);
        git(dir, ['config', 'user.email', 'T@Example.INVALID']);
        assert.deepEqual([...localCommitters(repo)], ['t@example.invalid']);
        const keys = ['GIT_COMMITTER_EMAIL', 'GIT_COMMITTER_NAME'];
        const before = keys.map((key) => process.env[key]);
        process.env.GIT_COMMITTER_EMAIL = 'Other@Example.INVALID';
        process.env.GIT_COMMITTER_NAME = 'Other';
        try {
            assert.deepEqual([...localCommitters(repo)].sort(), ['other@example.invalid', 't@example.invalid']);
        } finally {
            keys.forEach((key, at) => {
                if (before[at] === undefined) delete process.env[key];
                else process.env[key] = before[at];
            });
        }
        // Nothing to commit with: there is none, and nothing can be told apart.
        git(dir, ['config', 'user.useConfigOnly', 'true']);
        git(dir, ['config', 'user.email', '']);
        git(dir, ['config', 'user.name', '']);
        assert.equal(localCommitters(repo).size, 0);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('FETCH_HEAD lists what another repository sent and leaves out what this one sent itself', () => {
    const dir = freshRepo();
    try {
        const repo = openRepo(dir);
        const sent = (digit, where) => `${digit.repeat(40)}\t\tbranch 'main' of ${where}`;
        writeFileSync(join(repo.gitDir, 'FETCH_HEAD'), [
            sent('a', '.'), sent('b', dir), sent('c', `file://${dir}`), sent('d', join(dir, '.git')),
            sent('1', 'https://example.com/team/repo'),
            `${'2'.repeat(40)}\tnot-for-merge\tbranch 'dev' of git@example.com:team/repo`,
            sent('3', tmpdir()),
            '',
        ].join('\n'));
        assert.deepEqual(fetchHeadObjects(repo), ['1'.repeat(40), '2'.repeat(40), '3'.repeat(40)]);

        // Git records an address without its .git, and reads a % that escapes nothing as itself.
        const named = join(dir, '100%/here.git');
        execFileSync('git', ['init', '-q', named]);
        const here = openRepo(named);
        writeFileSync(join(here.gitDir, 'FETCH_HEAD'), [
            sent('a', join(dir, '100%/here')), sent('b', '../here'),
            sent('c', `file://${dir}/100%/here`), sent('d', `file://${dir}/100%25/here`),
            sent('1', `file://${dir}/100%/there`),
            '',
        ].join('\n'));
        assert.deepEqual(fetchHeadObjects(here), ['1'.repeat(40)]);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('the commits a fetch holds are told apart in one call, bounded by the old tip', () => {
    const dir = freshRepo();
    try {
        const repo = openRepo(dir);
        const base = git(dir, ['rev-parse', 'HEAD']);
        const tree = git(dir, ['rev-parse', 'HEAD^{tree}']);
        const c1 = git(dir, ['commit-tree', tree, '-p', base, '-m', 'one']);
        const c2 = git(dir, ['commit-tree', tree, '-p', c1, '-m', 'two']);
        const c3 = git(dir, ['commit-tree', tree, '-p', c2, '-m', 'three']);
        git(dir, ['update-ref', '-m', FETCHED, 'refs/remotes/origin/main', c2]);
        const held = (oids, tips = []) => [...fetchHeld(repo, oids, tips, base)].sort();
        // c2 is on a remote-tracking ref and c1 is its parent; c3 is nobody's.
        assert.deepEqual(held([c1, c2, c3]), [c1, c2].sort());
        // A tip of the same transaction counts, one Git cannot walk only narrows.
        assert.deepEqual(held([c3], [c3]), [c3]);
        assert.deepEqual(held([c1, c3], ['a'.repeat(40)]), [c1]);
        assert.equal(fetchHeld(repo, [], [], base).size, 0);
        assert.equal(fetchHeld(repo, [c3], [], null).size, 0, 'the old tip is optional');
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('tracked entries leave gitlinks out of the cat-file metadata read', () => {
    // A gitlink (mode 160000) pins a commit of another repository: the object
    // is never present locally, and in a partial clone asking cat-file about
    // it triggers a promisor fetch that aborts the whole batch ("not our
    // ref"), which surfaced as an EPIPE and a failed scan. Found by the
    // OpenSSL field run — its 11 submodule pins killed `audit` on a blob:none
    // clone.
    const origin = mkdtempSync(join(tmpdir(), 'aim-gitx-origin-'));
    const stage = mkdtempSync(join(tmpdir(), 'aim-gitx-stage-'));
    const parent = mkdtempSync(join(tmpdir(), 'aim-gitx-partial-'));
    try {
        execFileSync('git', ['init', '-q', '-b', 'main', '--bare'], { cwd: origin });
        execFileSync('git', ['init', '-q', '-b', 'main'], { cwd: stage });
        execFileSync('git', ['config', 'user.email', 't@t'], { cwd: stage });
        execFileSync('git', ['config', 'user.name', 't'], { cwd: stage });
        writeFileSync(join(stage, 'README.md'), 'x');
        execFileSync('git', ['add', 'README.md'], { cwd: stage });
        execFileSync('git', ['commit', '-q', '-m', 'init'], { cwd: stage });
        execFileSync('git', ['push', '-q', origin, 'HEAD:refs/heads/main'], { cwd: stage });

        // file:// forces the pack protocol, so the promisor configuration
        // sticks; a directory clone would hardlink every object instead.
        execFileSync('git', ['clone', '-q', '--filter=blob:none', `file://${origin}`, 'work'], { cwd: parent });
        const work = join(parent, 'work');
        execFileSync('git', ['config', 'user.email', 't@t'], { cwd: work });
        execFileSync('git', ['config', 'user.name', 't'], { cwd: work });

        // A gitlink whose OID exists nowhere. Before the fix, the metadata
        // read asked cat-file about it, the promisor fetch failed, and git
        // aborted mid-batch.
        const pin = '1'.repeat(40);
        execFileSync('git', ['update-index', '--add', '--cacheinfo', `160000,${pin},vendor/sub`], { cwd: work });

        const entries = trackedEntries(openRepo(work));
        const gitlink = entries.find((entry) => entry.path === 'vendor/sub');
        assert.ok(gitlink, 'the gitlink entry is missing from the snapshot');
        assert.equal(gitlink.type, 'commit');
        assert.equal(gitlink.size, null);
        assert.ok(
            entries.some((entry) => entry.path === 'README.md' && entry.type === 'blob'),
            'ordinary blobs still get their metadata',
        );
    } finally {
        rmSync(origin, { recursive: true, force: true });
        rmSync(stage, { recursive: true, force: true });
        rmSync(parent, { recursive: true, force: true });
    }
});

// The pathspec list is handed to git as a file rather than through its stdin,
// so the temporary directory holding it has to go even when git rejects the
// pathspec. A leak here would accumulate one directory per failed repair.
test('unstagePaths removes its pathspec file when git rejects the pathspec', () => {
    const dir = freshRepo();
    // Other test files run in parallel and create their own pathspec
    // directories in the shared temp dir, so count inside a private one.
    const scratch = mkdtempSync(join(tmpdir(), 'aim-pathspec-scratch-'));
    const saved = { TMPDIR: process.env.TMPDIR, TEMP: process.env.TEMP, TMP: process.env.TMP };
    try {
        const repo = openRepo(dir);
        Object.assign(process.env, { TMPDIR: scratch, TEMP: scratch, TMP: scratch });
        assert.throws(() => unstagePaths(repo, ['no-such-path-in-this-repo']));
        const leaked = readdirSync(scratch).filter((name) => name.startsWith('aimhooman-pathspec-'));
        assert.deepEqual(leaked, [], 'the pathspec directory must not survive a failed unstage');
    } finally {
        for (const [name, value] of Object.entries(saved)) {
            if (value === undefined) delete process.env[name];
            else process.env[name] = value;
        }
        rmSync(scratch, { recursive: true, force: true });
        rmSync(dir, { recursive: true, force: true });
    }
});

// An input longer than a pipe surely takes is written while Git reads it, and on macOS that
// write now and then does not end before the time of the call is over: of 9,000 calls each,
// none did so with 16 KB, 20 with 64 KB and 10 with 200 KB, and none with a file.
test('an input too long for a pipe reaches Git as a file that has no name', { skip: process.platform === 'win32' }, () => {
    const dir = mkdtempSync(join(tmpdir(), 'aim-gitx-fed-'));
    const saved = { PATH: process.env.PATH, TMPDIR: process.env.TMPDIR };
    const open = () => readdirSync('/dev/fd').length;
    try {
        mkdirSync(join(dir, 'tmp'));
        // In the place of Git: what its input is, how many bytes it reads from it, and how many
        // entries the temporary directory has while it runs.
        writeFileSync(join(dir, 'git'), '#!/bin/sh\nif [ -f /dev/stdin ]; then printf "file "; else printf "pipe "; fi\ncat | wc -c | tr -d " \\n"\nprintf " %s" "$(ls "$TMPDIR" | wc -l | tr -d " ")"\n');
        chmodSync(join(dir, 'git'), 0o755);
        Object.assign(process.env, { PATH: `${dir}${delimiter}${saved.PATH}`, TMPDIR: join(dir, 'tmp') });
        const before = open();
        // A text is its bytes on either way in.
        assert.equal(String(gitBuf([], dir, 'é'.repeat(4096))), 'pipe 8192 0');
        // No entry while Git runs: a check that the hook's deadline cuts off runs no finally
        // block, and would leave one.
        assert.equal(String(gitBuf([], dir, Buffer.alloc(8193, 'a'))), 'file 8193 0');
        assert.equal(String(gitBuf([], dir, 'é'.repeat(4097))), 'file 8194 0');
        assert.equal(open(), before, 'the file of an input is closed after the call');
        // Where no file can be made, through the pipe as before.
        process.env.TMPDIR = join(dir, 'missing');
        assert.equal(String(gitBuf([], dir, Buffer.alloc(8193, 'a'))), 'pipe 8193 0');
    } finally {
        for (const [name, value] of Object.entries(saved)) {
            if (value === undefined) delete process.env[name];
            else process.env[name] = value;
        }
        rmSync(dir, { recursive: true, force: true });
    }
});

test('a long input is read whole by Git, and what Git says of one it refuses is kept', () => {
    const dir = freshRepo();
    try {
        const content = Buffer.from('a line of the input\n'.repeat(20000));
        writeFileSync(join(dir, 'same.txt'), content);
        const expected = execFileSync('git', ['hash-object', '--no-filters', 'same.txt'], { cwd: dir, encoding: 'utf8' });
        assert.equal(String(gitBuf(['hash-object', '--stdin'], dir, content)), expected);
        assert.throws(() => gitBuf(['rev-list', '--stdin'], dir, content), (error) => error.status === 128 && /bad revision/.test(String(error.stderr)));
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('mergeHeads lists what a merge in progress brings in, and the staged paths that differ from it', () => {
    const dir = freshRepo();
    try {
        const git = (...args) => execFileSync('git', args, { cwd: dir, encoding: 'utf8' }).trim();
        const main = git('branch', '--show-current');
        assert.deepEqual(mergeHeads(openRepo(dir)), [], 'no merge under way');
        git('checkout', '-q', '-b', 'side');
        writeFileSync(join(dir, 'side.txt'), 'side\n');
        writeFileSync(join(dir, 'shared.txt'), 'side\n');
        git('add', 'side.txt', 'shared.txt');
        commit(dir, 'side');
        const side = git('rev-parse', 'HEAD');
        git('checkout', '-q', main);
        writeFileSync(join(dir, 'main.txt'), 'main\n');
        writeFileSync(join(dir, 'shared.txt'), 'main\n');
        git('add', 'main.txt', 'shared.txt');
        commit(dir, 'main');
        assert.throws(() => git('merge', '--no-commit', '--no-ff', 'side'));
        const repo = openRepo(dir);
        assert.deepEqual(mergeHeads(repo), [side]);

        // side.txt came in unchanged from the merged commit; the conflict is unmerged, and a hand edit is the merge's own.
        writeFileSync(join(dir, 'shared.txt'), 'main\nside\n');
        git('add', 'shared.txt');
        writeFileSync(join(dir, 'extra.txt'), 'extra\n');
        git('add', 'extra.txt');
        const differing = new Set(stagedPathsDifferingFrom(repo, side));
        assert.equal(differing.has('side.txt'), false, 'the merged commit holds it the same way');
        assert.equal(differing.has('shared.txt'), true, 'resolved differently from the merged commit');
        assert.equal(differing.has('extra.txt'), true, 'added by the merge');
        assert.equal(differing.has('main.txt'), true, 'the merged commit lacks it');
        assert.throws(() => stagedPathsDifferingFrom(repo, 'not-an-oid'), /full Git object ID/);

        writeFileSync(join(dir, '.git', 'MERGE_HEAD'), `${side}\nnot a commit\n`);
        assert.deepEqual(mergeHeads(repo), [side], 'only object IDs are taken');
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('readCommitPath remembers what a commit holds, hands each caller its own copy, and never keeps a moving name', () => {
    const dir = freshRepo();
    try {
        const git = (...args) => execFileSync('git', args, { cwd: dir, encoding: 'utf8' }).trim();
        const policy = (profile) => JSON.stringify({ schema_version: 1, profile });
        writeFileSync(join(dir, '.aimhooman.json'), policy('clean'));
        git('add', '.aimhooman.json');
        commit(dir, 'clean policy');
        const first = git('rev-parse', 'HEAD');
        const repo = openRepo(dir);

        // The first read goes to Git, and the ones after it come out of what is remembered:
        // a caller that scribbles on either copy must change nothing for the next.
        const read = readCommitPath(repo, first, '.aimhooman.json');
        assert.equal(read.status, 'present');
        read.content.fill(0);
        const remembered = readCommitPath(repo, first, '.aimhooman.json');
        assert.match(remembered.content.toString(), /"clean"/, 'a scribble on the first copy');
        remembered.content.fill(0);
        assert.match(readCommitPath(repo, first, '.aimhooman.json').content.toString(), /"clean"/, 'a scribble on a copy from memory');
        assert.equal(readCommitPath(repo, first, 'absent.txt').status, 'missing');
        assert.equal(readCommitPath(repo, first, 'absent.txt').content, null);

        // A branch and HEAD follow the commit they name, so they are asked again every time.
        git('branch', 'topic');
        assert.match(readCommitPath(repo, 'topic', '.aimhooman.json').content.toString(), /"clean"/);
        writeFileSync(join(dir, '.aimhooman.json'), policy('strict'));
        git('add', '.aimhooman.json');
        commit(dir, 'strict policy');
        git('branch', '-f', 'topic', 'HEAD');
        assert.match(readCommitPath(repo, 'topic', '.aimhooman.json').content.toString(), /"strict"/);
        assert.match(readCommitPath(repo, 'HEAD', '.aimhooman.json').content.toString(), /"strict"/);
        assert.match(readCommitPath(repo, first, '.aimhooman.json').content.toString(), /"clean"/);

        // A failure is not remembered: a commit that arrives later is found.
        const later = '0123456789abcdef0123456789abcdef01234567';
        for (let attempt = 0; attempt < 2; attempt += 1) {
            assert.throws(() => readCommitPath(repo, later, '.aimhooman.json'), GitRevisionError);
        }
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('parseRawDiff marks mode-only changes without marking content changes', () => {
    const oidA = 'a'.repeat(40);
    const oidB = 'b'.repeat(40);
    const buf = Buffer.from([
        `:100644 100755 ${oidA} ${oidA} M\0script.sh`,
        `:100644 100644 ${oidA} ${oidB} M\0changed.js`,
        `:000000 100644 ${'0'.repeat(40)} ${oidB} A\0added.js`,
        '',
    ].join('\0'));
    const entries = parseRawDiff(buf, 'diff-tree');
    assert.equal(entries.length, 3);
    assert.equal(entries[0].path, 'script.sh');
    assert.equal(entries[0].modeOnly, true);
    assert.equal(entries[1].path, 'changed.js');
    assert.equal(Boolean(entries[1].modeOnly), false);
    assert.equal(entries[2].path, 'added.js');
    assert.equal(Boolean(entries[2].modeOnly), false);
});
