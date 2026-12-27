import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { protectedPathAuthorizationPlan } from '../scripts/authorize-owner-paths.mjs';
import { runCiHistory } from '../scripts/scan-ci-history.mjs';
import { selectPushBase } from '../src/history-scan.mjs';

function repository() {
    const root = mkdtempSync(join(tmpdir(), 'aim-ci-history-'));
    git(root, ['init', '-q']);
    git(root, ['config', 'user.name', 'CI History Test']);
    git(root, ['config', 'user.email', 'ci-history@example.com']);
    writeFileSync(join(root, 'README.md'), 'root\n');
    git(root, ['add', 'README.md']);
    git(root, ['commit', '-q', '-m', 'root']);
    return root;
}

function git(cwd, args) {
    return execFileSync('git', args, { cwd, encoding: 'utf8' }).trim();
}

test('protected path discovery follows introduced commits and includes deletion-only ranges', () => {
    const root = repository();
    try {
        const base = git(root, ['rev-parse', 'HEAD']);
        writeFileSync(join(root, 'AGENTS.md'), 'reviewed instructions\n');
        git(root, ['add', 'AGENTS.md']);
        git(root, ['commit', '-q', '-m', 'add instructions']);
        const added = git(root, ['rev-parse', 'HEAD']);
        git(root, ['rm', '-q', 'AGENTS.md']);
        git(root, ['commit', '-q', '-m', 'remove instructions']);
        const head = git(root, ['rev-parse', 'HEAD']);

        assert.deepEqual(protectedPathAuthorizationPlan(base, head, root).paths, ['AGENTS.md']);
        assert.deepEqual(protectedPathAuthorizationPlan(added, head, root).paths, ['AGENTS.md']);
    } finally {
        rmSync(root, { recursive: true, force: true });
    }
});

test('new branch push selection uses the default-branch merge base or root bootstrap', () => {
    const root = repository();
    try {
        const main = git(root, ['rev-parse', 'HEAD']);
        git(root, ['update-ref', 'refs/remotes/origin/main', main]);
        assert.equal(selectPushBase({
            before: '0'.repeat(40), head: main, refName: 'topic', defaultBranch: 'main', cwd: root,
        }), null);

        git(root, ['checkout', '-q', '-b', 'topic']);
        writeFileSync(join(root, 'topic.txt'), 'topic\n');
        git(root, ['add', 'topic.txt']);
        git(root, ['commit', '-q', '-m', 'topic']);
        const topic = git(root, ['rev-parse', 'HEAD']);
        assert.equal(selectPushBase({
            before: '0'.repeat(40), head: topic, refName: 'topic', defaultBranch: 'main', cwd: root,
        }), main);
        assert.equal(selectPushBase({
            before: main, head: topic, refName: 'topic', defaultBranch: 'main', cwd: root,
        }), main);

        git(root, ['checkout', '-q', '--orphan', 'orphan']);
        git(root, ['rm', '-q', '-rf', '.']);
        writeFileSync(join(root, 'orphan.txt'), 'orphan\n');
        git(root, ['add', 'orphan.txt']);
        git(root, ['commit', '-q', '-m', 'orphan']);
        const orphan = git(root, ['rev-parse', 'HEAD']);
        assert.equal(selectPushBase({
            before: '0'.repeat(40), head: orphan, refName: 'orphan', defaultBranch: 'main', cwd: root,
        }), '0'.repeat(40));
    } finally {
        rmSync(root, { recursive: true, force: true });
    }
});

test('force push with an unreachable before object scans all reachable history', () => {
    const root = repository();
    try {
        const head = git(root, ['rev-parse', 'HEAD']);
        const unavailable = 'f'.repeat(head.length);
        assert.equal(selectPushBase({
            before: unavailable, head, refName: 'main', defaultBranch: 'main', cwd: root,
        }), '0'.repeat(head.length));
    } finally {
        rmSync(root, { recursive: true, force: true });
    }
});

// The action's own step, run the way a runner runs it, with the final check
// echoed: each push shape gets the scan base the docs promise.
test('the action step picks a scan base for each push shape', (t) => {
    if (process.platform === 'win32') {
        t.skip('runs the step under bash');
        return;
    }
    const root = join(import.meta.dirname, '..');
    const action = readFileSync(join(root, 'action.yml'), 'utf8').replace(/\r\n/g, '\n');
    const block = action.split('- name: Check the introduced commits\n')[1].split('\n      shell: bash')[0];
    const step = block.split('\n').slice(1).map((line) => line.replace(/^ {8}/, '')).join('\n')
        .replace(/node "\$GITHUB_ACTION_PATH\/bin\/aimhooman\.mjs" check --range/, 'echo RANGE')
        .replace(/aimhooman check --range/, 'echo RANGE');
    const dir = repository();
    try {
        const script = join(dir, '.git', 'step.sh');
        writeFileSync(script, step);
        const run = (base, head, refName, extraEnv = {}) => spawnSync('bash', ['--noprofile', '--norc', '-eo', 'pipefail', script], {
            cwd: dir,
            encoding: 'utf8',
            env: { ...process.env, GITHUB_ACTION_PATH: root, BASE: base, HEAD: head, PROFILE: 'strict', REF_NAME: refName, DEFAULT_BRANCH: 'main', ...extraEnv },
        });
        const zero = '0'.repeat(40);
        git(dir, ['commit', '-q', '--allow-empty', '-m', 'base']);
        const main = git(dir, ['rev-parse', 'HEAD']);
        git(dir, ['update-ref', 'refs/remotes/origin/main', main]);
        git(dir, ['checkout', '-q', '-b', 'feature']);
        git(dir, ['commit', '-q', '--allow-empty', '-m', 'feature']);
        const feature = git(dir, ['rev-parse', 'HEAD']);

        const defaultRun = run(zero, feature, 'feature');
        assert.match(defaultRun.stdout, new RegExp(`RANGE ${main}\\.\\.\\.${feature}`));
        assert.doesNotMatch(defaultRun.stdout, /--advisory-reviews/);
        assert.match(
            run(zero, feature, 'feature', { ADVISORY_REVIEWS: 'true' }).stdout,
            new RegExp(`RANGE ${main}\\.\\.\\.${feature} --profile strict --advisory-reviews`),
        );
        const invalidAdvisory = run(zero, feature, 'feature', { ADVISORY_REVIEWS: 'yes' });
        assert.equal(invalidAdvisory.status, 20);
        assert.match(invalidAdvisory.stderr, /advisory-reviews must be 'true' or 'false'/);
        const empty = run(zero, main, 'empty');
        assert.equal(empty.status, 0);
        assert.match(empty.stdout, /adds no commits outside main/);
        assert.match(run('1'.repeat(40), feature, 'feature').stdout, new RegExp(`RANGE ${zero}\\.\\.\\.${feature}`));
        const missing = run(zero, '2'.repeat(40), 'feature');
        assert.equal(missing.status, 20);
        assert.match(missing.stderr, /^aimhooman: Git revision/);

        // Running the unmodified step with no version input executes the
        // bundled CLI directly against the selected commit range.
        const realScript = join(dir, '.git', 'step-real.sh');
        writeFileSync(realScript, block.split('\n').slice(1).map((line) => line.replace(/^ {8}/, '')).join('\n'));
        const bundled = spawnSync('bash', ['--noprofile', '--norc', '-eo', 'pipefail', realScript], {
            cwd: dir,
            encoding: 'utf8',
            env: { ...process.env, GITHUB_ACTION_PATH: root, BASE: zero, HEAD: feature, PROFILE: 'strict', REF_NAME: 'feature', DEFAULT_BRANCH: 'main' },
        });
        assert.equal(bundled.status, 0, bundled.stderr);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('action.yml defaults to the bundled CLI and pins npm install with --ignore-scripts', () => {
    const root = join(import.meta.dirname, '..');
    const action = readFileSync(join(root, 'action.yml'), 'utf8').replace(/\r\n/g, '\n');
    const testsWorkflow = readFileSync(join(root, '.github/workflows/test.yml'), 'utf8');
    const releaseWorkflow = readFileSync(join(root, '.github/workflows/release.yml'), 'utf8');

    assert.match(action, /version:\n[\s\S]*?default:\s*''/);
    assert.match(action, /profile:\n[\s\S]*?default:\s*strict/);
    assert.match(action, /advisory-reviews:\n[\s\S]*?default:\s*'false'/);
    assert.match(action, /ADVISORY_REVIEWS:\s*\$\{\{\s*inputs\.advisory-reviews\s*\}\}/);
    assert.match(action, /if \[ "\$\{ADVISORY_REVIEWS:-false\}" = "true" \]; then\n\s*ADVISORY_FLAG="--advisory-reviews"/);
    assert.match(action, /if:\s*\$\{\{\s*inputs\.version != ''\s*\}\}/);
    assert.match(action, /npm install -g --ignore-scripts @rmyndharis\/aimhooman@"\$AIMHOOMAN_VERSION"/);
    assert.match(action, /node "\$GITHUB_ACTION_PATH\/bin\/aimhooman\.mjs" check --range "\$BASE\.\.\.\$HEAD" --profile "\$PROFILE" \$\{ADVISORY_FLAG:\+"\$ADVISORY_FLAG"\}/);
    const setupNodePin = /actions\/setup-node@([0-9a-f]{40})/.exec(releaseWorkflow)?.[1];
    assert.ok(setupNodePin);
    assert.equal(/actions\/setup-node@([0-9a-f]{40})/.exec(testsWorkflow)?.[1], setupNodePin);
    assert.equal(/actions\/setup-node@([0-9a-f]{40})/.exec(action)?.[1], setupNodePin);
});

test('push workflow scans history; release workflow cuts a tag into a direct npm publish', () => {
    const root = join(import.meta.dirname, '..');
    const testsWorkflow = readFileSync(join(root, '.github/workflows/test.yml'), 'utf8');
    // Windows checkouts convert the workflow to CRLF; the job split below reads lines.
    const releaseWorkflow = readFileSync(join(root, '.github/workflows/release.yml'), 'utf8')
        .replace(/\r\n/g, '\n');

    // The test workflow scans pushed/pulled history through the shared entry point.
    assert.match(testsWorkflow, /CI_HISTORY_CONTEXT:\s*push/);
    assert.match(testsWorkflow, /permissions:\s*\n\s*actions:\s*read/);
    assert.doesNotMatch(testsWorkflow, /event\.before != ['"]0{40}['"]/);
    assert.match(testsWorkflow, /GITHUB_REPOSITORY:\s*\$\{\{ github\.repository \}\}/);
    assert.match(testsWorkflow, /GITHUB_TOKEN:\s*\$\{\{ github\.token \}\}/);
    assert.match(testsWorkflow, /node scripts\/authorize-owner-paths\.mjs/);
    assert.doesNotMatch(testsWorkflow, /pull-requests:\s*read|CODEOWNERS|approval/);
    assert.match(testsWorkflow, /node:\s*['"]22\.8\.0['"]/);
    assert.match(testsWorkflow, /persist-credentials:\s*false/);
    assert.match(testsWorkflow, /npm ci --ignore-scripts/);

    // The release workflow cuts a version tag into a direct npm publish with
    // provenance, gated by the same verification the push workflow runs.
    assert.match(releaseWorkflow, /tags:\s*\["v\*"\]/);
    assert.match(releaseWorkflow, /node-version:\s*24/);
    assert.match(releaseWorkflow, /registry-url:\s*https:\/\/registry\.npmjs\.org/);
    // Verify runs the dev packages with read access only. Publish alone may
    // write, publishes the tarball verify tested, and refuses a tag that is
    // not on main or does not name the package version.
    const [top, verifyJob, publishJob] = releaseWorkflow.split(/\n {2}(?:verify|publish):\n/);
    assert.ok(publishJob, 'release workflow has a verify job and then a publish job');
    assert.doesNotMatch(top + verifyJob, /:\s*write/);
    assert.match(verifyJob, /npm ci --ignore-scripts/);
    assert.match(verifyJob, /AIMHOOMAN_ARTIFACT_DIR:[^\n]*\n\s*run:\s*npm run verify/);
    assert.match(verifyJob, /actions\/upload-artifact@[0-9a-f]{40} /);
    assert.match(publishJob, /needs:\s*verify\n/);
    assert.match(publishJob, /contents:\s*write/);
    assert.match(publishJob, /id-token:\s*write/);
    assert.match(publishJob, /git fetch [^\n]*origin \+refs\/heads\/main:refs\/remotes\/origin\/main\n/);
    assert.match(publishJob, /git merge-base --is-ancestor "\$GITHUB_SHA" origin\/main \|\|/);
    assert.match(publishJob, /\[ "\$TAG" = "v\$VERSION" \] \|\|/);
    assert.match(publishJob, /actions\/download-artifact@[0-9a-f]{40} /);
    assert.match(publishJob, /npm publish "\$RUNNER_TEMP\/package\/[^"]+\.tgz" --provenance/);
    assert.doesNotMatch(publishJob, /npm (?:ci|install|pack|run)\b/);
    // Trusted publishing, so no npm credential may reappear in the workflow:
    // the OIDC exchange is what authenticates, and a token added back beside it
    // would be a long-lived secret doing nothing but waiting to leak. This
    // matches the usage forms, not the words — the step comment explains the
    // scheme and naming it there is not a credential.
    assert.doesNotMatch(releaseWorkflow, /NODE_AUTH_TOKEN\s*:/);
    assert.doesNotMatch(releaseWorkflow, /\$\{\{\s*secrets\./);
});

test('runCiHistory returns 0 without scanning when selectBase returns null', async () => {
    const logs = [];
    const status = await runCiHistory({
        env: {
            CI_HISTORY_CONTEXT: 'push',
            BASE_SHA: '0'.repeat(40),
            HEAD_SHA: '1'.repeat(40),
            REF_NAME: 'main',
            DEFAULT_BRANCH: 'main',
        },
        cwd: '/tmp/repo',
        selectBase: () => null,
        planFn: () => {
            throw new Error('planFn should not be called');
        },
        verifyAuthority: async () => {
            throw new Error('verifyAuthority should not be called');
        },
        authorizePlan: () => {
            throw new Error('authorizePlan should not be called');
        },
        spawn: () => {
            throw new Error('spawn should not be called');
        },
        log: (message) => logs.push(message),
    });

    assert.equal(status, 0);
    assert.deepEqual(logs, ['aimhooman: pushed ref contains no commits outside the default branch']);
});

test('runCiHistory scans range directly when push touches no protected paths', async () => {
    const base = 'a'.repeat(40);
    const head = 'b'.repeat(40);
    const calls = [];
    const status = await runCiHistory({
        env: {
            CI_HISTORY_CONTEXT: 'push',
            BASE_SHA: '0'.repeat(40),
            HEAD_SHA: head,
            REF_NAME: 'topic',
            DEFAULT_BRANCH: 'main',
        },
        cwd: '/tmp/repo',
        selectBase: () => base,
        planFn: (gotBase, gotHead, gotCwd) => {
            assert.equal(gotBase, base);
            assert.equal(gotHead, head);
            assert.equal(gotCwd, '/tmp/repo');
            return { paths: [], snapshots: new Map(), migrations: [] };
        },
        verifyAuthority: async () => {
            throw new Error('verifyAuthority should not be called');
        },
        authorizePlan: () => {
            throw new Error('authorizePlan should not be called');
        },
        spawn: (command, args, options) => {
            calls.push({ command, args, options });
            return { status: 0 };
        },
    });

    assert.equal(status, 0);
    assert.equal(calls.length, 1);
    assert.equal(calls[0].command, process.execPath);
    assert.deepEqual(calls[0].args.slice(1), [
        'check', '--range', `${base}...${head}`, '--profile', 'strict', '--json',
    ]);
    assert.equal(calls[0].options.cwd, '/tmp/repo');
});

test('runCiHistory verifies owner authority and authorizes protected paths before scanning', async () => {
    const base = 'a'.repeat(40);
    const head = 'c'.repeat(40);
    const plan = { paths: ['AGENTS.md'], snapshots: new Map(), migrations: [] };
    const authority = { actor: 'owner', workflowRunId: 42 };
    const events = [];

    const status = await runCiHistory({
        env: {
            CI_HISTORY_CONTEXT: 'push',
            BASE_SHA: base,
            HEAD_SHA: head,
            REF_NAME: 'feature',
            DEFAULT_BRANCH: 'main',
        },
        cwd: '/tmp/repo',
        selectBase: () => base,
        planFn: () => plan,
        verifyAuthority: async (options) => {
            events.push(['verify', options]);
            return authority;
        },
        authorizePlan: (gotPlan, gotAuthority, options) => {
            events.push(['authorize', gotPlan, gotAuthority, options]);
        },
        spawn: (_command, args) => {
            events.push(['spawn', args.slice(1)]);
            return { status: 0 };
        },
    });

    assert.equal(status, 0);
    assert.deepEqual(events[0], ['verify', {
        env: {
            CI_HISTORY_CONTEXT: 'push',
            BASE_SHA: base,
            HEAD_SHA: head,
            REF_NAME: 'feature',
            DEFAULT_BRANCH: 'main',
        },
        expectedEvent: 'push',
        expectedHead: head,
        expectedRef: 'feature',
        expectedWorkflowPath: '.github/workflows/test.yml',
        requireWorkflowAtHead: true,
    }]);
    assert.deepEqual(events[1], ['authorize', plan, authority, {
        context: `push to feature at ${head}`,
        event: 'push',
        refName: 'feature',
        workflowPath: '.github/workflows/test.yml',
        cwd: '/tmp/repo',
    }]);
    assert.deepEqual(events[2], ['spawn', [
        'check', '--range', `${base}...${head}`, '--profile', 'strict', '--json',
    ]]);
});

test('runCiHistory rejects unsupported contexts and propagates scan exits or errors', async () => {
    await assert.rejects(
        () => runCiHistory({
            env: {
                CI_HISTORY_CONTEXT: 'pull_request',
                HEAD_SHA: 'd'.repeat(40),
            },
        }),
        /unsupported CI_HISTORY_CONTEXT "pull_request"/,
    );

    const baseArgs = {
        env: {
            CI_HISTORY_CONTEXT: 'push',
            BASE_SHA: 'a'.repeat(40),
            HEAD_SHA: 'e'.repeat(40),
            REF_NAME: 'topic',
        },
        selectBase: () => 'a'.repeat(40),
        planFn: () => ({ paths: [], snapshots: new Map(), migrations: [] }),
    };

    assert.equal(await runCiHistory({ ...baseArgs, spawn: () => ({ status: 10 }) }), 10);
    assert.equal(await runCiHistory({ ...baseArgs, spawn: () => ({ status: null }) }), 30);
    await assert.rejects(
        () => runCiHistory({ ...baseArgs, spawn: () => ({ error: new Error('exec failed') }) }),
        /exec failed/,
    );
});
