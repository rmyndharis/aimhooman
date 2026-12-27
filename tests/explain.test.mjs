import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const CLI = fileURLToPath(new URL('../bin/aimhooman.mjs', import.meta.url));

function runExplain(args, cwd = process.cwd()) {
    return spawnSync(process.execPath, [CLI, 'explain', ...args], {
        cwd,
        encoding: 'utf8',
    });
}

function makeTempRepo() {
    const dir = mkdtempSync(join(tmpdir(), 'aim-explain-'));
    execFileSync('git', ['init', '-q'], { cwd: dir });
    execFileSync('git', ['config', 'user.email', 't@t'], { cwd: dir });
    execFileSync('git', ['config', 'user.name', 't'], { cwd: dir });
    writeFileSync(join(dir, 'README.md'), 'fixture\n');
    execFileSync('git', ['add', 'README.md'], { cwd: dir });
    execFileSync('git', ['commit', '-q', '-m', 'init'], { cwd: dir });
    return dir;
}

test('explain formats built-in path, attribution, and code marker rules with all fields', () => {
    const pathRule = runExplain(['claude.session-state']);
    assert.equal(pathRule.status, 0, pathRule.stderr);
    assert.match(pathRule.stdout, /^Rule:\s+claude\.session-state \(v\d+\)$/m);
    assert.match(pathRule.stdout, /^Category:\s+ephemeral-state$/m);
    assert.match(pathRule.stdout, /^Provider:\s+claude-code$/m);
    assert.match(pathRule.stdout, /^Confidence:\s+\S+$/m);
    assert.match(pathRule.stdout, /^Actions:\s+clean=\S+\s+strict=\S+\s+compliance=\S+$/m);
    assert.match(pathRule.stdout, /^Reason:\s+.+$/m);
    assert.match(pathRule.stdout, /^Paths:\s+.+$/m);
    assert.match(pathRule.stdout, /^Remediation:\n\s+- /m);

    const msgRule = runExplain(['attribution.claude-coauthor']);
    assert.equal(msgRule.status, 0, msgRule.stderr);
    assert.match(msgRule.stdout, /^Rule:\s+attribution\.claude-coauthor \(v\d+\)$/m);
    assert.match(msgRule.stdout, /^Category:\s+ai-attribution$/m);
    assert.match(msgRule.stdout, /^Provider:\s+claude-code$/m);
    assert.match(msgRule.stdout, /^Actions:\s+clean=block\s+strict=block\s+compliance=allow$/m);
    assert.match(msgRule.stdout, /^Content:\s+.+$/m);

    const codeRule = runExplain(['marker.corner-cut']);
    assert.equal(codeRule.status, 0, codeRule.stderr);
    assert.match(codeRule.stdout, /^Rule:\s+marker\.corner-cut \(v\d+\)$/m);
    assert.match(codeRule.stdout, /^Category:\s+ai-marker$/m);
    assert.match(codeRule.stdout, /^Paths:\s+.+$/m);
    assert.match(codeRule.stdout, /^Except:\s+.+$/m);
    assert.match(codeRule.stdout, /^Content:\s+.+$/m);
});

test('explain loads local rule packs inside a repository and prints optional fields', () => {
    const dir = makeTempRepo();
    try {
        mkdirSync(join(dir, '.git', 'aimhooman', 'rules'), { recursive: true });
        writeFileSync(join(dir, '.git', 'aimhooman', 'rules', 'custom.json'), JSON.stringify([
            {
                id: 'local.custom-explain',
                version: 2,
                provider: 'local',
                category: 'ai-marker',
                kind: 'code',
                match: {
                    paths: ['src/**'],
                    except: ['src/fixtures/**'],
                    content: ['CUSTOM-MARKER'],
                },
                actions: { clean: 'review', strict: 'block', compliance: 'review' },
                reason: 'Custom repository marker check',
                remediation: ['Remove CUSTOM-MARKER before committing.'],
                references: ['https://example.invalid/rules/custom'],
            },
        ]));

        const ok = runExplain(['local.custom-explain'], dir);
        assert.equal(ok.status, 0, ok.stderr);
        assert.match(ok.stdout, /^Rule:\s+local\.custom-explain \(v2\)$/m);
        assert.match(ok.stdout, /^Provider:\s+local$/m);
        assert.match(ok.stdout, /^Actions:\s+clean=review\s+strict=block\s+compliance=review$/m);
        assert.match(ok.stdout, /^Paths:\s+src\/\*\*$/m);
        assert.match(ok.stdout, /^Except:\s+src\/fixtures\/\*\*$/m);
        assert.match(ok.stdout, /^Content:\s+CUSTOM-MARKER$/m);
        assert.match(ok.stdout, /^References:\s+https:\/\/example\.invalid\/rules\/custom$/m);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('explain exits 20 on unknown rule ID, missing or extra arguments, and broken local packs', () => {
    const unknown = runExplain(['does.not.exist']);
    assert.equal(unknown.status, 20);
    assert.match(unknown.stderr, /no rule with id "does\.not\.exist"/);

    const missing = runExplain([]);
    assert.equal(missing.status, 20);
    assert.match(missing.stderr, /missing required argument/);

    const extra = runExplain(['claude.session-state', 'extra']);
    assert.equal(extra.status, 20);
    assert.match(extra.stderr, /unexpected argument "extra"/);

    // Invalid JSON in a local pack surfaces a warning on clean and still answers built-in IDs,
    // while an invalid repository still rejects missing IDs cleanly.
    const dir = makeTempRepo();
    try {
        mkdirSync(join(dir, '.git', 'aimhooman', 'rules'), { recursive: true });
        writeFileSync(join(dir, '.git', 'aimhooman', 'rules', 'broken.json'), '{not json');
        const withBrokenPack = runExplain(['claude.session-state'], dir);
        assert.equal(withBrokenPack.status, 0, withBrokenPack.stderr);
        assert.match(withBrokenPack.stderr, /warning:.*broken\.json/);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});
