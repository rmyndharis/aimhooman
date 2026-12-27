import test from 'node:test';
import assert from 'node:assert';
import { execFileSync } from 'node:child_process';
import { mkdirSync, writeFileSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { openRepo } from '../src/gitx.mjs';
import { newEngine, newEngineWithDiagnostics } from '../src/scan.mjs';
import { resolveStagedPolicy, scanGitTarget } from '../src/scan-target.mjs';
import { saveOverrides } from '../src/state.mjs';
import { globToRegExp, loadRules, loadRulesWithDiagnostics, RulePackError } from '../src/rules.mjs';

test('flags a Claude session file, ignores normal source', () => {
    const f = newEngine('clean').checkPaths(['.claude/session.json', 'src/main.js']);
    assert.equal(f.length, 1);
    assert.equal(f[0].decision, 'block');
    assert.equal(f[0].source, 'builtin');
});

test('AGENTS.md is review on clean, block on strict', () => {
    assert.equal(newEngine('clean').checkPaths(['AGENTS.md'])[0].decision, 'review');
    assert.equal(newEngine('strict').checkPaths(['AGENTS.md'])[0].decision, 'block');
});

test('attribution: AI co-author blocked, human co-author allowed', () => {
    const e = newEngine('clean');
    const ai = e.checkMessage('Fix bug\n\nCo-authored-by: Claude <noreply@anthropic.com>\n');
    assert.ok(ai.length >= 1 && ai[0].decision === 'block');
    const human = e.checkMessage('Add feature\n\nCo-authored-by: Dewi <dewi@example.com>\n');
    assert.equal(human.length, 0);
});

// Git reads a trailer with white space before the colon, with text after the
// address, and folded over two lines (a line that starts with a space or a tab
// continues the one before). A rule that wants the canonical line alone let all of
// those through a commit-msg hook and a push, with the attribution intact.
test('attribution: the forms of a trailer that Git reads are matched too', () => {
    const variants = {
        'folded with a space': 'Co-authored-by: Claude\n <noreply@anthropic.com>\n',
        'folded with a tab': 'Co-authored-by: Claude\n\t<noreply@anthropic.com>\n',
        'space before the colon': 'Co-authored-by : Claude <noreply@anthropic.com>\n',
        'text after the address': 'Co-authored-by: Claude <noreply@anthropic.com> (AI)\n',
        'zero-width space after the address': 'Co-authored-by: Claude <noreply@anthropic.com>​\n',
        'copilot folded': 'Co-authored-by: Copilot\n <copilot@github.com>\n',
        'claude indented, folded under itself': '  Co-authored-by: Claude\n    <noreply@anthropic.com>\n',
        'claude behind a tab, folded under itself': '\tCo-authored-by: Claude\n\t\t<noreply@anthropic.com>\n',
        'codex, space before the colon': 'Co-authored-by : Codex <noreply@openai.com>\n',
        'generated-with as a bullet': '- Generated with Claude Code\n',
        'generated-with in italics': '*Generated with Claude Code*\n',
        'generated-with as a quote': '> Generated with Claude Code\n',
        'generated-with with a link': 'Generated with Claude Code (https://claude.com/claude-code)\n',
    };
    for (const [name, trailer] of Object.entries(variants)) {
        const message = `feat: x\n\n${trailer}`;
        const clean = newEngine('clean');
        const found = clean.checkMessage(message);
        assert.ok(found.length >= 1 && found.every((f) => f.decision === 'block'), `clean blocks ${name}`);
        assert.equal(found[0].line, 3, `${name}: the finding is on the first line of the trailer`);
        assert.equal(clean.fixMessage(message).cleaned, 'feat: x\n\n', `clean removes all of ${name}`);
        assert.ok(newEngine('strict').checkMessage(message).some((f) => f.decision === 'block'), `strict blocks ${name}`);
        assert.equal(newEngine('compliance').checkMessage(message).length, 0, `compliance allows ${name}`);
    }
    // A human's trailer, folded or not, and ordinary text with indented lines, are not touched.
    const harmless = [
        'feat: x\n\nCo-authored-by: Dewi <dewi@example.com>\n',
        'feat: x\n\nCo-authored-by: Dewi\n <dewi@example.com>\n',
        'feat: x\n\n- item one\n  continued here\n- item two\n',
        'docs: x\n\nThe notes say the draft was generated with Claude Code and then edited.\n',
    ];
    for (const message of harmless) {
        for (const profile of ['clean', 'strict', 'compliance']) {
            const engine = newEngine(profile);
            assert.equal(engine.checkMessage(message).length, 0, `${profile}: ${JSON.stringify(message)}`);
            assert.equal(engine.fixMessage(message).cleaned, message, `${profile}: left as written`);
        }
    }
    // Lines under a removed trailer are removed with it, and the lines around stay.
    const around = 'feat: x\n\nBody line.\nCo-authored-by: Claude\n <noreply@anthropic.com>\n\nSigned-off-by: Dewi <dewi@example.com>\n';
    assert.equal(newEngine('clean').fixMessage(around).cleaned, 'feat: x\n\nBody line.\n\nSigned-off-by: Dewi <dewi@example.com>\n');
    // An indented line continues a line of text, not a blank line or the indented line above it.
    const block = (lines) => `docs: x\n\nAn example:\n\n${lines}    this line is prose\n    and so is this one\n\nTail.\n`;
    for (const trailer of ['    Co-authored-by: Claude <noreply@anthropic.com>\n', '\tCo-authored-by: Claude <noreply@anthropic.com>\n']) {
        assert.equal(newEngine('clean').fixMessage(block(trailer)).cleaned, block(''), JSON.stringify(trailer));
    }
});

test('only the changed lines of a file are judged, however many ranges there are and in whatever order', () => {
    const marker = `// pony${'tail:'} hack`;
    const engine = newEngine('strict');
    const text = `${marker}\n`.repeat(40);
    const lines = (lineRanges) => engine.checkContent('x.js', text, { lineRanges }).map((finding) => finding.line);
    // Two parents of a merge give two lists, one after the other.
    for (const ranges of [
        [{ start: 5, end: 7 }], [{ start: 1, end: 1 }, { start: 40, end: 60 }],
        [{ start: 30, end: 31 }, { start: 2, end: 4 }, { start: 3, end: 9 }, { start: 4, end: 5 }, { start: 31, end: 33 }],
    ]) {
        const expected = Array.from({ length: 40 }, (_, index) => index + 1)
            .filter((line) => ranges.some((range) => line >= range.start && line <= range.end));
        assert.deepEqual(lines(ranges), expected);
    }
    const count = 60000;
    const long = 'value\n'.repeat(count);
    const everyOther = Array.from({ length: count / 2 }, (_, index) => ({ start: 2 * index + 1, end: 2 * index + 1 }));
    const before = process.cpuUsage();
    engine.checkContent('data.csv', long, { lineRanges: everyOther });
    assert.ok(process.cpuUsage(before).user / 1000 < 400, 'the ranges are not searched again for each line');
    const whole = process.cpuUsage();
    engine.checkContent('data.csv', long);
    assert.ok(process.cpuUsage(whole).user / 1000 < 400, 'the rules for the file are not looked up again for each line');
});

test('content marker: block on strict, review on clean', () => {
    const marker = ['// pony' + 'tail:', 'hack'].join(' ') + '\n';
    assert.equal(newEngine('strict').checkContent('x.js', marker)[0].decision, 'block');
    assert.equal(newEngine('clean').checkContent('x.js', marker)[0].decision, 'review');
});

test('allow override suppresses, deny override escalates', () => {
    const a = newEngine('clean');
    a.setOverrides(['.claude/session.json'], []);
    assert.equal(a.checkPaths(['.claude/session.json']).length, 0);

    const d = newEngine('clean');
    d.setOverrides([], ['generic.agent-instructions']);
    assert.equal(d.checkPaths(['AGENTS.md'])[0].decision, 'block');
});

test('legacy object overrides infer rule IDs without changing path semantics', () => {
    const allowedRule = newEngine('clean');
    allowedRule.setOverrides([{ target: 'generic.agent-instructions' }], []);
    assert.equal(allowedRule.checkPaths(['AGENTS.md']).length, 0);

    const deniedRule = newEngine('clean');
    deniedRule.setOverrides([], [{ target: 'generic.agent-instructions' }]);
    assert.equal(deniedRule.checkPaths(['AGENTS.md'])[0]?.decision, 'block');

    const allowedPath = newEngine('clean');
    allowedPath.setOverrides([{ target: '.claude/session.json' }], []);
    assert.equal(allowedPath.checkPaths(['.claude/session.json']).length, 0);
});

test('fixMessage strips attribution, keeps real content', () => {
    const { cleaned, removed } = newEngine('clean').fixMessage(
        'Add feature\n\nReal detail\nCo-authored-by: Claude <noreply@anthropic.com>\n'
    );
    assert.ok(removed.length >= 1);
    assert.ok(!/anthropic/i.test(cleaned));
    assert.ok(/Add feature/.test(cleaned) && /Real detail/.test(cleaned));
});

test('attribution.ai-noreply: prose mention is kept, trailer still flagged', () => {
    const e = newEngine('clean');
    // prose line mentioning the noreply email must NOT be flagged/stripped
    const prose = 'Fix bug\n\nReport abuse to noreply@anthropic.com if you see it.\n';
    assert.equal(e.checkMessage(prose).length, 0);
    const kept = e.fixMessage(prose);
    assert.equal(kept.removed.length, 0);
    assert.ok(/Report abuse/.test(kept.cleaned));
    // ...but a Co-authored-by trailer with the noreply email IS flagged
    const trailer = 'Fix bug\n\nCo-authored-by: Claude <noreply@anthropic.com>\n';
    assert.ok(e.checkMessage(trailer).length >= 1);
    const stripped = e.fixMessage(trailer);
    assert.ok(stripped.removed.length >= 1);
    assert.ok(!/noreply@anthropic\.com/.test(stripped.cleaned));
});

test('path glob matcher preserves wildcard and character-class behavior', () => {
    // git pathspec supports [abc] and [a-z]; a literal translation would only
    // match the string "[0-9]" and silently miss real files.
    const re = globToRegExp('config[0-9].json');
    assert.equal(re.test('config5.json'), true);
    assert.equal(re.test('configX.json'), false);

    const negated = globToRegExp('env[!.]old');
    assert.equal(negated.test('envZold'), true);
    assert.equal(negated.test('env.old'), false);
    assert.equal(negated.test('env/old'), false, 'a class never matches the separator');

    const nested = globToRegExp('**/docs/**');
    assert.equal(nested.test('docs/readme.md'), true);
    assert.equal(nested.test('packages/app/docs/readme.md'), true);
    assert.equal(nested.test('packages/app/readme.md'), false);

    const segment = globToRegExp('src/*.mjs');
    assert.equal(segment.test('src/index.mjs'), true);
    assert.equal(segment.test('src/nested/index.mjs'), false);

    // POSIX [] member: a ] right after [ is a literal member, not the closer.
    const bracket = globToRegExp('file[]x].bin');
    assert.equal(bracket.test('file].bin'), true);
    assert.equal(bracket.test('filex.bin'), true);
    assert.equal(bracket.test('filey.bin'), false);

    // A class body containing a backslash must not throw an unterminated
    // RegExp (it previously rejected the whole local pack).
    const noThrow = globToRegExp('dir[\\x].bin'); // class members: backslash, x
    assert.equal(noThrow.test('dirx.bin'), true);
    assert.equal(noThrow.test('dir\\.bin'), true); // backslash member
    assert.equal(noThrow.test('diry.bin'), false);
});

test('local path globs with repeated wildcards have bounded match cost', () => {
    const dir = localRulesDir();
    writeFileSync(join(dir, 'rules/bounded.json'), JSON.stringify([
        pathRule('local.bounded-glob', `${'*a'.repeat(8)}b`),
    ]));
    try {
        const engine = newEngine('clean', dir);
        const started = performance.now();
        assert.equal(engine.checkPaths(['a'.repeat(48)]).length, 0);
        const duration = performance.now() - started;
        assert.ok(duration < 1_000, `path glob match took ${duration.toFixed(1)} ms`);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('compliance profile keeps required AI disclosure', () => {
    const coauthor = 'Fix bug\n\nCo-authored-by: Claude <noreply@anthropic.com>\n';
    const generated = 'Fix bug\n\nGenerated with Claude Code\n';
    // clean and strict treat AI attribution as a violation...
    assert.equal(newEngine('clean').checkMessage(coauthor)[0].decision, 'block');
    assert.equal(newEngine('strict').checkMessage(coauthor)[0].decision, 'block');
    // ...but compliance must keep it (no finding => disclosure preserved).
    assert.equal(newEngine('compliance').checkMessage(coauthor).length, 0);
    assert.equal(newEngine('compliance').checkMessage(generated).length, 0);
});

test('catalog: new AI-tool residue paths are blocked/flagged', () => {
    const e = newEngine('clean');
    assert.equal(e.checkPaths(['.playwright-mcp/trace.json'])[0]?.decision, 'block');
    assert.equal(e.checkPaths(['sub/.remember/note.json'])[0]?.decision, 'block');
    assert.equal(e.checkPaths(['.superpowers/state.json'])[0]?.decision, 'block');
    assert.equal(e.checkPaths(['.copilot/session-42.json'])[0]?.decision, 'block');
    assert.equal(e.checkPaths(['.copilot/config.json'])[0]?.decision, 'block');
    assert.equal(e.checkPaths(['copilot/config.json']).length, 0);
    // `.agents/rules/**` now falls under generic.agent-instructions, while `.agents/skills/**` remains ordinary config.
    const [agentRule] = e.checkPaths(['.agents/rules/project.md']);
    assert.equal(agentRule?.decision, 'review');
    assert.equal(agentRule?.matchedRules[0]?.ruleId, 'generic.agent-instructions');
    assert.equal(e.checkPaths(['.agents/skills/release/SKILL.md']).length, 0);
});

test('catalog: blocks what agent tools write and leaves their project config alone', () => {
    for (const profile of ['clean', 'strict']) {
        const e = newEngine(profile);
        for (const [path, ruleId] of [
            ['.claude/worktrees/feature-x', 'claude.session-state'],
            ['packages/app/.claude/worktrees/x/README.md', 'claude.session-state'],
            ['CLAUDE.local.md', 'claude.local-settings'],
            ['packages/app/CLAUDE.local.md', 'claude.local-settings'],
            ['.aider.chat.history.md', 'aider.history'],
            ['.aider.input.history', 'aider.history'],
            ['.aider.llm.history', 'aider.history'],
            ['.aider.tags.cache.v4/cache.db', 'aider.history'],
            ['pkg/.aider.tags.cache.v3/cache.db', 'aider.history'],
            ['.specstory/history/2026-11-07_session.md', 'specstory.history'],
            ['.specstory/cursorcloud/run.jsonl', 'specstory.history'],
            // Any other state SpecStory writes there, not only the folders known today.
            ['.specstory/statistics.json', 'specstory.history'],
            ['.specstory/ai_rules_backups/rules.mdc', 'specstory.history'],
            ['pkg/.specstory/debug/run.log', 'specstory.history'],
        ]) {
            const [finding] = e.checkPaths([path]);
            assert.equal(finding?.decision, 'block', `${profile}: ${path}`);
            assert.ok(finding.matchedRuleIds.includes(ruleId), `${profile}: ${path} -> ${finding.matchedRuleIds}`);
        }
        for (const path of [
            '.agent/rules/team.md',
            '.agent/workflows/deploy.md',
            '.aider.conf.yml',
            '.aider.model.settings.yml',
            '.specstory/cli/config.toml',
            '.specstory/.project.json',
            '.specstory/.gitignore',
            '.specstory/.what-is-this.md',
            'pkg/.specstory/cli/config.toml',
            '.SpecStory/CLI/config.toml',
        ]) {
            assert.equal(e.checkPaths([path]).length, 0, `${profile}: ${path} is project config`);
        }
    }
});

test('local rules: a user rule pack in stateDir is loaded and detects a custom path', () => {
    const dir = mkdtempSync(join(tmpdir(), 'aim-local-'));
    const rulesDir = join(dir, 'rules');
    mkdirSync(rulesDir);
    writeFileSync(join(rulesDir, 'mine.json'), JSON.stringify([{
        id: 'mine.plans', version: 1, provider: 'generic', category: 'project',
        confidence: 'medium', kind: 'path',
        match: { paths: ['docs/plans/**'] },
        actions: { clean: 'block', strict: 'block', compliance: 'block' },
        reason: 'local convention', remediation: ['git restore --staged <path>'],
    }]));
    try {
        const e = newEngine('clean', dir);
        const finding = e.checkPaths(['docs/plans/x.md'])[0];
        assert.equal(finding?.decision, 'block');
        assert.equal(finding?.source, 'local');
        // local can only ADD — a core block still wins (first-match), local can't weaken it
        assert.equal(e.checkPaths(['.claude/session.json'])[0]?.decision, 'block');
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

function localRulesDir() {
    const dir = mkdtempSync(join(tmpdir(), 'aim-local-'));
    mkdirSync(join(dir, 'rules'));
    return dir;
}

function pathRule(id, path = 'local/**') {
    return {
        id, version: 1, provider: 'local', category: 'custom', confidence: 'medium', kind: 'path',
        match: { paths: [path] },
        actions: { clean: 'block', strict: 'block', compliance: 'block' },
        reason: 'local convention',
    };
}

test('local rule loader reports invalid JSON context and compatibility API throws', () => {
    const dir = localRulesDir();
    writeFileSync(join(dir, 'rules/broken.json'), '{ not json');
    writeFileSync(join(dir, 'rules/good.json'), JSON.stringify([pathRule('local.survives', 'survives/**')]));
    try {
        const result = loadRulesWithDiagnostics(dir);
        assert.equal(result.rules.length, loadRules().length + 1, 'built-in rules stay loaded beside the broken local pack');
        assert.ok(result.rules.some((rule) => rule.id === 'local.survives'));
        assert.equal(result.errors.length, 1);
        assert.ok(result.errors[0] instanceof RulePackError);
        assert.equal(result.errors[0].source, 'local');
        assert.equal(result.errors[0].code, 'INVALID_JSON');
        assert.match(result.errors[0].message, /local rule pack .*broken\.json.*invalid JSON/);
        assert.throws(() => loadRules(dir), /local rule pack .*broken\.json.*invalid JSON/);
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('local rule loader rejects invalid regex with rule and pack context', () => {
    const dir = localRulesDir();
    const rule = {
        id: 'local.bad-regex', version: 1, provider: 'local', category: 'custom', kind: 'message',
        match: { content: ['[unterminated'] }, actions: { clean: 'block' }, reason: 'test',
    };
    writeFileSync(join(dir, 'rules/regex.json'), JSON.stringify([rule]));
    try {
        const { errors } = loadRulesWithDiagnostics(dir);
        assert.equal(errors[0]?.code, 'INVALID_REGEX');
        assert.match(errors[0]?.message, /regex\.json.*local\.bad-regex.*invalid pattern/);
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('rule loader validates pack and rule schema', () => {
    const dir = localRulesDir();
    writeFileSync(join(dir, 'rules/not-array.json'), JSON.stringify({ rules: [] }));
    writeFileSync(join(dir, 'rules/wrong-kind.json'), JSON.stringify([{ ...pathRule('local.wrong'), kind: 'unknown' }]));
    try {
        const { errors } = loadRulesWithDiagnostics(dir);
        assert.equal(errors.length, 2);
        assert.ok(errors.every((error) => error.code === 'INVALID_SCHEMA'));
        assert.match(errors[0].message, /pack must be a JSON array/);
        assert.match(errors[1].message, /kind must be one of/);
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('local rule loader caps path glob count, length, and total size', () => {
    const dir = localRulesDir();
    writeFileSync(join(dir, 'rules/count.json'), JSON.stringify([{
        ...pathRule('local.too-many-globs'),
        match: { paths: Array.from({ length: 33 }, (_, index) => `path-${index}`) },
    }]));
    writeFileSync(join(dir, 'rules/length.json'), JSON.stringify([
        pathRule('local.long-glob', 'a'.repeat(513)),
    ]));
    writeFileSync(join(dir, 'rules/total.json'), JSON.stringify([{
        ...pathRule('local.large-glob-set'),
        match: { paths: Array.from({ length: 9 }, (_, index) => `${index}${'a'.repeat(499)}`) },
    }]));
    try {
        const { errors } = loadRulesWithDiagnostics(dir);
        assert.equal(errors.length, 3);
        assert.ok(errors.every((error) => error.code === 'INVALID_SCHEMA'));
        assert.ok(errors.some((error) => /at most 32 local globs/.test(error.message)));
        assert.ok(errors.some((error) => /at most 512 characters/.test(error.message)));
        assert.ok(errors.some((error) => /4096-character local limit/.test(error.message)));
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('duplicate rule IDs reject the entire local pack', () => {
    const dir = localRulesDir();
    writeFileSync(join(dir, 'rules/duplicate.json'), JSON.stringify([
        pathRule('local.unique', 'unique/**'),
        pathRule('claude.session-state', 'shadow/**'),
    ]));
    try {
        const { engine, errors } = newEngineWithDiagnostics('clean', dir);
        assert.equal(errors.length, 1);
        assert.equal(errors[0].code, 'DUPLICATE_RULE_ID');
        assert.match(errors[0].message, /duplicate rule id "claude\.session-state"/);
        // Pack loading is atomic: its otherwise-valid first rule is not retained.
        assert.equal(engine.checkPaths(['unique/file']).length, 0);
        assert.equal(engine.checkPaths(['.claude/session.json'])[0]?.source, 'builtin');
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('fixMessage reports but does not remove review-only local message findings', () => {
    const dir = localRulesDir();
    const rule = {
        id: 'local.review-message', version: 1, provider: 'local', category: 'custom', kind: 'message',
        match: { content: ['^Needs human review$'] }, actions: { clean: 'review' }, reason: 'review it',
    };
    writeFileSync(join(dir, 'rules/review.json'), JSON.stringify([rule]));
    try {
        const engine = newEngine('clean', dir);
        const text = 'Subject\n\nNeeds human review\n';
        const findings = engine.checkMessage(text);
        assert.equal(findings[0]?.decision, 'review');
        assert.equal(findings[0]?.source, 'local');
        const fixed = engine.fixMessage(text);
        assert.equal(fixed.cleaned, text);
        assert.deepEqual(fixed.removed, []);
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('local rule pack with a leading UTF-8 BOM loads cleanly', () => {
    const dir = localRulesDir();
    writeFileSync(join(dir, 'rules/bom.json'), `\uFEFF${JSON.stringify([pathRule('local.bom-rule', 'bom-secret/**')])}`);
    try {
        const { engine, errors } = newEngineWithDiagnostics('strict', dir);
        assert.deepEqual(errors, []);
        const findings = engine.checkPaths(['bom-secret/data.txt']);
        assert.equal(findings[0]?.ruleId, 'local.bom-rule');
    } finally { rmSync(dir, { recursive: true, force: true }); }
});

function gitRepo() {
    const dir = mkdtempSync(join(tmpdir(), 'aim-scan-target-'));
    execFileSync('git', ['init', '-q'], { cwd: dir });
    execFileSync('git', ['config', 'user.name', 'Test'], { cwd: dir });
    execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: dir });
    writeFileSync(join(dir, 'README.md'), 'root\n');
    execFileSync('git', ['add', 'README.md'], { cwd: dir });
    execFileSync('git', ['commit', '-q', '-m', 'root'], { cwd: dir });
    return dir;
}

function runGit(cwd, args) {
    return execFileSync('git', args, { cwd, encoding: 'utf8' }).trim();
}

test('resolveStagedPolicy and scanIndex enforce strict MERGE_HEAD policy even when stagedEntries is empty', () => {
    const dir = gitRepo();
    try {
        const main = runGit(dir, ['branch', '--show-current']);
        writeFileSync(join(dir, '.aimhooman.json'), JSON.stringify({ schema_version: 1, profile: 'clean' }));
        runGit(dir, ['add', '.aimhooman.json']);
        runGit(dir, ['commit', '-q', '-m', 'clean policy']);
        const cleanOid = runGit(dir, ['rev-parse', 'HEAD:.aimhooman.json']);

        runGit(dir, ['checkout', '-q', '-b', 'strict-side']);
        writeFileSync(join(dir, '.aimhooman.json'), JSON.stringify({ schema_version: 1, profile: 'strict' }));
        runGit(dir, ['add', '.aimhooman.json']);
        runGit(dir, ['commit', '-q', '-m', 'strict policy']);
        const strictOid = runGit(dir, ['rev-parse', 'HEAD:.aimhooman.json']);

        runGit(dir, ['checkout', '-q', main]);
        runGit(dir, ['merge', '--no-commit', '-s', 'ours', 'strict-side']);
        const head = runGit(dir, ['rev-parse', 'HEAD']);
        const repo = openRepo(dir);

        const resolved = resolveStagedPolicy(repo);
        assert.equal(resolved.floor, 'head-strict-floor');
        assert.deepEqual(resolved.baselineObjectIds, [strictOid]);
        assert.equal(resolved.policy.profile, 'strict');

        const staged = scanGitTarget(repo, { kind: 'staged' });
        assert.equal(staged.profile, 'strict');
        assert.deepEqual(staged.policy_enforced_object_ids, [strictOid]);
        const finding = staged.findings.find((item) => item.ruleId === 'generic.project-policy');
        assert.ok(finding);
        assert.equal(finding.decision, 'block');
        assert.deepEqual(finding.policyEnforcedObjectIds, [strictOid]);
        assert.ok(finding.remediation.some((line) => line.includes(`--staged --old ${strictOid}`)));

        saveOverrides(repo.stateDir, {
            allow: [{
                target: '.aimhooman.json',
                scope: 'policy-migration',
                head,
                transition: 'staged',
                oldObjectId: strictOid,
                newObjectId: cleanOid,
                newMode: '100644',
            }],
            deny: [],
        });
        const cleared = scanGitTarget(repo, { kind: 'staged' });
        assert.equal(cleared.findings.length, 0);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('withoutMergeInherited drops inherited merge entries on clean while strict scans the whole staged index', () => {
    const dir = gitRepo();
    try {
        const main = runGit(dir, ['branch', '--show-current']);
        writeFileSync(join(dir, '.aimhooman.json'), JSON.stringify({ schema_version: 1, profile: 'clean' }));
        runGit(dir, ['add', '.aimhooman.json']);
        runGit(dir, ['commit', '-q', '-m', 'clean policy']);

        runGit(dir, ['checkout', '-q', '-b', 'side']);
        mkdirSync(join(dir, '.claude'), { recursive: true });
        writeFileSync(join(dir, '.claude/settings.local.json'), '{}\n');
        runGit(dir, ['add', '-f', '.claude/settings.local.json']);
        runGit(dir, ['commit', '-q', '-m', 'side artifact']);

        runGit(dir, ['checkout', '-q', main]);
        runGit(dir, ['merge', '--no-commit', '--no-ff', 'side']);
        const repo = openRepo(dir);

        const cleanReport = scanGitTarget(repo, { kind: 'staged' });
        assert.equal(cleanReport.findings.some((item) => item.path === '.claude/settings.local.json'), false);

        const strictReport = scanGitTarget(repo, { kind: 'staged', explicitProfile: 'strict' });
        assert.equal(strictReport.findings.some((item) => item.path === '.claude/settings.local.json' && item.decision === 'block'), true);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('scanRange emits protectedPolicyFinding only for direct differing strict parents while preserving strictLineage', () => {
    const dir = gitRepo();
    try {
        writeFileSync(join(dir, '.aimhooman.json'), JSON.stringify({ schema_version: 1, profile: 'strict' }));
        runGit(dir, ['add', '.aimhooman.json']);
        runGit(dir, ['commit', '-q', '-m', 'strict root']);
        const c0 = runGit(dir, ['rev-parse', 'HEAD']);
        const strictOid = runGit(dir, ['rev-parse', 'HEAD:.aimhooman.json']);

        writeFileSync(join(dir, 'keep.txt'), 'keep strict\n');
        runGit(dir, ['add', 'keep.txt']);
        runGit(dir, ['commit', '-q', '-m', 'still strict']);
        const c1 = runGit(dir, ['rev-parse', 'HEAD']);

        writeFileSync(join(dir, '.aimhooman.json'), JSON.stringify({ schema_version: 1, profile: 'clean' }));
        runGit(dir, ['add', '.aimhooman.json']);
        runGit(dir, ['commit', '-q', '-m', 'downgrade to clean']);
        const c2 = runGit(dir, ['rev-parse', 'HEAD']);

        writeFileSync(join(dir, 'AGENTS.md'), '# added after unacknowledged downgrade\n');
        runGit(dir, ['add', 'AGENTS.md']);
        runGit(dir, ['commit', '-q', '-m', 'add instructions']);
        const c3 = runGit(dir, ['rev-parse', 'HEAD']);

        const repo = openRepo(dir);
        const report = scanGitTarget(repo, { kind: 'range', range: `${c0}..${c3}` });
        const policyFindings = report.findings.filter((item) => (
            item.ruleId === 'generic.project-policy'
            && item.remediation?.some((line) => line.includes('aimhooman policy-review'))
        ));
        assert.equal(policyFindings.length, 1);
        assert.equal(policyFindings[0].commit, c2);
        assert.deepEqual(policyFindings[0].policyEnforcedObjectIds, [strictOid]);
        assert.ok(policyFindings[0].remediation.some((line) => line.includes(`--transition ${c2} --old ${strictOid}`)));

        const instructionFinding = report.findings.find((item) => item.ruleId === 'generic.agent-instructions');
        assert.ok(instructionFinding);
        assert.equal(instructionFinding.commit, c3);
        assert.equal(instructionFinding.scanProfile, 'strict');
        assert.equal(instructionFinding.decision, 'block');
        assert.deepEqual(instructionFinding.policyEnforcedObjectIds, [strictOid]);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('withoutMergeInherited keeps conflict resolutions picking theirs when both parents diverged', () => {
    const dir = gitRepo();
    try {
        const main = runGit(dir, ['branch', '--show-current']);
        writeFileSync(join(dir, '.aimhooman.json'), JSON.stringify({ schema_version: 1, profile: 'clean' }));
        writeFileSync(join(dir, 'conflict.js'), 'const v = 0;\n');
        runGit(dir, ['add', '.aimhooman.json', 'conflict.js']);
        runGit(dir, ['commit', '-q', '-m', 'base']);

        runGit(dir, ['checkout', '-q', '-b', 'side']);
        writeFileSync(join(dir, 'conflict.js'), '// generated by AI\nconst v = 2;\n');
        mkdirSync(join(dir, '.claude'), { recursive: true });
        writeFileSync(join(dir, '.claude/settings.local.json'), '{}\n');
        runGit(dir, ['add', '-f', 'conflict.js', '.claude/settings.local.json']);
        runGit(dir, ['commit', '-q', '-m', 'side edit']);

        runGit(dir, ['checkout', '-q', main]);
        writeFileSync(join(dir, 'conflict.js'), 'const v = 1;\n');
        runGit(dir, ['add', 'conflict.js']);
        runGit(dir, ['commit', '-q', '-m', 'main edit']);

        assert.throws(() => runGit(dir, ['merge', '--no-commit', '--no-ff', 'side']), /Command failed: git merge/);
        runGit(dir, ['checkout', '--theirs', 'conflict.js']);
        runGit(dir, ['add', 'conflict.js']);

        const repo = openRepo(dir);
        const report = scanGitTarget(repo, { kind: 'staged' });
        assert.equal(
            report.findings.some((item) => item.path === 'conflict.js' && item.ruleId === 'marker.ai-authored'),
            true,
            'diverged conflict resolved to theirs must remain scanned in pre-merge-commit',
        );
        assert.equal(
            report.findings.some((item) => item.path === '.claude/settings.local.json'),
            false,
            'unconflicted inherited side file still drops on clean',
        );
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('scanIndex recovers conflict resolutions picking ours when both parents diverged', () => {
    const dir = gitRepo();
    try {
        const main = runGit(dir, ['branch', '--show-current']);
        writeFileSync(join(dir, '.aimhooman.json'), JSON.stringify({ schema_version: 1, profile: 'clean' }));
        writeFileSync(join(dir, 'conflict.js'), 'const v = 0;\n');
        writeFileSync(join(dir, 'AGENTS.md'), '# base instructions\n');
        runGit(dir, ['add', '.aimhooman.json', 'conflict.js', 'AGENTS.md']);
        runGit(dir, ['commit', '-q', '-m', 'base']);

        runGit(dir, ['checkout', '-q', '-b', 'side']);
        writeFileSync(join(dir, 'conflict.js'), 'const v = 2;\n');
        writeFileSync(join(dir, 'AGENTS.md'), '# side edit\n');
        runGit(dir, ['add', 'conflict.js', 'AGENTS.md']);
        runGit(dir, ['commit', '-q', '-m', 'side edit']);

        runGit(dir, ['checkout', '-q', main]);
        writeFileSync(join(dir, 'conflict.js'), '// generated by AI\nconst v = 1;\n');
        writeFileSync(join(dir, 'main-only.js'), '// generated by AI\nconst onlyMain = 1;\n');
        runGit(dir, ['rm', '-q', 'AGENTS.md']);
        runGit(dir, ['add', 'conflict.js', 'main-only.js']);
        runGit(dir, ['commit', '-q', '-m', 'main edit']);

        assert.throws(() => runGit(dir, ['merge', '--no-commit', '--no-ff', 'side']), /Command failed: git merge/);
        runGit(dir, ['checkout', '--ours', 'conflict.js']);
        runGit(dir, ['rm', '-q', '--force', 'AGENTS.md']);
        runGit(dir, ['add', 'conflict.js']);

        const repo = openRepo(dir);
        const cleanReport = scanGitTarget(repo, { kind: 'staged' });
        assert.equal(
            cleanReport.findings.some((item) => item.path === 'conflict.js' && item.ruleId === 'marker.ai-authored'),
            true,
            'diverged conflict resolved to ours must be scanned even when index matches HEAD',
        );
        assert.equal(
            cleanReport.findings.some((item) => item.path === 'main-only.js'),
            false,
            'non-diverged HEAD-only file stays with its own commit',
        );

        const strictReport = scanGitTarget(repo, { kind: 'staged', explicitProfile: 'strict' });
        assert.equal(
            strictReport.findings.some((item) => item.path === 'conflict.js' && item.ruleId === 'marker.ai-authored'),
            true,
        );
        assert.equal(
            strictReport.findings.some((item) => item.path === 'AGENTS.md' && item.ruleId === 'generic.agent-instructions'),
            true,
            'diverged deletion resolved to ours must be caught under strict',
        );
        assert.equal(
            strictReport.findings.some((item) => item.path === 'main-only.js'),
            false,
            'strict merge scan does not falsely blame unrelated HEAD history',
        );
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});
