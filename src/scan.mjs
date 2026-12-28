import {
    loadRules,
    loadRulesWithDiagnostics,
    actionFor,
    coversPath,
    matchesPath,
    matchesContent,
    MAX_LOCAL_MATCH_INPUT,
} from './rules.mjs';
import { normalizeGitPath } from './git-path.mjs';

const DECISION_RANK = { allow: 0, review: 1, block: 2 };
const CATEGORY_RANK = new Map([['secret', 2], ['policy-config', 1]]);

// Engine evaluates paths, messages, and content against a rule set under a
// profile, honoring local allow/deny overrides.
export class Engine {
    constructor(profile, rules) {
        this.profile = profile;
        this.rules = rules;
        this.allowPaths = new Set();
        this.allowRules = new Set();
        this.denyPaths = new Set();
        this.denyRules = new Set();
        this.scopedAllow = [];
        this.skipped = {};
    }

    // setOverrides keeps path and rule scopes separate. String entries remain
    // accepted for the small public Engine API and are inferred from known IDs.
    setOverrides(allow, deny, scopedAllow = []) {
        const allowed = this.#splitOverrides(allow);
        const denied = this.#splitOverrides(deny);
        this.allowPaths = allowed.paths;
        this.allowRules = allowed.rules;
        this.denyPaths = denied.paths;
        this.denyRules = denied.rules;
        this.scopedAllow = scopedAllow.filter((entry) => (
            entry
            && typeof entry.target === 'string'
            && typeof entry.ruleId === 'string'
            && typeof entry.transition === 'string'
            && (typeof entry.newObjectId === 'string' || entry.newObjectId === null)
            && (entry.newMode === '100644' || entry.newMode === '100755' || entry.newMode === null)
        ));
    }

    // decide applies overrides to one rule. The caller reduces every resolved
    // match, so a rule-level allow cannot hide a different matching rule.
    decide(base, target, rule, context = {}) {
        if (this.denyPaths.has(target) || this.denyRules.has(rule.id)) return 'block';
        if (context.transientAllowRules?.has(rule.id)) return 'allow';
        // Review binding is profile-dependent.
        //   - strict: review binds the EXACT reviewed blob. A changed/copied/
        //     symlinked/mode-flipped target is NOT covered — it must be re-
        //     reviewed. This is the security property the strict lifecycle tests
        //     pin, and strict is the profile that exits 11 on review.
        //   - clean/compliance: review is ADVISORY (a stderr message, exit 0),
        //     so re-surfacing it on every edit of a reviewed agent-instruction
        //     file (CLAUDE.md, AGENTS.md) is pure friction with no security
        //     payoff — the security boundary is strict blocks and the
        //     reference-transaction guard. A LIVE-FILE review (newObjectId set)
        //     therefore persists per path + rule across edits. A TOMBSTONE
        //     review (newObjectId null — a reviewed deletion) keeps the exact
        //     match in every profile: a deletion review must not silently cover
        //     a later re-adding of the file.
        const strictReview = this.profile === 'strict';
        if (this.scopedAllow.some((entry) => {
            if (entry.target !== target || entry.ruleId !== rule.id) return false;
            if (entry.newObjectId === null) {
                // Tombstone: exact match in every profile.
                return entry.transition === context.transition
                    && entry.newObjectId === context.objectId
                    && entry.newMode === context.mode;
            }
            // Live-file review: exact in strict; path-anchored for live files in clean/compliance
            // (never waives deleting the file).
            return (!strictReview && context.objectId !== null)
                || (entry.transition === context.transition
                    && entry.newObjectId === context.objectId
                    && entry.newMode === context.mode);
        })) return 'allow';
        if (this.allowRules.has(rule.id)) return 'allow';
        if (this.allowPaths.has(target)) return 'allow';
        return base;
    }

    #splitOverrides(entries) {
        const result = { paths: new Set(), rules: new Set() };
        for (const entry of entries || []) {
            const target = typeof entry === 'string' ? entry : entry?.target;
            if (!target) continue;
            const scope = typeof entry === 'string'
                ? (this.lookup(target) ? 'rule' : 'path')
                : (entry.scope ?? (this.lookup(target) ? 'rule' : 'path'));
            if (scope === 'rule') result.rules.add(target);
            else if (scope === 'path') result.paths.add(target);
        }
        return result;
    }

    lookup(id) {
        return this.rules.find((r) => r.id === id) || null;
    }

    checkPaths(paths, context = {}) {
        const out = [];
        const seen = new Set();
        for (const raw of paths || []) {
            const p = normalize(raw);
            if (!p || seen.has(p)) continue;
            seen.add(p);
            const result = this.#evaluate('path', p, undefined, context);
            if (result) out.push(finding(result, { path: p }));
            else if (this.denyPaths.has(p)) out.push(pathDenyFinding(p));
        }
        return out;
    }

    checkMessage(text) {
        const out = [];
        const records = lineRecords(String(text ?? ''));
        for (const record of records) {
            this.#markLocalInputSkip('message', '', record.text);
            const result = this.#evaluate('message', '', record.text);
            if (result) out.push(finding(result, { line: record.line, text: record.text }));
        }
        // A trailer folded over two lines is one trailer to Git.
        for (const { first, last } of foldedGroups(records)) {
            const joined = joinedText(records, first, last);
            this.#markLocalInputSkip('message', '', joined);
            const result = this.#evaluate('message', '', joined);
            if (!result) continue;
            const found = finding(result, { line: records[first].line, text: joined });
            if (!out.some((other) => other.line === found.line && other.ruleId === found.ruleId)) out.push(found);
        }
        return out.sort((left, right) => left.line - right.line);
    }

    checkContent(path, content, options = {}) {
        const out = [];
        const p = normalize(path);
        // lineRanges narrows content scanning to changed hunks.
        // When provided (an array of inclusive 1-based {start,end} ranges), only
        // lines falling in a range are evaluated; this stops a file that contains
        // a flagged line ELSEWHERE (a marker phrase inside a test fixture on
        // line 200) from blocking a commit that only edited line 50. Findings
        // keep their real line numbers because lineRecords already anchors them.
        // Absent = scan every line (the pre-W4 behaviour).
        const ranges = Array.isArray(options.lineRanges) && options.lineRanges.length
            ? [...options.lineRanges].sort((left, right) => left.start - right.start)
            : null;
        let next = 0;
        const rules = this.#codeRulesFor(p);
        for (const record of lineRecords(String(content))) {
            if (ranges) {
                while (next < ranges.length && ranges[next].end < record.line) next += 1;
                if (next === ranges.length) break;
                if (record.line < ranges[next].start) continue;
            }
            this.#markLocalInputSkip('code', p, record.text);
            const result = this.#evaluate('code', p, record.text, {}, rules);
            if (result) out.push(finding(result, { path: p, line: record.line, text: record.text }));
        }
        return out;
    }

    // Repair is deliberately narrower than detection: only clean-profile block
    // findings backed by validated whole-line metadata may remove bytes.
    fixMessage(text) {
        const value = String(text ?? '');
        if (this.profile !== 'clean') return { cleaned: value, removed: [] };
        const removed = this.checkMessage(value).filter((f) => (
            f.decision === 'block' && f.autofix === 'remove-whole-line'
        ));
        if (!removed.length) return { cleaned: value, removed: [] };
        const records = lineRecords(value);
        // The lines folded under a removed one are part of the same trailer.
        const groups = foldedGroups(records);
        const drop = new Set(removed.map((f) => f.line));
        for (const { first, last } of groups) {
            if (!drop.has(records[first].line)) continue;
            for (let index = first + 1; index <= last; index += 1) drop.add(records[index].line);
        }
        const ranges = [];
        for (const record of records.filter((candidate) => drop.has(candidate.line))) {
            const previous = ranges.at(-1);
            if (previous && record.start <= previous.end) previous.end = Math.max(previous.end, record.end);
            else ranges.push({ start: record.start, end: record.end });
        }
        let cleaned = '';
        let cursor = 0;
        for (const range of ranges) {
            cleaned += value.slice(cursor, range.start);
            cursor = range.end;
        }
        cleaned += value.slice(cursor);
        return { cleaned, removed };
    }

    takeSkipped() {
        const skipped = this.skipped;
        this.skipped = {};
        return skipped;
    }

    #markLocalInputSkip(kind, target, text) {
        if (text.length <= MAX_LOCAL_MATCH_INPUT) return;
        const applicable = this.rules.some((rule) => {
            if (rule.source !== 'local' || rule.kind !== kind) return false;
            if (kind !== 'code') return true;
            const candidate = rule.pathCaseInsensitive ? target.toLowerCase() : target;
            if (rule.pathRes.length && !rule.pathRes.some((regexp) => regexp.test(candidate))) return false;
            return !rule.exceptRes.some((regexp) => regexp.test(candidate));
        });
        if (applicable) this.skipped['local-input-limit'] = (this.skipped['local-input-limit'] || 0) + 1;
    }

    // The code rules for a file: found once for the file, not for each of its lines.
    #codeRulesFor(path) {
        return this.rules.filter((rule) => rule.kind === 'code' && coversPath(rule, path));
    }

    #evaluate(kind, target, text, context = {}, rules = kind === 'code' ? this.#codeRulesFor(target) : this.rules) {
        const matches = [];
        for (const rule of rules) {
            if (rule.kind !== kind) continue;
            const matched = kind === 'path' ? matchesPath(rule, target) : matchesContent(rule, text);
            if (!matched) continue;
            matches.push({
                rule,
                decision: this.decide(actionFor(rule, this.profile), target, rule, context),
            });
        }
        if (!matches.length) return null;

        matches.sort(compareMatch);
        const decision = matches.reduce((current, match) => (
            DECISION_RANK[match.decision] > DECISION_RANK[current] ? match.decision : current
        ), 'allow');
        if (decision === 'allow') return null;

        const primary = matches.find((match) => match.decision === decision);
        const autofix = matches.some((match) => (
            match.decision === 'block' && match.rule.autofix === 'remove-whole-line'
        )) ? 'remove-whole-line' : undefined;
        return { matches, primary, decision, autofix };
    }
}

function compareMatch(left, right) {
    const decision = DECISION_RANK[right.decision] - DECISION_RANK[left.decision];
    if (decision) return decision;
    const category = (CATEGORY_RANK.get(right.rule.category) || 0) - (CATEGORY_RANK.get(left.rule.category) || 0);
    if (category) return category;
    const source = Number(right.rule.source !== 'local') - Number(left.rule.source !== 'local');
    if (source) return source;
    return compareText(left.rule.id, right.rule.id);
}

function finding(result, extra) {
    const rule = result.primary.rule;
    const matchedRules = [...result.matches]
        .sort((left, right) => compareText(left.rule.id, right.rule.id))
        .map((match) => ({
            ruleId: match.rule.id,
            ruleVersion: match.rule.version ?? null,
            kind: match.rule.kind,
            category: match.rule.category,
            provider: match.rule.provider,
            confidence: match.rule.confidence ?? null,
            decision: match.decision,
            reason: match.rule.reason,
            remediation: match.rule.remediation || [],
            source: match.rule.source || 'builtin',
        }));
    const out = {
        ruleId: rule.id,
        ruleVersion: rule.version ?? null,
        matchedRuleIds: matchedRules.map((match) => match.ruleId),
        matchedRules,
        kind: rule.kind,
        category: rule.category,
        provider: rule.provider,
        confidence: rule.confidence ?? null,
        decision: result.decision,
        reason: rule.reason,
        remediation: rule.remediation || [],
        source: rule.source || 'builtin',
        ...extra,
    };
    if (result.autofix) out.autofix = result.autofix;
    return out;
}

function pathDenyFinding(path) {
    return {
        ruleId: 'override.path-deny',
        ruleVersion: 1,
        matchedRuleIds: ['override.path-deny'],
        matchedRules: [{
            ruleId: 'override.path-deny',
            ruleVersion: 1,
            kind: 'path',
            category: 'local-override',
            provider: 'aimhooman',
            confidence: 'high',
            decision: 'block',
            reason: 'A local deny override blocks this path.',
            remediation: ['Remove the deny override before committing this path.'],
            source: 'local',
        }],
        kind: 'path',
        category: 'local-override',
        provider: 'aimhooman',
        confidence: 'high',
        decision: 'block',
        reason: 'A local deny override blocks this path.',
        remediation: ['Remove the deny override before committing this path.'],
        source: 'local',
        path,
    };
}

function compareText(left, right) {
    return left < right ? -1 : left > right ? 1 : 0;
}

// Git reads a line that starts with a space or a tab as the continuation of the
// line before it, so "Co-authored-by: Claude" with " <noreply@anthropic.com>"
// under it is one trailer to Git and two lines to a rule that reads one at a time.
// These are the runs of lines, as indexes into records, that read as one. A line that is
// indented itself is continued only by lines indented further: text at its own depth is not its.
function foldedGroups(records) {
    const groups = [];
    for (let first = 0; first < records.length; first += 1) {
        const indent = /^[ \t]*(?=\S)/.exec(records[first].text)?.[0];
        if (indent === undefined) continue;
        let last = first;
        while (last + 1 < records.length && records[last + 1].text.startsWith(indent)
            && /^[ \t]+\S/.test(records[last + 1].text.slice(indent.length))) last += 1;
        if (last > first) {
            groups.push({ first, last });
            first = last;
        }
    }
    return groups;
}

function joinedText(records, first, last) {
    return records.slice(first, last + 1).map((record, index) => (index ? record.text.trim() : record.text)).join(' ');
}

function lineRecords(value) {
    const records = [];
    let start = 0;
    let line = 1;
    while (start < value.length) {
        const newline = value.indexOf('\n', start);
        const end = newline < 0 ? value.length : newline + 1;
        let textEnd = newline < 0 ? value.length : newline;
        if (textEnd > start && value[textEnd - 1] === '\r') textEnd -= 1;
        records.push({ start, end, line, text: value.slice(start, textEnd) });
        start = end;
        line += 1;
    }
    if (value.length === 0 || value.endsWith('\n')) {
        records.push({ start: value.length, end: value.length, line, text: '' });
    }
    return records;
}

function normalize(p) {
    return normalizeGitPath(p);
}

// newEngine builds an engine for a profile with the embedded rule packs loaded.
// When stateDir is given, local rule packs from <stateDir>/rules/*.json are
// appended after the core packs.
export function newEngine(profile, stateDir) {
    return new Engine(profile, loadRules(stateDir));
}

// Diagnostic constructor lets hook/CLI callers choose profile-specific handling
// for malformed local packs while always retaining validated built-in rules.
export function newEngineWithDiagnostics(profile, stateDir) {
    const { rules, errors } = loadRulesWithDiagnostics(stateDir);
    return { engine: new Engine(profile, rules), errors };
}
