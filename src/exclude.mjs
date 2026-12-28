import { lstatSync, mkdirSync, readFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { loadRules } from './rules.mjs';
import { atomicWrite, withLock } from './atomic-write.mjs';

const BEGIN = '# >>> aimhooman managed excludes (do not edit by hand)';
const END = '# <<< aimhooman managed excludes';

// Local AI residue kept out of `git status`. Deriving this list from the rule
// catalog prevents the prevention layer from drifting behind enforcement. We
// intentionally exclude only unambiguous tooling state/settings: review-
// required and policy rules must remain visible to users.
const AUTO_EXCLUDE_CATEGORIES = new Set(['ephemeral-state', 'local-settings']);

export function patternsForRules(rules) {
    const patterns = new Set();
    const reincluded = new Set();
    for (const rule of rules || []) {
        if (rule.kind !== 'path' || !AUTO_EXCLUDE_CATEGORIES.has(rule.category)) continue;
        const actions = rule.actions || {};
        if (['clean', 'strict', 'compliance'].some((p) => actions[p] !== 'block')) continue;
        // .gitignore-style files are line based. Never let a local rule
        // turn one catalog value into extra unmanaged exclude lines.
        const lines = (values) => (values || []).filter((pattern) => !/[\r\n]/.test(pattern));
        // Git applies a `!` line to the whole file, so an exception may only
        // reach inside the rule's own directory (`dir/**`); a rule whose
        // exception reaches further would re-include other rules' artifacts.
        const scopes = lines(rule.match?.paths).filter((p) => p.endsWith('/**')).map((p) => p.slice(0, -2));
        if (lines(rule.match?.except).some((e) => !scopes.some((scope) => e.startsWith(scope) && e !== scope))) continue;
        for (const pattern of lines(rule.match?.paths)) patterns.add(pattern);
        // An exception becomes a `!` line. Git re-includes nothing below an
        // excluded directory, so every intermediate directory inside the scope
        // must also be re-included (`dir/a/`, `dir/a/b/`, `dir/a/b/**`).
        for (const pattern of lines(rule.match?.except)) {
            const matchingScopes = scopes.filter((scope) => pattern.startsWith(scope) && pattern !== scope);
            matchingScopes.sort((left, right) => left.length - right.length);
            const scope = matchingScopes[0];
            if (scope) {
                const rest = pattern.slice(scope.length);
                const dirParts = rest.split('/').slice(0, -1);
                for (let index = 1; index <= dirParts.length; index += 1) {
                    reincluded.add(`!${scope}${dirParts.slice(0, index).join('/')}/`);
                }
            }
            if (pattern.endsWith('/**')) reincluded.add(`!${pattern.slice(0, -2)}`);
            reincluded.add(`!${pattern}`);
        }
    }
    // Git applies the last matching line, so every `!` line follows the excludes.
    return [...[...patterns].sort(), ...[...reincluded].sort()];
}

// Default exclude patterns derived from the built-in catalog — a convenience
// for tests/inspection. Lazy + memoized so importing this module never triggers
// a rule-pack load (production callers derive patterns from their own engine
// rules via patternsForRules). Eager loading here would also make every command
// fail-closed on a corrupt rule pack, even commands that never exclude.
let cachedDefaultPatterns;
export function defaultPatterns() {
    if (!cachedDefaultPatterns) cachedDefaultPatterns = patternsForRules(loadRules());
    return cachedDefaultPatterns;
}

function renderBlock(patterns, eol = '\n') {
    return Buffer.from(`${BEGIN}${eol}${patterns.join(eol)}${eol}${END}${eol}`).toString('latin1');
}

function detectEol(value) {
    return value.includes('\r\n') ? '\r\n' : '\n';
}

// applyExclude writes or refreshes the managed block. Idempotent. A refresh
// rewrites the block where it stands: Git applies the last matching line, so
// a user's `!` negation below the block stops working if the block moves past it.
export function applyExclude(file, patterns) {
    validatePatterns(patterns);
    // Each command of an agent asks for a refresh, and nearly all find the block as it should be.
    const present = readExclude(file, '');
    const standing = managedRange(present);
    if (standing && present.startsWith(renderBlock(patterns, detectEol(present)), standing.start)) return;
    withLock(`${file}.aimhooman.lock`, () => {
        mkdirSync(dirname(file), { recursive: true });
        const existing = readExclude(file, '');
        const eol = detectEol(existing);
        const block = renderBlock(patterns, eol);
        const range = managedRange(existing);
        if (range) {
            const rest = existing.slice(range.end + END.length).replace(/^\r?\n/, '');
            writeExclude(file, existing.slice(0, range.start) + block + rest);
            return;
        }
        const body = existing && !existing.endsWith('\n') ? `${existing}${eol}` : existing;
        writeExclude(file, body + block);
    });
}

// removeExclude strips the managed block, keeping other excludes.
export function removeExclude(file) {
    const present = readExclude(file, null);
    if (present === null || stripBlock(present) === present) return;
    return withLock(`${file}.aimhooman.lock`, () => {
        const existing = readExclude(file, null);
        if (existing === null) return;
        const stripped = stripBlock(existing);
        if (stripped === existing) return;
        writeExclude(file, stripped);
    });
}

export function inspectExclude(file, patterns) {
    const existing = readExclude(file, null);
    if (existing === null) {
        return { installed: false, current: false, missing: [...patterns] };
    }
    const range = managedRange(existing);
    if (!range) return { installed: false, current: false, missing: [...patterns] };
    const actual = new Set(blockLines(existing, range));
    const missing = patterns.filter((pattern) => !actual.has(pattern));
    return { installed: true, current: missing.length === 0 && actual.size === patterns.length, missing };
}

// managedPatterns returns the pattern lines currently inside the managed
// block, or [] when the file or block is absent. Read-only.
export function managedPatterns(file) {
    const existing = readExclude(file, null);
    if (existing === null) return [];
    const range = managedRange(existing);
    if (!range) return [];
    return blockLines(existing, range).filter((line) => !line.startsWith('#') && !line.startsWith('!'));
}

function blockLines(existing, range) {
    return Buffer.from(existing.slice(range.start + BEGIN.length, range.end), 'latin1')
        .toString()
        .split('\n')
        .map((line) => line.trim())
        .filter(Boolean);
}

// What stands in front of the block is the user's, blank lines too: it stays as it is.
function stripBlock(s) {
    const range = managedRange(s);
    if (!range) return s;
    const { start, end } = range;
    return s.slice(0, start) + s.slice(end + END.length).replace(/^\r?\n/, '');
}

// The user's lines can be in any encoding, so the file is read and written as latin1: one
// character for each byte, and every byte comes back as it was.
function writeExclude(file, value) {
    atomicWrite(file, Buffer.from(value, 'latin1'));
}

function readExclude(file, missing) {
    try {
        const stat = lstatSync(file);
        if (stat.isSymbolicLink() || !stat.isFile()) {
            throw new Error(`exclude path "${file}" must be a regular file`);
        }
        return readFileSync(file, 'latin1');
    } catch (error) {
        if (error?.code === 'ENOENT') return missing;
        throw error;
    }
}

function managedRange(value) {
    const start = value.indexOf(BEGIN);
    const firstEnd = value.indexOf(END);
    if (start < 0 && firstEnd < 0) return null;
    if (start < 0 || firstEnd < start + BEGIN.length) {
        throw new Error('managed exclude markers are malformed; repair the file by hand');
    }
    const nestedStart = value.indexOf(BEGIN, start + BEGIN.length);
    const nextEnd = value.indexOf(END, firstEnd + END.length);
    if (nestedStart >= 0 || nextEnd >= 0) {
        throw new Error('managed exclude markers appear more than once; repair the file by hand');
    }
    return { start, end: firstEnd };
}

function validatePatterns(patterns) {
    if (!Array.isArray(patterns) || patterns.some((pattern) => (
        typeof pattern !== 'string'
        || pattern.length === 0
        || /[\r\n]/.test(pattern)
        || pattern === BEGIN
        || pattern === END
    ))) {
        throw new TypeError('exclude patterns must be non-empty single-line strings');
    }
}
