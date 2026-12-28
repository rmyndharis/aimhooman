import { homedir } from 'node:os';
import { posix as posixPath } from 'node:path';
import { MANAGED_HOOKS } from '../githooks.mjs';
import {
    CHDIR,
    DOUBLE,
    ESCAPED,
    INSIDE_COMPOUND,
    LOOP_WORDS,
    SHELL_CONTROL_PREFIXES,
    SINGLE,
    commandUnits,
    createLexMemo,
    createParseContext,
    inputRedirectTargets,
    isAssignment,
    maskHazardousSubstitutions,
    maskPatterns,
    maskPlainArithmetic,
    namesAimhooman,
    normalizeAnsiCQuotes,
    normalizeShellLine,
    quoting,
    redirectTargets,
    separateGroups,
    shellExecutable,
    shellUnits,
    shellWords,
    substitutionSpans,
    takeHereStrings,
    unique,
} from './lex.mjs';
import { REWRITTEN_NAME } from './git-classify.mjs';
import { xargsRunsData } from './interpreters.mjs';
import {
    LOOSENING_WORD,
    belowGit,
    commandMayTouchHooks,
    findInGit,
    globalTail,
    homePlace,
    isFind,
    matchesName,
    namesAimhoomanState,
    namesGitInternals,
} from './tamper.mjs';

// The words a value is where it expands outside quotes: cut at blanks, and at the characters
// the line being read gives IFS.
function wordsOf(value, ctx) {
    ctx.cutOfLine ??= new RegExp(`[\\s${(separatorsGiven(ctx.outerLine) ?? '').replace(/[\\\]^-]/g, '\\$&')}]+`);
    return String(value ?? '').split(ctx.cutOfLine).filter(Boolean);
}

// Where the line being read expands a value that is then cut into words: outside quotes, in a
// longer word in double quotes that a shell may be handed (sh -c "rm -rf $1"), or as a
// here-string.
const KEPT_WHOLE = /^\$(?:\w+|[@*]|\{(?:\w+|[@*])(?::?[-=?+][^{}]*)?\})$/;

function wordHasNoBlank(line, marks, from, step) {
    for (let at = from, seen = 0; at >= 0 && at < line.length; at += step, seen += 1) {
        if (!marks[at] && /[\s;&|(){}<>]/.test(line[at])) return true;
        if (seen > 256 || /\s/.test(line[at])) return false;
    }
    return true;
}

export function cutWhere(ctx) {
    if (ctx.cutOnLine) return ctx.cutOnLine;
    const line = ctx.outerLine;
    const marks = quoting(line, true, ctx.memo);
    const cutOnLine = {
        all: /\$\{!|\beval\b|\b(?:declare|local|typeset)\b[^;&|\n]*\s-\w*n/.test(line) || separatorsGiven(line) === null,
        any: false, names: new Set(), trimmed: new Set(), trims: false, positional: false,
    };
    ctx.cutOnLine = cutOnLine;
    let close = -1;
    for (const found of line.matchAll(/\$(?:([A-Za-z_]\w*)|\{[#!]?([A-Za-z_]\w*)|(\{[#!]?[@*0-9]|[@*0-9])|\{|[=~^]+[\w@*])/g)) {
        const from = found.index;
        const name = found[1] ?? found[2];
        if (!name && !found[3]) cutOnLine.all = true;
        const braced = line[from + 1] === '{';
        if (braced && close < from) {
            close = line.indexOf('}', from);
            if (close < 0) close = line.length;
        }
        const to = braced ? Math.min(close + 1, line.length) : from + found[0].length;
        const kept = KEPT_WHOLE.test(line.slice(from, to)) && !(!braced && /^(?::[A-Za-z]|\[)/.test(line.slice(to, to + 2)));
        if (!kept && name) cutOnLine.trimmed.add(name);
        else if (!kept) cutOnLine.trims = true;
        const whole = kept && marks[from] === DOUBLE && line[from - 1] === '"' && marks[from - 1] === DOUBLE && line[to] === '"'
            && wordHasNoBlank(line, marks, from - 2, -1) && wordHasNoBlank(line, marks, to + 1, 1)
            && !/<<<\s*$/.test(line.slice(Math.max(0, from - 9), from - 1));
        if (whole) continue;
        cutOnLine.any = true;
        if (name) cutOnLine.names.add(name);
        else if (found[3]) cutOnLine.positional = true;
    }
    return cutOnLine;
}

const GLOB_GROUP = /(?:(?<=[\w./\]~-])[@+!?*]?|[@+!?*])\([^()\s;&<>`$'"]+\)|(?<![\w$=<>()])\([^()\s;&<>`$'"]+\)(?=[\w./*?[~-])/g;

const GROUPED_NAMES = [
    ...MANAGED_HOOKS, '.git', 'git', 'hooks', 'modules', 'worktrees', 'config', 'config.worktree', '.gitconfig', 'gitconfig', '.config',
    '.aimhooman', 'aimhooman', '.aimhooman.json', 'core.hookspath', '-n', '--no-ver', '--no-veri', '--no-verif', '--no-verify',
    'allow', 'deny', 'init', 'override', 'policy-review', 'review', 'uninstall',
];

export function withGroupsAsGlobs(text, ctx = null) {
    if (!text.includes('(')) return text;
    const marks = quoting(text, true, ctx?.memo);
    let globbed = '';
    let from = 0;
    const stars = [];
    for (const { 0: group, index } of text.matchAll(GLOB_GROUP)) {
        if (marks[index]) continue;
        globbed += text.slice(from, index);
        from = index + group.length;
        const open = group.indexOf('(');
        const qualifiers = group.slice(open + 1, -1);
        if (qualifiers.includes('D') && /^[-^.@=%*/\w:+,[\]]*$/.test(qualifiers) && !/[^\s;&|)]/.test(text[from] ?? '')) {
            const word = /[^\s;&|()<>'"`$]*$/.exec(globbed.slice(-256))[0] + group.slice(0, open);
            globbed = globbed.slice(0, globbed.length + open - word.length);
            for (const [nth, part] of word.split('/').entries()) {
                if (nth) globbed += '/';
                stars.push(globbed.length);
                globbed += part.replace(/^(?=[*?])/, '.').replace('**', '*');
            }
            continue;
        }
        stars.push(globbed.length);
        globbed += '*';
    }
    globbed += text.slice(from);
    const asked = new Set();
    return stars.some((at) => {
        const before = /[^\s/;&|<>(),=:]*$/.exec(globbed.slice(Math.max(0, at - 64), at))[0];
        const behind = /^[^\s/;&|<>(),=:]*/.exec(globbed.slice(at, at + 64))[0];
        const part = `${before}${behind}`.replace(/["'\\{}]/g, '').toLowerCase();
        if (asked.has(part)) return false;
        asked.add(part);
        const start = /^[^*?[$`]*/.exec(part)[0];
        return before.length === 64 || behind.length === 64 || GROUPED_NAMES.some((name) => name.startsWith(start) && matchesName(part, name, ctx));
    }) ? globbed : text;
}

const HELD_PATH = /\.git\/(h(?!ead)|config|aimhooman)|\.gitconfig|\.config\/git\/config|\.aimhooman\/hooks/i;
function heldPath(value) {
    const found = HELD_PATH.exec(value);
    const child = found?.[1]?.toLowerCase();
    return child ? `.git/${child === 'h' ? 'hooks' : child}` : found?.[0];
}

function spellGitDirectory(text, defaulted, ctx) {
    let marks = null;
    return text
        .replace(/\$\{HOME\}(?=[/}])/g, '$HOME')
        .replace(/(?:\$\(|`)([^()`]*)[)`](?!\/\.git\/)/g, (all, code) => {
            const asked = /\brev-parse\s/.test(code) && /--(?:absolute-)?git-(?:(?:common-)?dir(?![\w=-])|path\s+["']?([\w./-]+))/.exec(code);
            return asked ? `${all}/.git/${asked[1] ?? ''}` : all;
        })
        .replace(/\$\{(\w+):?([-=+])(["']?)([^{}"']*)\3\}/g, (all, name, operator, quote, value, at, line) => {
            const whole = operator === '=' ? !(cutWhere(ctx).all || cutWhere(ctx).names.has(name)) : (marks ??= quoting(line, true, ctx.memo))[at] === DOUBLE;
            const words = whole ? [value] : wordsOf(value, ctx);
            const path = words.find((word) => /(?:^|\/)\.git(?:\/|$)/i.test(word));
            const tail = path ? `/${path}` : words.map((word) => gitTail(word, ctx)).find(Boolean);
            const place = !tail && /^["']?\//.test(line.slice(at + all.length, at + all.length + 2)) && words.map(homePlace).find(Boolean);
            if (place) return place.replace('~', '$HOME');
            if (!tail) return all;
            if (operator === '=') defaulted.push([name, tail]);
            return `$${name}${tail}`;
        })
        .replace(/\$(?:GIT_(?:COMMON_)?DIR|\{GIT_(?:COMMON_)?DIR\})(?=["']?\/(?:hooks|config|aimhooman)\b)/g, '$&/.git');
}

function* namedValues(words) {
    for (const word of words) {
        const [, name, value] = /^[({]*([A-Za-z_]\w*)=(?!\()([^]*)$/.exec(word.replace(/(?<![)}])[)}]+$/, '')) ?? [];
        if (value) yield [name, value];
    }
    const at = words.indexOf('in');
    if (at >= 2 && /^(?:for|select)$/.test(words[at - 2])) {
        for (const value of words.slice(at + 1)) yield [words[at - 1], value];
    }
}

function gitTail(value, ctx) {
    const below = belowGit(value, ctx);
    const tail = below ? ['/.git', ...below].join('/') : globalTail(value, true, ctx);
    return tail && /^[\w./*?-]*$/.test(tail) ? tail : null;
}

const oneTail = (tails, several) => tails.find((tail) => !/^\/\.git(?:\/|$)/.test(tail)) ?? (tails.length > 1 ? several : tails[0]);
const SPELLED_TAIL = String.raw`["']?\/\.(?:git|gitconfig|aimhooman|config\/git)(?![\w.-])`;

const expansionOf = (name) => String.raw`\$(?:${name}(?!\w|:[A-Za-z]|\[)|\{${name}(?!\w)[^{}]*\})`;
const ANY_NAME = expansionOf(String.raw`([A-Za-z_]\w*)`);
export const ANY_EXPANSION = new RegExp(`${ANY_NAME}["']?`, 'g');
const UNSPELLED_EXPANSION = new RegExp(`${ANY_NAME}(?!${SPELLED_TAIL})`, 'g');

const withoutCloser = (word) => (word.includes('(') ? word : word.replace(/(?<=[^)])\)+$/, ''));

const NAME_PRINTERS = new Set(['compgen', 'echo', 'fd', 'greadlink', 'grealpath', 'print', 'printf', 'readlink', 'realpath']);
const NAME_FILTERS = new Set(['awk', 'cat', 'cut', 'egrep', 'fgrep', 'gawk', 'grep', 'gsed', 'head', 'nl', 'paste', 'perl', 'rev', 'rg', 'sed', 'shuf', 'sort', 'tac', 'tail', 'tee', 'tr', 'uniq']);

function* gitPathFlow(text, ctx) {
    let fed = [];
    let fedWords = [];
    let place = [];
    let directory = '';
    for (const unit of shellUnits(text, { memo: ctx.memo })) {
        const words = shellWords(unit.text, Infinity, { memo: ctx.memo });
        const from = openersBefore(words);
        const at = words.findIndex((word, index) => index >= from && !/^(?:[({]+|builtin|command)$/.test(word) && !isAssignment(word));
        const program = shellExecutable(words[at] ?? '');
        const args = at < 0 ? [] : words.slice(at + 1).map(withoutCloser);
        const named = args.filter((word) => gitTail(word, ctx));
        let out = [];
        let outWords = [];
        if (program === 'cd' || program === 'pushd') {
            place = named;
            directory = args.at(-1) ?? '~';
        } else if (program === 'pwd') out = place;
        else if (NAME_FILTERS.has(program)) {
            const lists = /grep$|^rg$/.test(program) && args.some((word) => /^-[^-]*[lL]|^--files-with/.test(word));
            out = lists ? named : fed;
            outWords = lists ? [] : fedWords;
        }
        else if (/^g?ls$/.test(program)) out = args.some((word) => /^-[^-]*d/.test(word)) ? named : named.filter((word) => /[*?]/.test(word));
        else if (/^g?find$/.test(program)) {
            const test = args.findIndex((word) => /^[-(!\\]/.test(word) && !/^-[HLPEXdsx]+$/.test(word));
            out = (test < 0 ? args : args.slice(0, test)).filter((word) => gitTail(word, ctx)).map((root) => (gitTail(root, ctx) === '/.git' ? `${root}/*` : root));
            out.push(...findInGit(words.slice(at), directory, ctx).prints.filter((file) => file.home).map((file) => file.below));
        } else if (program === 'dirname') out = args.map((path) => path.replace(/\/[^/]*\/?$/, '')).filter((word) => gitTail(word, ctx));
        else if (NAME_PRINTERS.has(program)) {
            out = named;
            outWords = args.flatMap((word) => wordsOf(word, ctx)).filter((word) => gitTail(word, ctx));
        }
        yield { unit, words, at, program, args, fed, fedWords, out };
        fed = unit.operator === '|' ? out : [];
        fedWords = unit.operator === '|' ? outWords : [];
    }
}

function arrayElements(words) {
    const open = words.findIndex((word) => /^[({]*[A-Za-z_]\w*\+?=\(/.test(word));
    if (open < 0) return null;
    const close = words.findIndex((word, i) => i >= open && /(?<!\\)\)$/.test(word));
    const [, name, first] = /^[({]*([A-Za-z_]\w*)\+?=\(([^]*)$/.exec(words[open]);
    return [name, [first, ...words.slice(open + 1, close < 0 ? undefined : close + 1)].map((word) => word.replace(/\)+$/, '')).filter(Boolean)];
}

export function spellArguments(code, args, ctx) {
    const tails = args.map((arg) => gitTail(arg, ctx) ?? wordsOf(arg, ctx).map((word) => gitTail(word, ctx)).find(Boolean) ?? null);
    const places = unique(tails.filter(Boolean));
    for (const [name, tail] of [...tails.map((tail, i) => [String(i + 1), tail]), ['[@*]', oneTail(places, null)]]) {
        if (tail) code = code.replace(new RegExp(`(${expansionOf(name)})(?!${SPELLED_TAIL})`, 'g'), `$1${tail}`);
    }
    return code;
}

function functionBodies(text, memo) {
    const units = commandUnits(text, true, memo);
    const bodies = [];
    const open = [];
    let depth = 0;
    for (const [index, unit] of units.entries()) {
        if (unit.functions.length) open.push({ names: unit.functions, start: unit.start, base: depth, entered: false });
        depth += unit.subshells.braces + unit.subshells.delta;
        for (const body of open) body.entered ||= depth > body.base;
        while (open.at(-1)?.entered && depth <= open.at(-1).base) {
            const { names, start } = open.pop();
            bodies.push([names, start, units[index + 1]?.start ?? text.length]);
        }
    }
    return bodies;
}

const SPELLED_BEHIND = new RegExp(SPELLED_TAIL, 'y');
const PATTERN_BEFORE = /\s-i?(?:name|path|wholename|regex)\s+["']?$/;
const HOLDS_A_TAIL = /\.git(?![\w.-])|gitconfig|\.aimhooman|\.config\/git|\/\.[^\s/]*[*?[]|(?<![\w.-])g?find(?![\w.-])/i;

function spellGitNames(text, defaulted, written, ctx) {
    if (!HOLDS_A_TAIL.test(text)) return text;
    const printedBy = (code) => [...gitPathFlow(code, ctx)].filter(({ unit }) => unit.operator !== '|').flatMap(({ out }) => out);
    const spellPrinted = (code, depth = 0) => {
        const pieces = [];
        let from = 0;
        for (const { start, end, inner } of substitutionSpans(code, true, ctx.memo)) {
            SPELLED_BEHIND.lastIndex = end;
            if (inner === null || code[start] === '<' || code[start] === '>' || SPELLED_BEHIND.test(code)) continue;
            const tail = oneTail(unique(printedBy(depth < 4 && /\$\(|`/.test(inner) ? spellPrinted(inner, depth + 1) : inner).map((word) => gitTail(word, ctx))), '/.git');
            if (!tail) continue;
            pieces.push(code.slice(from, end), tail, '/');
            from = end;
        }
        return from ? `${pieces.join('')}${code.slice(from)}` : code;
    };
    const spelled = new Set();
    for (let round = 0; ; round += 1) {
        const before = text;
        const tails = new Map();
        const give = (names, values) => {
            for (const name of names.filter((word) => /^[A-Za-z_]\w*$/.test(word ?? ''))) {
                for (const tail of values.map((word) => gitTail(word, ctx)).filter(Boolean)) {
                    tails.set(name, tails.has(name) ? oneTail(unique([tails.get(name) ?? '/.git/', tail]), null) : tail);
                }
            }
        };
        text = spellPrinted(text);
        const spans = substitutionSpans(text, true, ctx.memo).filter((span) => span.inner !== null);
        const pieces = [];
        let from = 0;
        for (const { end, inner } of spans) {
            pieces.push(text.slice(from, end - 1 - inner.length), 'X'.repeat(inner.length));
            from = end - 1;
        }
        const masked = `${pieces.join('')}${text.slice(from)}`;
        const loops = [];
        const fed = [];
        const bodies = /\(\s*\)|\bfunction\s/.test(masked) ? functionBodies(masked, ctx.memo) : [];
        const defined = new Set(bodies.flatMap(([names]) => names));
        const calls = [];
        const files = new Map();
        let next = 0;
        for (const [name, value] of defaulted) give([name], [value]);
        for (const { unit, words, at, program, args, fed: piped, fedWords: pipedWords, out } of gitPathFlow(masked, ctx)) {
            const end = unit.start + unit.text.length;
            const printed = [];
            for (; next < spans.length && spans[next].end <= end; next += 1) {
                if (spans[next].start >= unit.start && text[spans[next].start] === '<') printed.push(...printedBy(spans[next].inner));
            }
            const here = takeHereStrings(unit.text, ctx.memo).texts.flatMap((part) => part.split('\n'));
            for (const file of out.length ? redirectTargets(unit.text, { memo: ctx.memo }) : []) {
                files.set(file, oneTail(unique([files.get(file), ...out.map((word) => gitTail(word, ctx))].filter(Boolean)), '/.git'));
            }
            for (const file of files.size ? inputRedirectTargets(unit.text, { memo: ctx.memo }) : []) if (files.has(file)) here.push(files.get(file));
            const first = words.find((word) => !/^[({]+$/.test(word) && !INSIDE_COMPOUND.has(word) && word !== '!');
            for (const [name, value] of namedValues(words)) give([name], [value]);
            const [array, elements] = arrayElements(words) ?? [];
            if (array) give([array], elements);
            const reads = /^(?:read|mapfile|readarray)$/.test(program) ? words.slice(at + 1).filter((word) => /^[A-Za-z_]\w*$/.test(word)) : null;
            const names = reads && (reads.length ? reads : ['REPLY', 'MAPFILE']);
            const cuts = program === 'read' && (reads.length > 1 || words.slice(at + 1).some((word) => /^-\w*[aA]/.test(word)))
                && { own: words.slice(0, Math.max(at, 0)).some((word) => word.startsWith('IFS=')) };
            const cutBy = (how, texts) => (how ? texts.flatMap((value) => {
                const held = how.own && heldPath(value);
                return [...wordsOf(value, ctx), ...(held ? [held] : [])];
            }) : []);
            if (names) give(names, [...piped, ...printed, ...here, ...(cuts ? pipedWords : []), ...cutBy(cuts, [...printed, ...here])]);
            const printfName = printfVariable(words.slice(at));
            if (printfName) {
                const [format, ...rest] = words.slice(at + (words[at + 1] === '-v' ? 3 : 2));
                const printedFormat = format?.replace(/%[-+ #0]*(\*|\d+)?(?:\.(\*|\d*))?[sqb]/g, (all, width, precision) => {
                    if (width === '*') rest.shift();
                    const kept = precision === '*' ? Number(rest.shift()) : precision === undefined ? NaN : Number(precision);
                    return (rest.shift() ?? '').slice(0, Number.isNaN(kept) ? undefined : kept);
                });
                give([printfName], [printedFormat, ...wordsOf(printedFormat, ctx)]);
            }
            if (words.slice(0, at < 0 ? undefined : at + 1).some((word) => LOOP_WORDS.has(word.replace(/^[({]+/, '')))) loops.push({ names: names ?? [], cuts });
            else if (first === 'done') {
                const loop = loops.pop();
                give(loop?.names ?? [], [...printed, ...here, ...cutBy(loop?.cuts, [...printed, ...here])]);
            }
            if (/^(?:g?xargs|parallel)$/.test(program) && piped.length && !xargsRunsData(words.slice(at + 1))) fed.push([end, piped]);
            if (defined.has(program)) calls.push([program, args]);
        }
        const called = Map.groupBy(calls, ([name]) => name);
        for (const [names, start, end] of bodies.sort((a, b) => b[1] - a[1])) {
            const code = text.slice(start, end);
            const body = names.flatMap((name) => called.get(name) ?? []).reduce((read, [, args]) => spellArguments(read, args, ctx), code);
            if (body !== code) text = `${text.slice(0, start)}${body}${text.slice(end)}`;
        }
        const fresh = new Map([...tails].filter(([name, tail]) => tail && !spelled.has(name)));
        for (const [name, tail] of fresh) {
            spelled.add(name);
            written?.push([name, tail]);
        }
        if (fresh.size) {
            const line = text;
            text = line.replace(UNSPELLED_EXPANSION, (all, bare, braced, at) => {
                const tail = fresh.get(bare ?? braced);
                return tail && !PATTERN_BEFORE.test(line.slice(Math.max(0, at - 24), at)) ? `${all}${tail}` : all;
            });
        }
        if (text !== before && round < 8) continue;
        for (const [end, paths] of text === before ? fed.reverse() : []) {
            text = `${text.slice(0, end)} ${unique(paths.map((word) => gitTail(word, ctx))).map((tail) => tail.slice(1)).join(' ')}${text.slice(end)}`;
        }
        return text;
    }
}

function spelledThroughout(text, name, tail) {
    const known = new RegExp([
        String.raw`${expansionOf(name)}["']?${tail.replace(/[.*?]/g, '\\$&')}(?![\w.-])`,
        String.raw`(?<![\w$])${name}(?:\[[^\]]*\])?\+?=`,
        String.raw`\b(?:for|select)\s+${name}\s+in\b`,
        String.raw`\b(?:declare|export|local|readonly|typeset|unset)[^\S\n]+(?:[-\w]+[^\S\n]+)*${name}(?![\w=])`,
    ].join('|'), 'g');
    return !new RegExp(String.raw`(?<![\w./-])${name}(?![\w./-])`).test(text.replace(known, ' '));
}

export function keptSubscripts(line, memo = null) {
    if (!line.includes('[') || !/\$\(|`|\$'/.test(line)) return [];
    const store = memo ?? createLexMemo();
    const text = line.includes("$'") ? normalizeAnsiCQuotes(line, store) : line;
    const marks = quoting(text, true, store);
    const kept = new Set();
    let open = 0;
    let before = '';
    for (let at = 0; at < text.length; at += 1) {
        const char = text[at];
        const escapes = char === '\\' && marks[at] === ESCAPED && text[at - 1] !== '\\';
        if ((char === "'" && marks[at] === SINGLE) || (char === '"' && marks[at] === DOUBLE) || escapes) continue;
        const opens = char === '$' && (text[at + 1] === '(' || (marks[at] === ESCAPED && text.startsWith('\\(', at + 1)));
        if (!marks[at] && /[\s;&|()<>]/.test(char)) open = 0;
        else if (char === '[' && (open || /\w/.test(before))) open += 1;
        else if (char === ']' && open) open -= 1;
        else if (open && (marks[at] === SINGLE || marks[at] === ESCAPED) && (char === '`' || opens)) {
            const single = marks[at] === SINGLE;
            let stop = at + 1;
            while (stop < text.length && (single ? marks[stop] === SINGLE : marks[stop] || !/[\s;&|<>]/.test(text[stop]))) stop += 1;
            const rest = single ? text.slice(at, stop) : text.slice(at, stop).replace(/\\([^])/g, '$1');
            for (const { start, inner } of substitutionSpans(rest, true, store)) if (inner !== null && rest[start] !== '<' && rest[start] !== '>') kept.add(inner);
            at = stop - 1;
        }
        before = !marks[at] && /[\s;&|()<>]/.test(char) ? '' : char;
    }
    return [...kept];
}

function openersBefore(words) {
    const opener = (at) => {
        const word = words[at].replace(/^\(+(?=[^()])/, '');
        if (word === 'time') return words[at + 1] === '-p' ? 2 : 1;
        if (word === 'function' || words[at + 1] === '()') return 2;
        if (word === 'case') return words[at + 2] === 'in' || words[at + 2] === '{' ? 3 : 0;
        return SHELL_CONTROL_PREFIXES.has(word) || /^(?:[({]|[^()]*\(\)|[^(]+\))$/.test(word) ? 1 : 0;
    };
    let at = 0;
    while (at < words.length - 1) {
        const step = opener(at);
        if (!step) break;
        at = Math.min(at + step, words.length - 1);
    }
    return at;
}

function behindOpeners(words) {
    const at = openersBefore(words);
    const rest = at ? words.slice(at) : words;
    const bare = rest[0]?.[0] === '(' && rest[0].length > 1 ? [rest[0].replace(/^\(+(?=.)/, ''), ...rest.slice(1)] : rest;
    const builtin = bare.findIndex((word, idx) => word !== 'command' && word !== 'builtin' && !isAssignment(word) && !(idx && word === '-p'));
    return builtin > 0 && /^(?:mapfile|printf|read|readarray|set)$/.test(bare[builtin]) ? bare.slice(builtin) : bare;
}

export function valuesOn(cmd, unitCmd, substitutions, posix, outside, code = null, read = {}, ctx = null) {
    const memo = ctx?.memo;
    const texts = (read.texts ??= shellUnits(unitCmd, { escape: posix, memo }).map((unit) => unit.text.trim()));
    const allWords = (read.words ??= texts.map((text) => shellWords(text, Infinity, { escape: posix, memo })).map((words) => (posix ? behindOpeners(words) : words)));
    const judged = (read.judged ??= new Map());
    const judgedWhereUsed = (name, value) => {
        const tail = gitTail(value, ctx);
        const key = `${name} ${tail}`;
        if (tail && !judged.has(key)) judged.set(key, judged.size < 32 && spelledThroughout(cmd, name, tail));
        return Boolean(tail) && judged.get(key);
    };
    const cut = (list, name = null) => (posix && list.length && (cutWhere(ctx).all || (name === null ? cutWhere(ctx).any : cutWhere(ctx).names.has(name) || cutWhere(ctx).positional)) ? list.flatMap((value) => {
        const words = wordsOf(value, ctx);
        return words.length > 1 ? [value, ...words] : [value];
    }) : list);
    const held = (value, name = null) => {
        const found = posix && heldPath(posixPath.normalize(String(value).replace(/\\/g, '/')));
        const trims = found && (cutWhere(ctx).all || cutWhere(ctx).trims || (name === null ? cutWhere(ctx).trimmed.size > 0 : cutWhere(ctx).trimmed.has(name)));
        if (!trims || namesGitInternals(value, true, ctx) || namesAimhoomanState(value, ctx)) return [];
        return [found];
    };
    const functions = (read.functions ??= new Set(posix && /\(\s*\)|\bfunction\s/.test(cmd)
        ? [...cmd.matchAll(/(?:^|[\s;&|(){}])(?:function[^\S\n]+([A-Za-z_][\w-]*)|([A-Za-z_][\w-]*)[^\S\n]*\([^\S\n]*\))/g)].map(([, named, plain]) => named ?? plain)
        : []));
    const left = (read.left ??= new Map());
    const writtenAway = ctx?.writtenAway;
    const writtenWhereUsed = (name) => {
        if (!writtenAway?.names.has(name) || writtenAway.inexact.has(name)) return false;
        if (!left.has(name)) left.set(name, new RegExp(expansionOf(name)).test(writtenAway.text));
        return !left.get(name);
    };
    let names;
    const valueOf = (name) => {
        names ??= namesSetIn(cmd);
        return names.has(name) ? names.get(name) : outside?.valueOf(name);
    };
    const carried = [];
    const homes = new Set(outside?.homes);
    const mayHoldHome = (read.mayHoldHome ??= /~|HOME\b|[\\/](?:Users|home|root)\b/i.test(cmd) || cmd.includes(homedir()));
    const values = allWords.flatMap((unitWords) => {
        const words = unitWords.filter((word, at, all) => (
            !(code && word.includes(code)) && !(/\s/.test(word) && /^(?:-\w*[ce]|--call|--command|--eval|exec)$/.test(all[at - 1] ?? ''))
        ));
        const form = posix ? /^[({]*[A-Za-z_]\w*(?:\[[^\]]*\]\+?=\(?|\+=\(?|=\()([^]*)$/ : /^[({]*[A-Za-z_]\w*(?:\[[^\]]*\])?\+?=\(?([^]*)$/;
        const set = words.map((word) => form.exec(word.replace(/(?<![)}])[)}]+$/, ''))?.[1]).filter(Boolean);
        const byName = [...(posix ? namedValues(words) : [])];
        const named = byName.flatMap(([name, value]) => [
            ...(judgedWhereUsed(name, value) ? [] : writtenWhereUsed(name) ? [value] : cut([value], name)), ...held(value, name),
        ]);
        const elements = (posix && arrayElements(words)?.[1]) || [];
        const given = words[0] === 'set' ? [...set, ...elements, ...words] : [...set, ...elements];
        const handed = functions.has(words[0]) ? words.slice(1) : [];
        const hands = mayHoldHome && (NAME_PRINTERS.has(shellExecutable(words[0])) || words.some((word) => /^-\w*c$/.test(word)));
        for (const value of mayHoldHome ? [...given, ...handed, ...(hands ? words : []),
            ...byName.filter(([name]) => !writtenWhereUsed(name)).map(([, value]) => value)] : []) homes.add(homePlace(value));
        if (posix) {
            carried.push(...given, ...(printfVariable(words) === null ? [] : words.slice(2)),
                ...byName.filter(([name]) => valueOf(name) === null).map(([, value]) => value));
        }
        return [...cut(given), ...[...given, ...handed].flatMap((value) => held(value)), ...named];
    });
    const taken = (read.taken ??= (posix ? texts : []).map((text) => takeHereStrings(text, memo))
        .filter(({ rest }) => /^(?:read|mapfile|readarray)$/.test(behindOpeners(shellWords(rest, Infinity, { memo })).find((word) => !isAssignment(word))))
        .flatMap((given) => given.texts.flatMap((text) => text.split('\n'))));
    carried.push(...taken);
    read.given ??= [
        ...cut(taken), ...taken.flatMap((value) => held(value)),
        ...(posix ? substitutions.map(({ inner }) => takeHereStrings(readableLine(inner ?? '', posix, undefined, '', ctx), memo)) : [])
            .flatMap((given) => given.texts.flatMap((text) => text.split('\n'))),
    ];
    values.push(...read.given);
    for (const value of mayHoldHome ? taken : []) for (const word of wordsOf(value, ctx)) homes.add(homePlace(word));
    homes.delete(null);
    read.goesUp ??= cmd.includes('/..') && cmd.split(/[\s;&|]+/).some((word) => /^[^$`]*[$`].*\/\.\.(?![\w.-])/.test(word));
    const paths = outside?.paths || values.some((value) => namesGitInternals(value, true, ctx) || (read.goesUp && belowGit(value, ctx)));
    return {
        paths,
        homes,
        hooks: paths || outside?.hooks || commandMayTouchHooks(['', ...values], '', '', true, ctx),
        state: outside?.state || values.some((value) => namesAimhoomanState(value, ctx)),
        namesHooksPath: outside?.namesHooksPath || /\bhookspath\b/i.test(cmd),
        carriesHooks: outside?.carriesHooks || commandMayTouchHooks(['', ...carried], '', '', true, ctx),
        carriesAimhooman: outside?.carriesAimhooman || (/aimhooman/i.test(cmd) && carried.some((value) => wordsOf(value, ctx).some(namesAimhooman))),
        carriesBlank: outside?.carriesBlank || carried.some((value) => /\s/.test(value)) || separatorsGiven(cmd) !== '' || /\bprintf\b[^;&|\n]*\s-v/.test(cmd),
        carriesLoosening: outside?.carriesLoosening || (/aimhooman/i.test(cmd) && carried.some((value) => wordsOf(value, ctx).some((word) => LOOSENING_WORD.test(word)))),
        workTree: outside?.workTree || /(?<![\w$])GIT_WORK_TREE=[^\s;&|]*\.git(?![\w.-])/i.test(cmd),
        valueOf,
    };
}

export function valuesWrittenIn(line, left = (value) => value) {
    const { text, over } = valuesWritten(line, (value, rewritten) => (rewritten ? left(value) : value));
    return over ? null : text;
}

const MAX_WRITTEN_GROWTH = 64 * 1024;
const GIVEN_TO_A_NAME = /(?:^|[\s;&|(){}])[A-Za-z_]\w*\+?=[^\s;&|()<>"']*$/;
const HOME_GIVEN = /((?:^|[\s;&|(){}'"])[A-Za-z_]\w*\+?="?)\$(?:HOME(?!\w)|\{HOME\})(?=[/"'\s;&|()]|$)/g;
const WRITTEN_EXPANSION = /("?)\$(?:([=~^]*)([A-Za-z_]\w*)(?!\w|:[A-Za-z]|\[)|\{(\([^(){}]*\))?([=~^]*)([A-Za-z_]\w*)((?:[^\w{}"][^{}"]*)?)\})("?)/g;

export function valuesWritten(line, as = (value) => value) {
    const names = new Set();
    const inexact = new Set();
    if (!line.includes('$') || !line.includes('=')) return { text: line, names, inexact, over: false };
    const room = line.length + MAX_WRITTEN_GROWTH;
    let text = line.replace(HOME_GIVEN, '$1~');
    let grown = 0;
    for (let round = 0; round < 4 && grown <= room; round += 1) {
        const set = namesSetIn(text);
        const next = text.replace(WRITTEN_EXPANSION, (all, open, bareFlags, bare, flag, bracedFlags, braced, operation, close, at) => {
            const name = bare ?? braced;
            const value = set.get(name);
            if (typeof value !== 'string' || grown > room) return all;
            const cuts = (bareFlags ?? bracedFlags).includes('=') || /[szf0=]/.test(flag ?? '');
            if (flag || operation || (cuts && Boolean(open) !== Boolean(close))) inexact.add(name);
            else names.add(name);
            const shown = as(value, Boolean(flag || operation));
            const whole = Boolean(open) === Boolean(close) && (/\s/.test(value) || shown !== value)
                && GIVEN_TO_A_NAME.test(text.slice(Math.max(0, at - 256), at));
            const written = whole ? `"${value}"` : cuts && open && close ? shown : `${open}${shown}${close}`;
            grown += written.length - all.length;
            return written;
        });
        if (next === text) break;
        text = next;
    }
    return { text: names.size || inexact.size ? text : line, names, inexact, over: grown > room };
}

const IFS_GIVEN = /(?<![\w$])IFS=((?:[^\s;&|()<>'"`$\\]|'[^']*'|"[^"`]*"|\$'(?:[^'\\]|\\.)*'|\$\{?\w+\}?|\\.)*)/gs;
const GIVEN_TO_ONE_COMMAND = /[^\S\n]+(?![A-Za-z_]\w*\+?=)[^\s;&|()<>#]/y;

export function separatorsGiven(line) {
    if (!line.includes('IFS=')) return '';
    const given = unique([line, line.replaceAll("'\\''", "'")]).map(separatorsIn).filter((one) => one !== null);
    return given.length ? given.join('') : null;
}

function separatorsIn(line) {
    let given = '';
    let copies = null;
    for (const found of line.matchAll(IFS_GIVEN)) {
        GIVEN_TO_ONE_COMMAND.lastIndex = found.index + found[0].length;
        if (GIVEN_TO_ONE_COMMAND.test(line)) continue;
        if (/^(?:'[ \t]*'|"[ \t]*"|\$'(?:\\[nt]|[ \t])*')*$/.test(found[1])) continue;
        const copied = /^"?\$\{?(\w+)\}?"?$/.exec(found[1])?.[1];
        if (copied && (copies ??= ifsCopies(line)).has(copied)) continue;
        const value = found[1]
            .replace(/\$'((?:[^'\\]|\\.)*)'/gs, (all, body) => body.replace(/\\(.)/gs, (escape, char) => ({ n: '\n', t: '\t' }[char] ?? char)))
            .replace(/\$\{?IFS\}?/g, ' ')
            .replace(/\\(.)/gs, '$1')
            .replace(/["']/g, '');
        if (/[$`]/.test(value)) return null;
        given += value.replace(/\s/g, '');
    }
    return given;
}

const ASSIGNED_VALUE = String.raw`(?:[^\s;&|()<>'"\`$\\]|'[^'\n]*'|"[^"$\`\\\n]*")*`;
const ASSIGNMENT_UNIT = new RegExp(String.raw`\s*(?:export[^\S\n]+)?([A-Za-z_]\w*=${ASSIGNED_VALUE}(?:[^\S\n]+[A-Za-z_]\w*=${ASSIGNED_VALUE})*)[^\S\n]*(?:;|\n|&&)`, 'y');
const ASSIGNED_NAME = new RegExp(String.raw`([A-Za-z_]\w*)=${ASSIGNED_VALUE}`, 'g');
const NAME_SETTERS = /\b(?:declare|export|getopts|let|local|mapfile|printf|read|readarray|readonly|typeset|unset)\b/;

function setsAnyName(line) {
    for (const piece of line.split(/[;&|\n]/)) {
        const at = piece.search(NAME_SETTERS);
        if (at < 0) continue;
        const rest = piece.slice(at).split(/[<>]/, 1)[0];
        if (rest.startsWith('printf') ? /\s-v[^\S\n]*["']?[$`]/.test(rest) : /\s["']?[$`]|^(?:declare|local|typeset)\b.*\s-[A-Za-z]*n/.test(rest)) return true;
    }
    return false;
}

export function namesSetFirst(line, among) {
    const names = new Set();
    ASSIGNMENT_UNIT.lastIndex = 0;
    for (let unit = ASSIGNMENT_UNIT.exec(line); unit; unit = ASSIGNMENT_UNIT.exec(line)) {
        for (const [, name] of unit[1].matchAll(ASSIGNED_NAME)) if (among.has(name)) names.add(name);
    }
    if (!names.size) return names;
    if (setsAnyName(line)) return new Set();
    for (const name of names) {
        const spelled = new RegExp(String.raw`(?<![\w$-]|\$\{[#!=~^]*|\$[=~^]+)${name}(?!\w)|-v${name}(?!\w)`, 'g');
        if ([...line.matchAll(spelled)].length > 1) names.delete(name);
    }
    return names;
}

function namesSetIn(text) {
    const names = new Map();
    const line = text.replaceAll("'\\''", "'");
    const given = [...line.matchAll(VALUE_GIVEN)];
    for (let at = 0; at < given.length; at += 1) {
        const inner = given[at][2].slice(1);
        if (/^\$?[(`]/.test(given[at][2]) && inner.includes('=')) given.push(...inner.matchAll(VALUE_GIVEN));
    }
    for (const [, name, shownValue] of given) {
        const raw = /^(?:[^\s"'$`\\*?[\]{};&|()<>#]|\\ )+$/.test(shownValue) ? `"${shownValue.replaceAll('\\ ', ' ')}"` : shownValue;
        const pieces = /^(?:[^\s"'$`\\]|'[^']*'|"[^"$`\\]*")+$/.test(raw) ? raw.replace(/'([^']*)'|"([^"]*)"/g, (all, single, double) => single ?? double) : raw;
        const value = pieces === raw ? raw.replace(/^\$?(["'])([^"'$`\\*?[\]{}]*)\1$/, '$2') : pieces;
        const shown = /^[^"'$`\\*?[\]{}]*$/.test(value) ? value : (namesAimhooman(value.replace(/["']/g, '')) ? 'aimhooman' : null);
        names.set(name, shown !== null && (!names.has(name) || names.get(name) === shown) ? shown : null);
    }
    for (const [, assigned, viaOption, element, array] of line.matchAll(
        /\$\{([A-Za-z_][A-Za-z0-9_]*):{0,2}=|-v[^\S\n]*["']?([A-Za-z_][A-Za-z0-9_]*)|(?<![\w$])([A-Za-z_][A-Za-z0-9_]*)(?:\[|\+?=\()|\bset[^\S\n]+-A[^\S\n]+([A-Za-z_][A-Za-z0-9_]*)/g,
    )) {
        names.set(assigned ?? viaOption ?? element ?? array, null);
    }
    for (const [, words] of line.matchAll(/\b(?:for|getopts|mapfile|read|readarray|select|unset)\b([^;&|\n]*)/g)) {
        for (const [name] of words.matchAll(/(?<![\w${])[A-Za-z_][A-Za-z0-9_]*/g)) names.set(name, null);
    }
    return names;
}

const QUOTED_WHOLE = String.raw`\$?(?:"[^"'$\`\\*?[\]{}\n;&|()<>#]*"|'[^"'$\`\\*?[\]{}\n;&|()<>#]*')(?![^\s;&|()<>])`;
const VALUE_GIVEN = new RegExp(String.raw`(?:^|[\s;&|(){}'"])([A-Za-z_][A-Za-z0-9_]*)\+?=(${QUOTED_WHOLE}|(?:\$\([^()\`\n]{0,200}\)|\`[^\`\n]{0,200}\`|\\ |[^\s;&|()<>])*)`, 'g');

export function ifsCopies(text) {
    const copy = /(?<![\w$])([A-Za-z_]\w*)=("?)\$(?:IFS|\{IFS\})\2(?![^\s;&|()<>])/g;
    const others = namesSetIn(text.replace(copy, ''));
    return new Set([...text.matchAll(copy)].map(([, name]) => name).filter((name) => !others.has(name)));
}

export function printfVariable(tokens) {
    if (shellExecutable(tokens[0]) !== 'printf') return null;
    if (tokens[1] === '-v') return tokens[2] ?? '';
    return tokens[1]?.startsWith('-v') ? tokens[1].slice(2) : null;
}

export function namedWords(tokens, assigned) {
    return tokens.flatMap((token) => {
        const name = /^\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?$/.exec(token)?.[1];
        const value = name && assigned().valueOf(name)?.trim();
        if (value) return value.split(/\s+/);
        return leavesAimhooman(token, assigned) ? ['aimhooman'] : [token];
    });
}

export function leavesAimhooman(word, assigned) {
    if (!word.includes('${')) return false;
    const last = word.replace(/\$\{[^{}]*\}/g, (all) => all.replaceAll('/', '\0')).split('/').at(-1);
    return [...last.matchAll(REWRITTEN_NAME)].some((found) => /aimhooman/i.test(assigned().valueOf(found[1] ?? found[2] ?? found[3]) ?? ''));
}

function spellFinds(text, cwd, ctx, depth = 0) {
    const finds = ctx?.spelledFinds;
    if (depth > 8 || !/(?<![\w.-])g?find(?![\w.-])/.test(text) || finds?.has(`${cwd}\0${text}`)) return text;
    let spelled = '';
    let from = 0;
    for (const { start, end, inner } of substitutionSpans(text, true, ctx?.memo)) {
        const open = text[start] === '`' ? 1 : 2;
        if (inner === null || text.slice(start + open, end - 1) !== inner) continue;
        const found = shellUnits(inner, { escape: true, memo: ctx?.memo }).flatMap((unit) => {
            const words = shellWords(unit.text, Infinity, { escape: true, memo: ctx?.memo });
            const at = words.findIndex((word) => !isAssignment(word) && !/^(?:command|env|exec|nice|nohup|sudo|time)$/.test(word));
            return at >= 0 && isFind(words[at]) ? findInGit(words.slice(at), cwd, ctx).prints.filter((file) => !file.state) : [];
        });
        const tail = found.length && !text.startsWith('/.git/', end) ? `${found[0].home ? '' : '/.git'}${found[0].below || '/'}` : '';
        spelled += `${text.slice(from, start + open)}${spellFinds(inner, cwd, ctx, depth + 1)}${text[end - 1]}${tail}`;
        from = end;
    }
    spelled += text.slice(from);
    if (finds) {
        if (finds.size >= 256) finds.clear();
        finds.add(`${cwd}\0${spelled}`);
    }
    return spelled;
}

function joinNonPosixContinuations(text) {
    if (!text.includes('\n') || (!text.includes('`') && !text.includes('^'))) return text;
    let out = '';
    let quote = '';
    for (let i = 0; i < text.length; i += 1) {
        const c = text[i];
        if (quote === "'") {
            out += c;
            if (c === "'") quote = '';
            continue;
        }
        if (c === '`') {
            if (text[i + 1] === '`') {
                out += '``';
                i += 1;
                continue;
            }
            let j = i + 1;
            while (text[j] === ' ' || text[j] === '\t') j += 1;
            if (text[j] === '\r' && text[j + 1] === '\n') {
                i = j + 1;
                continue;
            }
            if (text[j] === '\n') {
                i = j;
                continue;
            }
        } else if (!quote && c === '^') {
            if (text[i + 1] === '^') {
                out += '^^';
                i += 1;
                continue;
            }
            if (text[i + 1] === '\r' && text[i + 2] === '\n') {
                i += 2;
                continue;
            }
            if (text[i + 1] === '\n') {
                i += 1;
                continue;
            }
        }
        if (!quote && (c === "'" || c === '"')) quote = c;
        else if (quote === '"' && c === '"') quote = '';
        out += c;
    }
    return out;
}

export function readableLine(command, posix, spelled, cwd = '', ctx = null) {
    command = command.replace(CHDIR, '$1cd -L');
    if (!posix) {
        return normalizeAnsiCQuotes(joinNonPosixContinuations(command), ctx?.memo)
            .replace(/\)\s*do\s+/gi, '); ');
    }
    const defaulted = [];
    const memo = ctx?.memo;
    const line = separateGroups(
        maskPlainArithmetic(
            maskPatterns(
                spellGitDirectory(
                    spellFinds(normalizeShellLine(command, memo), cwd, ctx),
                    defaulted,
                    ctx,
                ),
            ),
            memo,
        ),
        [],
        memo,
    );
    return spellGitNames(line, defaulted, spelled, ctx);
}

// The units of a line as parseGit cuts them.
export function lineUnits(command, posix = true) {
    const ctx = createParseContext(command, '');
    const text = readableLine(command, posix, undefined, '', ctx);
    return commandUnits(maskHazardousSubstitutions(text, substitutionSpans(text, posix, ctx.memo), posix), posix, ctx.memo);
}

// The text each substitution of a line runs, outermost only, $( ) and backticks as
// well as <( ) and >( ): a writer inside one is a command of the line.
export function substitutionBodies(command, posix = true) {
    const ctx = createParseContext(command, '');
    const text = readableLine(command, posix, undefined, '', ctx);
    return substitutionSpans(text, posix, ctx.memo)
        .filter((span) => span.inner !== null)
        .map((span) => span.inner);
}
