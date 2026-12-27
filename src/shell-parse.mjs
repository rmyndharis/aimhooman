// shell-parse implements the static shell-command analysis behind the
// PreToolUse guard: a non-executing tokenizer, cd/pushd/directory-stack
// tracking, and classification of Git invocations (commits, staged paths,
// ref mutations, hook bypasses, read-only pipelines). Nothing here touches a
// repository, policy, or output; an unknown Git subcommand is looked up on PATH
// and among the commands of the installed Git, and a cd that may fail looks for its directory.
import { homedir } from 'node:os';
import { basename, dirname, isAbsolute, posix as posixPath, resolve } from 'node:path';
import { MANAGED_HOOKS, pathCommandReachable } from './githooks.mjs';
import { gitShips, isDirectory } from './gitx.mjs';
import { globToRegExp } from './rules.mjs';

// Each nested payload (sh -c, rebase --exec, a command-valued variable) is
// parsed again. Real commands nest a few levels; past this many the line is
// refused rather than read, before deep nesting exhausts the stack.
const MAX_PARSE_DEPTH = 16;
let parseDepth = 0;
// The text echo, printf and tee write into files, shared by every parse of one
// line: a script written in the line is run by a unit, a substitution, a nested
// shell or a wrapper that parses on its own.
let writtenInLine = null;

// What the line being read gives its variables (valuesOn). Code in $( ), sh -c or a trap is read
// with what the line around it gives, too.
let valuesAround = null;

// The paths that spellGitNames wrote behind a name, in that line and the lines around it.
let spelledAround = null;

// The names whose value the second reading of the whole line writes out, and those of them that
// the line being read sets before anything else in it runs. What such a name expands to is
// judged in that reading, and is no unknown text in the reading of the line as it is written.
let writtenInSecond = new Set();
let writtenOut = new Set();

// The whole line being read and the directory it starts in, the values it shows for each name it
// was asked about (valuesShown), and the texts spellFinds went through for it.
let outerLine = '';
let outerCwd = '';
let shownInLine = new Map();
const SPELLED_FINDS = new Set();
// What that line is cut at where it expands a value outside quotes, and the second reading of
// it: the names it writes out and its text.
let cutOfLine = null;
let cutOnLine = null;
let writtenAway = null;

// parseGit inspects a shell command line for staged-path, commit, policy-transition,
// and branch/reference operations that need an agent-side guard decision. environment names
// the risky variables set around the command that runs it.
export function parseGit(cmd, initialCwd = process.cwd(), { posix = true, environment = [] } = {}) {
    const outermost = writtenInLine === null;
    if (outermost) {
        writtenInLine = new Map();
        outerLine = String(cmd ?? '');
        outerCwd = String(initialCwd ?? '');
        shownInLine = new Map();
        SPELLED_FINDS.clear();
        cutOfLine = null;
        cutOnLine = null;
        writtenAway = null;
    }
    try {
        const parsed = parseGitNested(cmd, initialCwd, posix, environment);
        // A script's text is known once the whole line has been read, whatever
        // came first: the file, or the unit that writes it.
        if (outermost && writtenInLine.size) {
            for (const [index, candidate] of parsed.commands.entries()) {
                if (candidate.verb === 'script') {
                    parsed.commands[index] = {
                        ...candidate,
                        inline: [...(candidate.inline ?? []), ...inlineScriptTexts(candidate, writtenInLine, candidate.cwd)],
                    };
                }
            }
        }
        return { ...parsed, initialCwd };
    } finally {
        if (outermost) {
            writtenInLine = null;
            outerLine = '';
            outerCwd = '';
            shownInLine = new Map();
            SPELLED_FINDS.clear();
            cutOfLine = null;
            cutOnLine = null;
            writtenAway = null;
        }
    }
}

// The words a value is where it expands outside quotes: cut at blanks, and at the characters
// the line being read gives IFS.
function wordsOf(value) {
    cutOfLine ??= new RegExp(`[\\s${(separatorsGiven(outerLine) ?? '').replace(/[\\\]^-]/g, '\\$&')}]+`);
    return String(value ?? '').split(cutOfLine).filter(Boolean);
}

// Where the line being read expands a value that is then cut into words: outside quotes, in a
// longer word in double quotes that a shell may be handed (sh -c "rm -rf $1"), or as a
// here-string. "$NAME" as a whole word stays one word, with a default in it too, and one that
// trims its value ("${NAME#x }") can leave a word of it. all tells of a line that reaches a name
// through another (${!X}, eval, a nameref) or expands one in a form that is read for no name
// (zsh's ${=NAME}, $=NAME and ${${NAME}%x}): every value is cut and trimmed then. any tells of an
// expansion of anything, and names holds the names expanded so. trimmed holds the names an
// expansion trims or rewrites, and trims tells of one that does so to a positional parameter:
// that one can hold any value the line hands on (f "$G", set -- "$G"), and so can one that is cut,
// which positional tells of.
const KEPT_WHOLE = /^\$(?:\w+|[@*]|\{(?:\w+|[@*])(?::?[-=?+][^{}]*)?\})$/;

// Whether the rest of a word, from a place in it to its end on one side, holds no blank. Past a
// few hundred characters it is not looked at further and counts as holding one.
function wordHasNoBlank(line, marks, from, step) {
    for (let at = from, seen = 0; at >= 0 && at < line.length; at += step, seen += 1) {
        if (!marks[at] && /[\s;&|(){}<>]/.test(line[at])) return true;
        if (seen > 256 || /\s/.test(line[at])) return false;
    }
    return true;
}

function cutWhere() {
    if (cutOnLine) return cutOnLine;
    const line = outerLine;
    const marks = quoting(line);
    cutOnLine = {
        // An IFS that is not on the line can cut a value anywhere.
        all: /\$\{!|\beval\b|\b(?:declare|local|typeset)\b[^;&|\n]*\s-\w*n/.test(line) || separatorsGiven(line) === null,
        any: false, names: new Set(), trimmed: new Set(), trims: false, positional: false,
    };
    // The next } at or behind the place read, the end of the line once there is none: looked for
    // again only when the place has passed it.
    let close = -1;
    for (const found of line.matchAll(/\$(?:([A-Za-z_]\w*)|\{[#!]?([A-Za-z_]\w*)|(\{[#!]?[@*0-9]|[@*0-9])|\{|[=~^]+[\w@*])/g)) {
        const from = found.index;
        const name = found[1] ?? found[2];
        if (!name && !found[3]) cutOnLine.all = true;
        // In braces the expansion goes on to the first } behind it, and one that holds another is not kept whole.
        const braced = line[from + 1] === '{';
        if (braced && close < from) {
            close = line.indexOf('}', from);
            if (close < 0) close = line.length;
        }
        const to = braced ? Math.min(close + 1, line.length) : from + found[0].length;
        // zsh reads a modifier or a subscript behind the bare name: $G:r, $G[1].
        const kept = KEPT_WHOLE.test(line.slice(from, to)) && !(!braced && /^(?::[A-Za-z]|\[)/.test(line.slice(to, to + 2)));
        if (!kept && name) cutOnLine.trimmed.add(name);
        else if (!kept) cutOnLine.trims = true;
        // The quote in front opens the word and the one behind closes it: ""$1"" is bare. A word
        // with a blank in it beside them is a line a shell may be handed, which cuts the value
        // there: 'rm -rf '"$1".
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

// Where a text expands something: a $ at the end of a pattern, as in "zsh$", expands nothing.
const EXPANDS = /\$[\w{(@*#?!$=~^-]|`/;

// A group glued behind a part of a word, or in front of one: x(a|b), (a|b)x. A $( ), an array and
// a subshell are none.
const GLOB_GROUP = /(?:(?<=[\w./\]~-])[@+!?*]?|[@+!?*])\([^()\s;&<>`$'"]+\)|(?<![\w$=<>()])\([^()\s;&<>`$'"]+\)(?=[\w./*?[~-])/g;

// Whether the text being read has its groups read as globs already, as code inside it then has.
let groupsAreGlobs = false;

// What a group is read for: the names of the hooks, the config and aimhooman's own, and the words
// that skip or loosen them.
const GROUPED_NAMES = [
    ...MANAGED_HOOKS, '.git', 'git', 'hooks', 'modules', 'worktrees', 'config', 'config.worktree', '.gitconfig', 'gitconfig', '.config',
    '.aimhooman', 'aimhooman', '.aimhooman.json', 'core.hookspath', '-n', '--no-ver', '--no-veri', '--no-verif', '--no-verify',
    'allow', 'deny', 'init', 'override', 'policy-review', 'review', 'uninstall',
];

// A bare text with each such group as the * it can be, or the text itself where none of them can
// make one of those names: open(p) in the Python a heredoc holds is worth no second reading.
function withGroupsAsGlobs(text) {
    if (!text.includes('(')) return text;
    const marks = quoting(text);
    let globbed = '';
    let from = 0;
    const stars = [];
    for (const { 0: group, index } of text.matchAll(GLOB_GROUP)) {
        if (marks[index]) continue;
        globbed += text.slice(from, index);
        from = index + group.length;
        const open = group.indexOf('(');
        // A D among the qualifiers behind a zsh pattern lets it match a name with a dot: *(D) is
        // .* too, and **/hooks(D) looks into .git.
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
        // The part of a path or a word around it. No name is as long as what is looked at on each side.
        const before = /[^\s/;&|<>(),=:]*$/.exec(globbed.slice(Math.max(0, at - 64), at))[0];
        const behind = /^[^\s/;&|<>(),=:]*/.exec(globbed.slice(at, at + 64))[0];
        const part = `${before}${behind}`.replace(/["'\\{}]/g, '').toLowerCase();
        if (asked.has(part)) return false;
        asked.add(part);
        const start = /^[^*?[$`]*/.exec(part)[0];
        return before.length === 64 || behind.length === 64 || GROUPED_NAMES.some((name) => name.startsWith(start) && matchesName(part, name));
    }) ? globbed : text;
}

// Whether the shell expands anything in a text: a $ in '...' or behind a backslash is a character.
function expandsOutsideQuotes(text) {
    if (!EXPANDS.test(text)) return false;
    const marks = quoting(text);
    return [...text.matchAll(/[$`]/g)].some(({ index }) => marks[index] !== SINGLE && marks[index] !== ESCAPED && EXPANDS.test(text.slice(index, index + 2)));
}

// A character spelled by its number: \x2e, \u002e, \056.
const ESCAPED_CHARACTER = /\\(?:x([0-9A-Fa-f]{1,2})|u([0-9A-Fa-f]{4})|([0-3]?[0-7]{1,2}))/g;

// The hooks, the config or aimhooman's state below a .git, spelled anywhere in a value: x.git/hooks
// is the hooks of a bare repository as it stands, and .git/hooks once an expansion trims the x. So
// it is with the global ones: ~/.gitconfig.bak and ${f%.bak}.
const HELD_PATH = /\.git\/(h(?!ead)|config|aimhooman)|\.gitconfig|\.config\/git\/config|\.aimhooman\/hooks/i;
function heldPath(value) {
    const found = HELD_PATH.exec(value);
    const child = found?.[1]?.toLowerCase();
    return child ? `.git/${child === 'h' ? 'hooks' : child}` : found?.[0];
}

function parseGitNested(cmd, initialCwd, posix, environment) {
    if (parseDepth >= MAX_PARSE_DEPTH) {
        return {
            commit: false,
            noVerify: false,
            bypassHooks: false,
            uncertainShell: true,
            opaqueCommitHiding: true,
            opaqueSink: true,
            classification: 'uncertain',
            environmentRisk: [],
            prefixRisk: true,
            prefixHooksRisk: true,
            unreadable: true,
            addPaths: [],
            gitCwds: [],
            commands: [unreadableCommand(initialCwd)],
        };
    }
    const outside = [valuesAround, spelledAround, writtenInSecond, writtenOut];
    parseDepth += 1;
    try {
        return parseGitLine(posix && groupsAreGlobs ? withGroupsAsGlobs(String(cmd ?? '')) : cmd, initialCwd, posix, environment);
    } finally {
        parseDepth -= 1;
        [valuesAround, spelledAround, writtenInSecond, writtenOut] = outside;
    }
}

// A command the parser cannot read, refused wherever it appears.
function unreadableCommand(cwd) {
    return {
        verb: 'unknown',
        subcommand: '',
        args: [],
        cwd,
        environmentRisk: [],
        prefixRisk: true,
        policyTransitionRisk: true,
        targetUncertain: true,
        classification: 'unknown',
        unreadable: true,
    };
}

// eval, source or . where a command starts runs text the parser never sees.
// A newline starts a command too, so the blanks after a separator never need
// to cross one; letting them do so made a run of blank lines quadratic.
const SOURCED_COMMAND = /(?:^|[\n;&|(])[^\S\n]*(?:eval|source|\.)\s/;

// name () { and function name {, the two ways a shell defines a function. A
// word before {, as in echo {} > f.json, is an ordinary command.
// A function's name in front of its body, after what opens a group: f() { ls; }, my-f () (ls),
// (function f { ls; }). In zsh the name can be left out, and the function runs at once.
const FUNCTION_NAME = /((?:[\s({]|(?:!|do|else|then|time)(?=\s)|(?:case\s+[^\s()]+\s+(?:in|\{)\s+)?[^\s(){};&|<>"'$`=]+\)(?=\s))*)(?:function(?=[\s({])(?:\s+[^\s(){};&|<>"'$`=]+)*(?:\s*\(\s*\))?|[^\s(){};&|<>"'$`=]+\s*\(\s*\))\s*/gy;
// NAME=value words where a word begins, and the command word after them on the line, if any.
const ASSIGNMENTS_BEFORE = /(?<![^\s;&|(){}])((?:[A-Za-z_]\w*=[^\s;&|()`]*[^\S\n]*)+)([^\s;&|()`]+)?/g;
const SHELL_FUNCTION = /(?:^|[;&\n(){!]|(?<![\w-])(?:then|do|else|time)\s)[^\S\n]*(?:function\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s*\(\s*\))?|([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*\))\s*\{/;

// A payload the parser cannot read in full: substitution, a subshell, brace
// group or function, control flow, an input redirect, a background job, a
// pipe into anything but a read-only command, or a sourced file. Output
// redirects are read like any other word, and a nested sh -c is judged by its
// own parse.
function payloadUnreadable(text) {
    return SOURCED_COMMAND.test(text) || hasUncertainShellSyntax(text, { payload: true });
}

// $'...' reads backslash escapes, so \' does not end it, while every scanner
// in this module ends a single quote at the next '. Rewriting each $'...' as
// a "..." with the same boundaries keeps a command after $'\'' in sight, and
// core.hooks$'\x50'ath reads as the core.hooksPath the shell passes on. One
// that keeps an escape this cannot spell becomes $"...", and the $ keeps the
// word dynamic, as it does for an unterminated $'.
// The character an ANSI-C escape at text[at] (after the backslash) spells, as in
// $'\x67it', or null for a control character other than a tab or a line break.
function ansiCCode(text, at) {
    const plain = { n: '\n', t: '\t', "'": "'", '"': '"', '?': '?', '\\': '\\' }[text[at]];
    if (plain) return { char: plain, length: 1 };
    const forms = { x: [16, 2], u: [16, 4], U: [16, 8] };
    const [base, max, skip] = forms[text[at]] ? [...forms[text[at]], 1] : /[0-7]/.test(text[at]) ? [8, 3, 0] : [];
    if (!base) return null;
    const digits = text.slice(at + skip, at + skip + max).match(base === 16 ? /^[0-9a-fA-F]+/ : /^[0-7]+/)?.[0];
    if (!digits) return null;
    const code = parseInt(digits, base);
    return (code >= 0x20 && code < 0x7f) || code === 9 || code === 10
        ? { char: String.fromCharCode(code), length: skip + digits.length }
        : null;
}

// A backslash-newline is gone before the shell reads a word, so $\<newline>( is $( and
// $(\<newline>( is $((. Only these openers are joined here: the other ones go with the
// comments, and joining every one would move where a heredoc body ends.
function joinOpenerContinuations(text) {
    return text.includes('\\\n')
        ? text.replace(/\$(?:\\\n)+(?=[({])|([(<>])(?:\\\n)+(?=\()/g, (match, opener) => opener ?? '$')
        : text;
}

export function normalizeAnsiCQuotes(command) {
    const text = String(command ?? '');
    if (!text.includes("$'")) return text;
    const context = arithmeticReader(text, contextEnd);
    let out = '';
    for (let i = 0; i < text.length; i += 1) {
        const char = text[i];
        const ansiC = char === '$' && text[i + 1] === "'";
        // What ${ } and $(( )) hold is read with the line around them.
        const passed = ansiC || /^\$(?:\{|\(\()/.test(text.slice(i, i + 3)) ? null : context(i);
        if (passed !== null && passed >= 0) {
            out += text.slice(i, passed + 1);
            i = passed;
            continue;
        }
        if (passed !== null && (char === "'" || char === '"')) return out + text.slice(i);
        if (ansiC) {
            let body = '';
            let kept = false;
            let end = i + 2;
            for (; end < text.length && text[end] !== "'"; end += 1) {
                if (text[end] === '\\' && end + 1 < text.length) {
                    const decoded = ansiCCode(text, ++end);
                    if (decoded) {
                        body += decoded.char;
                        end += decoded.length - 1;
                    } else {
                        body += `\\${text[end]}`;
                        kept = true;
                    }
                } else body += text[end];
            }
            if (end < text.length) {
                out += `${kept ? '$' : ''}"${body.replace(/[\\"$`]/g, '\\$&')}"`;
                i = end;
                continue;
            }
        }
        out += char;
    }
    return out;
}

// How quotes read each character of a text: BARE outside them, SINGLE or DOUBLE for a quote
// mark and what is between two of them, ESCAPED for a backslash and the character after it.
// A substitution inside "..." is text here. Every splitter below reads quotes through this.
const BARE = 0;
const SINGLE = 1;
const DOUBLE = 2;
const ESCAPED = 3;

function quoting(text, escape = true) {
    const last = quotingRead[Number(escape)];
    if (last && madeFor(last, text)) return last.marks;
    const marks = new Uint8Array(text.length);
    let quote = BARE;
    for (let i = 0; i < text.length; i += 1) {
        const char = text[i];
        if (escape && char === '\\' && quote !== SINGLE) {
            marks[i] = ESCAPED;
            i += 1;
            if (i < text.length) marks[i] = ESCAPED;
            continue;
        }
        const mark = char === "'" ? SINGLE : char === '"' ? DOUBLE : BARE;
        marks[i] = quote || mark;
        if (!quote) quote = mark;
        else if (mark === quote) quote = BARE;
    }
    quotingRead[Number(escape)] = { text, marks };
    return marks;
}

// The marks of the text last read, with escapes and without: the passes over a line each ask
// for them, and none writes into them.
const quotingRead = [null, null];

// Whether "..." holds a substitution that starts at text[at], whose marks are given.
function substitutesInQuotes(text, at, marks) {
    return marks[at] === DOUBLE && (text[at] === '`' || (text[at] === '$' && text[at + 1] === '('));
}

// Whether the | at text[at] belongs to >|, a redirect that overrides noclobber.
function isNoclobber(text, at, marks) {
    return text[at] === '|' && text[at - 1] === '>' && !marks[at - 1];
}

// Whether a word starts where a reader of a text stands, which is where a # begins a comment.
// The reader tells it each character it passes and each piece it steps over: a word goes on
// after "a b", a\ and $(ls), and ends at the ) of (ls).
function wordTracker() {
    const substitutions = [];
    let before = ' ';
    return {
        starts: () => /[\s;&|()<>]/.test(before),
        pass(char) {
            if (char === '(') substitutions.push(/[$<>]/.test(before));
            before = char === ')' && substitutions.pop() ? '$' : char;
        },
        stepOver() {
            before = '"';
        },
    };
}

// A # that starts a word begins a comment, which the shell ends at the newline,
// and whatever quotes it holds open nothing. The splitters in this module know
// quotes but no comments, so "# don't hurry" ahead of a command made them read the
// next line as inside a quote and never see the command on it. The comment is
// cut here, with the shell's quote and escape rules, before anything reads the
// line, and so is a backslash-newline, which is no blank and part of no word.
// $#, ${#x}, a#b and "x"#y hold a # that is not a comment.
export function stripShellComments(text) {
    if (!/#|\\\n/.test(text)) return text;
    let out = '';
    // A construct that never closes costs a read to the end of the text. The reads that fail
    // share a budget, and once it is spent a # is no longer taken for a comment: the rest of
    // the line is read as code, so more is read and never less.
    let budget = 8 * text.length + 256;
    const word = wordTracker();
    for (let i = 0; i < text.length; i += 1) {
        const char = text[i];
        if (char === '\\' && text[i + 1] === '\n') {
            i += 1;
            continue;
        }
        // ${x:- #}, ${(#)x} and an arithmetic body such as $((##A)) hold a # that is
        // not a comment (zsh reads ##A as a character code).
        let end = null;
        if (budget > 0 && char === '(' && text[i + 1] === '(' && (i === 0 || /[\s;&|(){]/.test(text[i - 1]))) {
            end = closingArithmetic(text, i + 2);
            // No arithmetic has a blank behind such a #. A shell without (( )), as dash is, reads two
            // subshells there and a comment in them.
            if (end >= 0 && /(?:^|[\s(])#\s/.test(text.slice(i + 2, end))) {
                budget -= end - i;
                end = null;
            }
        } else if (budget > 0) end = contextEnd(text, i);
        if (end !== null && end >= 0) {
            out += text.slice(i, end + 1);
            i = end;
            word.stepOver();
            continue;
        }
        if (end !== null) {
            if (char === "'" || char === '"') return out + text.slice(i);
            budget -= text.length - i;
        } else if (char === '#' && budget > 0 && word.starts()) {
            i = (text.indexOf('\n', i) + 1 || text.length + 1) - 2;
            continue;
        }
        out += char;
        word.pass(char);
    }
    return out;
}

// f() { ...; }; f runs the body with the arguments after the call, the way a
// credential helper written as a function runs. The body is read in its place.
// A brace in the body other than ${...}, or any argument after the call, leaves
// the text as it was. Scanned by hand: two optional blank runs in
// one regex backtrack quadratically on a long run of spaces.
const FUNCTION_HEAD = /^\s*(?:function[^\S\n]+([A-Za-z_][A-Za-z0-9_]*)(?:[^\S\n]*\(\))?|([A-Za-z_][A-Za-z0-9_]*)[^\S\n]*\([^\S\n]*\))[^\S\n]*\{/;

function calledFunctionBody(text) {
    const head = FUNCTION_HEAD.exec(text);
    if (!head) return text;
    let end = head[0].length;
    for (; end < text.length && text[end] !== '}'; end += 1) {
        if (text[end] === '{') return text;
        if (text[end] === '$' && text[end + 1] === '{') {
            const close = text.indexOf('}', end);
            if (close < 0 || text.slice(end + 2, close).includes('{')) return text;
            end = close;
        }
    }
    if (end >= text.length) return text;
    const call = /^\s*(?:;\s*)?([A-Za-z_][A-Za-z0-9_]*)/.exec(text.slice(end + 1));
    if (!call || call[1] !== (head[1] ?? head[2])) return text;
    // Arguments would reach the body as "$@", words this check never reads.
    const after = text.slice(end + 1 + call[0].length).trim();
    return after === '' || after === ';' ? text.slice(head[0].length, end) : text;
}

// The first setting in `git config --list -z` output whose command visibly
// runs Git to commit, move refs or skip the hooks, or null. Config already in
// files (an include, a hand edit) hands Git that command on a later call, even
// one that only reads, such as a pager under git log.
export function configuredGitRisk(listing, cwd) {
    for (const entry of String(listing).split('\0')) {
        const at = entry.indexOf('\n');
        if (at < 0) continue;
        const key = entry.slice(0, at);
        // A config hook runs before the managed hook of its event, and an
        // allowed ext transport runs its URL; neither shows the command.
        if (/^hook\..+\.command$/i.test(key)
            || (/^protocol\.(?:ext\.)?allow$/i.test(key) && !/^\s*never\s*$/i.test(entry.slice(at + 1)))) return key;
        for (const payload of configCommands(`${key}=${entry.slice(at + 1)}`)) {
            if (/\bhookspath\b/i.test(payload) || inOrder(payload, [/\bgit\b/, /--no-veri(?:fy?)?(?![\w-])/i])) return key;
            if (parseGit(payload, cwd).commands.some((candidate) => (
                !gitReadOnlyRefCommand(candidate.verb, candidate.args || [])
                && (EXPANDED_GIT_VERBS.has(candidate.verb)
                    || candidate.verb === 'aimhooman-hooks'
                    || candidate.verb === 'aimhooman-state'
                    || candidate.verb === 'aimhooman'
                    || candidate.bypassHooks
                    || candidate.hooksPathOverride)
            ))) return key;
        }
    }
    return null;
}

// The line as every check reads it: a heredoc in the place of a word, no comments and no
// backslash-newlines, and $'...' decoded.
export function normalizeShellLine(command) {
    return withShortForms(normalizeAnsiCQuotes(stripShellComments(withPrintedTexts(inlineHeredocs(joinOpenerContinuations(String(command ?? '')))))));
}

// Two short forms of bash, zsh and ksh written out: a |& b is a 2>&1 | b, and $(<file) prints the
// file as $(cat file) does.
const SHORT_FORM = /\|&(?![&>])|\$\(\s*<\s*(?=(?:[^\s()<>|;&"'`\\]|"[^"`\\]*"|'[^']*')+\s*\))/g;
function withShortForms(text) {
    if (!text.includes('|&') && !/\$\(\s*</.test(text)) return text;
    const marks = quoting(text);
    return text.replace(SHORT_FORM, (all, at) => {
        if (marks[at] === SINGLE || marks[at] === ESCAPED) return all;
        if (all !== '|&') return '$(cat ';
        return marks[at] || text[at - 1] === '|' ? all : ' 2>&1 |';
    });
}

// chdir where a command starts. It is cd in zsh and in cmd, and no command in bash, so what
// follows may run in either place: cd -L is read as going there without being sure of it.
const CHDIR = /((?:^|[;&|(){!\n]|\b(?:do|elif|else|if|then|time(?:[^\S\n]+-p)?|until|while)[^\S\n])[^\S\n]*)chdir(?=[\s;&|)]|$)/gi;

// That line with $((1 + 2)) as the number it is, and no operator where the shell reads none. In
// cmd a command follows the do of a for with nothing between them.
function readableLine(command, posix, spelled, cwd = '') {
    command = command.replace(CHDIR, '$1cd -L');
    if (!posix) return normalizeAnsiCQuotes(command).replace(/\)\s*do\s+/gi, '); ');
    // What ${NAME:=value} gives a name, which is no longer told from ${NAME:-value} below.
    const defaulted = [];
    const line = separateGroups(maskPlainArithmetic(maskPatterns(spellGitDirectory(spellFinds(normalizeShellLine(command), cwd), defaulted))));
    return spellGitNames(line, defaulted, spelled);
}

// The line with the place in .git that an expansion stands for spelled out behind it, where every
// check looks for one: ${GIT_DIR:-.git}/hooks and $GIT_DIR/hooks as $GIT_DIR/.git/hooks, and
// $(git rev-parse --git-dir) with /.git after it. The substitution stays, to be read.
function spellGitDirectory(text, defaulted) {
    let marks = null;
    return text
        .replace(/\$\{HOME\}(?=[/}])/g, '$HOME')
        .replace(/(?:\$\(|`)([^()`]*)[)`](?!\/\.git\/)/g, (all, code) => {
            const asked = /\brev-parse\s/.test(code) && /--(?:absolute-)?git-(?:(?:common-)?dir(?![\w=-])|path\s+["']?([\w./-]+))/.exec(code);
            return asked ? `${all}/.git/${asked[1] ?? ''}` : all;
        })
        .replace(/\$\{(\w+):?([-=+])(["']?)([^{}"']*)\3\}/g, (all, name, operator, quote, value, at, line) => {
            // A default is cut into words where it expands outside quotes, and the value it gives
            // the name where the line expands that so: one of the words can be the path.
            const whole = operator === '=' ? !(cutWhere().all || cutWhere().names.has(name)) : (marks ??= quoting(line))[at] === DOUBLE;
            const words = whole ? [value] : wordsOf(value);
            const path = words.find((word) => /(?:^|\/)\.git(?:\/|$)/i.test(word));
            const tail = path ? `/${path}` : words.map(gitTail).find(Boolean);
            // "${XDG_CONFIG_HOME:-$HOME/.config}/git/config" is the global config.
            const place = !tail && /^["']?\//.test(line.slice(at + all.length, at + all.length + 2)) && words.map(homePlace).find(Boolean);
            if (place) return place.replace('~', '$HOME');
            if (!tail) return all;
            if (operator === '=') defaulted.push([name, tail]);
            return `$${name}${tail}`;
        })
        .replace(/\$(?:GIT_(?:COMMON_)?DIR|\{GIT_(?:COMMON_)?DIR\})(?=["']?\/(?:hooks|config|aimhooman)\b)/g, '$&/.git');
}

// What the words of a command give a name by that name: NAME=value, and each value of for NAME in.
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

// The path of a value from its .git on, as it is spelled behind a name: /.git, /.git/hooks. One to
// the global config or to what init --global keeps is spelled from there: /.gitconfig, /.aimhooman/hooks.
function gitTail(value) {
    const below = belowGit(value);
    const tail = below ? ['/.git', ...below].join('/') : globalTail(value, true);
    return tail && /^[\w./*?-]*$/.test(tail) ? tail : null;
}
// The one of several that stands for them. Any that leads out of the .git harms where the command
// harms it. Two in the .git do not stand for each other: .git/refs is no .git/hooks.
const oneTail = (tails, several) => tails.find((tail) => !/^\/\.git(?:\/|$)/.test(tail)) ?? (tails.length > 1 ? several : tails[0]);
// Such a path where it is spelled already.
const SPELLED_TAIL = String.raw`["']?\/\.(?:git|gitconfig|aimhooman|config\/git)(?![\w.-])`;

// Where a line expands the name. zsh reads on after $NAME:h and $NAME[1], which are left alone.
const expansionOf = (name) => String.raw`\$(?:${name}(?!\w|:[A-Za-z]|\[)|\{${name}(?!\w)[^{}]*\})`;
// Where it expands any name, with the name and a quote that closes behind it.
const ANY_NAME = expansionOf(String.raw`([A-Za-z_]\w*)`);
const ANY_EXPANSION = new RegExp(`${ANY_NAME}["']?`, 'g');
// One that has no such path behind it yet.
const UNSPELLED_EXPANSION = new RegExp(`${ANY_NAME}(?!${SPELLED_TAIL})`, 'g');

// A word without the brackets that close behind it: the last one of (f ~/.gitconfig).
const withoutCloser = (word) => (word.includes('(') ? word : word.replace(/(?<=[^)])\)+$/, ''));

// Programs that print the names they are given, and the filters a list of names passes through.
const NAME_PRINTERS = new Set(['compgen', 'echo', 'fd', 'greadlink', 'grealpath', 'print', 'printf', 'readlink', 'realpath']);
const NAME_FILTERS = new Set(['awk', 'cat', 'cut', 'egrep', 'fgrep', 'gawk', 'grep', 'gsed', 'head', 'nl', 'paste', 'perl', 'rev', 'rg', 'sed', 'shuf', 'sort', 'tac', 'tail', 'tee', 'tr', 'uniq']);

// Each command of a text with the paths in a .git that a pipe feeds it (fed) and the ones it
// prints (out): the names given to ls -d, find, echo, realpath or grep -l, where a cd went for a
// pwd, and what a filter is fed. Any other program prints what it makes of them: wc a number.
function* gitPathFlow(text) {
    let fed = [];
    // The paths among the words a printed text is cut into by what reads it word by word: echo "x .git/hooks" | read a b.
    let fedWords = [];
    let place = [];
    let directory = '';
    for (const unit of shellUnits(text)) {
        const words = shellWords(unit.text);
        const from = openersBefore(words);
        const at = words.findIndex((word, index) => index >= from && !/^(?:[({]+|builtin|command)$/.test(word) && !isAssignment(word));
        const program = shellExecutable(words[at] ?? '');
        const args = at < 0 ? [] : words.slice(at + 1).map(withoutCloser);
        const named = args.filter(gitTail);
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
        // ls of a directory prints the names in it, which are no paths to them.
        else if (/^g?ls$/.test(program)) out = args.some((word) => /^-[^-]*d/.test(word)) ? named : named.filter((word) => /[*?]/.test(word));
        else if (/^g?find$/.test(program)) {
            // find prints what lies below the places it starts from, which stand before its first test.
            const test = args.findIndex((word) => /^[-(!\\]/.test(word) && !/^-[HLPEXdsx]+$/.test(word));
            out = (test < 0 ? args : args.slice(0, test)).filter(gitTail).map((root) => (gitTail(root) === '/.git' ? `${root}/*` : root));
            // One from the home directory prints what its tests name there.
            out.push(...findInGit(words.slice(at), directory).prints.filter((file) => file.home).map((file) => file.below));
        } else if (program === 'dirname') out = args.map((path) => path.replace(/\/[^/]*\/?$/, '')).filter(gitTail);
        else if (NAME_PRINTERS.has(program)) {
            out = named;
            outWords = args.flatMap((word) => wordsOf(word)).filter(gitTail);
        }
        yield { unit, words, at, program, args, fed, fedWords, out };
        fed = unit.operator === '|' ? out : [];
        fedWords = unit.operator === '|' ? outWords : [];
    }
}

// The name and the elements of NAME=(a b c) among the words of a command.
function arrayElements(words) {
    const open = words.findIndex((word) => /^[({]*[A-Za-z_]\w*\+?=\(/.test(word));
    if (open < 0) return null;
    const close = words.findIndex((word, i) => i >= open && /(?<!\\)\)$/.test(word));
    const [, name, first] = /^[({]*([A-Za-z_]\w*)\+?=\(([^]*)$/.exec(words[open]);
    return [name, [first, ...words.slice(open + 1, close < 0 ? undefined : close + 1)].map((word) => word.replace(/\)+$/, '')).filter(Boolean)];
}

// The code with each path in a .git among its arguments spelled behind the $1 or $2 it is there,
// and behind "$@" where they all lead to one place.
function spellArguments(code, args) {
    const tails = args.map((arg) => gitTail(arg) ?? wordsOf(arg).map(gitTail).find(Boolean) ?? null);
    const places = unique(tails.filter(Boolean));
    for (const [name, tail] of [...tails.map((tail, i) => [String(i + 1), tail]), ['[@*]', oneTail(places, null)]]) {
        if (tail) code = code.replace(new RegExp(`(${expansionOf(name)})(?!${SPELLED_TAIL})`, 'g'), `$1${tail}`);
    }
    return code;
}

// Where the body of each function of a text stands: the names it is defined under, its start, its end.
function functionBodies(text) {
    const units = commandUnits(text, true);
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

// Where one is spelled behind a substitution already.
const SPELLED_BEHIND = new RegExp(SPELLED_TAIL, 'y');
// The pattern of a find is no path, and is read with the values the line gives a name: find . -regex "$R".
const PATTERN_BEFORE = /\s-i?(?:name|path|wholename|regex)\s+["']?$/;
// What a text holds that has such a path in it: the path, a glob that can be a name in it, or a find.
const HOLDS_A_TAIL = /\.git(?![\w.-])|gitconfig|\.aimhooman|\.config\/git|\/\.[^\s/]*[*?[]|(?<![\w.-])g?find(?![\w.-])/i;

// A name the line gives a path in a .git stands for that path wherever the line expands the name:
// after G=$(git rev-parse --git-dir), rm -rf "$G/hooks" reads as rm -rf "$G/.git/hooks", and after
// H=.git/hooks, rm -rf "$H" as rm -rf "$H/.git/hooks". A substitution that prints such a path has
// it behind it, so "$(realpath .git)/hooks" reads as a path in .git and a name given it by
// NAME=$( ) or for NAME in $( ) is spelled like any other. So is the name a read is fed one by a
// pipe, a here-string or a <( ), and an xargs has the names it is fed behind its command. The body
// of a function is read with what its calls give it. A name given two such paths is left alone.
// The global config and the hooks in ~/.aimhooman are spelled behind a name in the same way.
function spellGitNames(text, defaulted, written) {
    if (!HOLDS_A_TAIL.test(text)) return text;
    const printedBy = (code) => [...gitPathFlow(code)].filter(({ unit }) => unit.operator !== '|').flatMap(({ out }) => out);
    // The text with the path a substitution prints behind it: $(dirname $(realpath .git/hooks)) from the inside out.
    const spellPrinted = (code, depth = 0) => {
        const pieces = [];
        let from = 0;
        for (const { start, end, inner } of substitutionSpans(code)) {
            SPELLED_BEHIND.lastIndex = end;
            if (inner === null || code[start] === '<' || code[start] === '>' || SPELLED_BEHIND.test(code)) continue;
            const tail = oneTail(unique(printedBy(depth < 4 && /\$\(|`/.test(inner) ? spellPrinted(inner, depth + 1) : inner).map(gitTail)), '/.git');
            if (!tail) continue;
            // With a / behind it, as spellGitDirectory writes it: a cd there is followed into the .git.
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
                for (const tail of values.map(gitTail).filter(Boolean)) tails.set(name, tails.has(name) ? oneTail(unique([tails.get(name) ?? '/.git/', tail]), null) : tail);
            }
        };
        // Each pass goes over the text once, whatever the number of substitutions.
        text = spellPrinted(text);
        // Every substitution is one word of its command here.
        const spans = substitutionSpans(text).filter((span) => span.inner !== null);
        const pieces = [];
        let from = 0;
        for (const { end, inner } of spans) {
            pieces.push(text.slice(from, end - 1 - inner.length), 'X'.repeat(inner.length));
            from = end - 1;
        }
        const masked = `${pieces.join('')}${text.slice(from)}`;
        const loops = [];
        const fed = [];
        const bodies = /\(\s*\)|\bfunction\s/.test(masked) ? functionBodies(masked) : [];
        const defined = new Set(bodies.flatMap(([names]) => names));
        const calls = [];
        // What a command prints into a file, for the read that takes it from there.
        const files = new Map();
        let next = 0;
        for (const [name, value] of defaulted) give([name], [value]);
        for (const { unit, words, at, program, args, fed: piped, fedWords: pipedWords, out } of gitPathFlow(masked)) {
            const end = unit.start + unit.text.length;
            // What a <( ) of this command prints.
            const printed = [];
            for (; next < spans.length && spans[next].end <= end; next += 1) {
                if (spans[next].start >= unit.start && text[spans[next].start] === '<') printed.push(...printedBy(spans[next].inner));
            }
            const here = takeHereStrings(unit.text).texts.flatMap((part) => part.split('\n'));
            for (const file of out.length ? redirectTargets(unit.text) : []) files.set(file, oneTail(unique([files.get(file), ...out.map(gitTail)].filter(Boolean)), '/.git'));
            for (const file of files.size ? inputRedirectTargets(unit.text) : []) if (files.has(file)) here.push(files.get(file));
            const first = words.find((word) => !/^[({]+$/.test(word) && !INSIDE_COMPOUND.has(word) && word !== '!');
            for (const [name, value] of namedValues(words)) give([name], [value]);
            const [array, elements] = arrayElements(words) ?? [];
            if (array) give([array], elements);
            // read takes what a pipe, a here-string or a <( ) feeds it, and a loop that reads what
            // its done is fed.
            const reads = /^(?:read|mapfile|readarray)$/.test(program) ? words.slice(at + 1).filter((word) => /^[A-Za-z_]\w*$/.test(word)) : null;
            const names = reads && (reads.length ? reads : ['REPLY', 'MAPFILE']);
            // A read with several names, or with an array, cuts what it is fed into them: at
            // blanks, and with an IFS of its own at characters this does not follow, so that what
            // a text holds of the hooks, the config or the state is then a word of it.
            const cuts = program === 'read' && (reads.length > 1 || words.slice(at + 1).some((word) => /^-\w*[aA]/.test(word)))
                && { own: words.slice(0, Math.max(at, 0)).some((word) => word.startsWith('IFS=')) };
            const cutBy = (how, texts) => (how ? texts.flatMap((value) => {
                const held = how.own && heldPath(value);
                return [...wordsOf(value), ...(held ? [held] : [])];
            }) : []);
            if (names) give(names, [...piped, ...printed, ...here, ...(cuts ? pipedWords : []), ...cutBy(cuts, [...printed, ...here])]);
            // printf -v NAME %s/hooks .git gives the name its format with the words in it.
            const printfName = printfVariable(words.slice(at));
            if (printfName) {
                const [format, ...rest] = words.slice(at + (words[at + 1] === '-v' ? 3 : 2));
                // %.10s keeps the first ten characters, and a * takes the number from the words.
                const text = format?.replace(/%[-+ #0]*(\*|\d+)?(?:\.(\*|\d*))?[sqb]/g, (all, width, precision) => {
                    if (width === '*') rest.shift();
                    const kept = precision === '*' ? Number(rest.shift()) : precision === undefined ? NaN : Number(precision);
                    return (rest.shift() ?? '').slice(0, Number.isNaN(kept) ? undefined : kept);
                });
                // Where the name expands outside quotes, each word of the text is one.
                give([printfName], [text, ...wordsOf(text)]);
            }
            // A loop can stand behind what opens a group, a branch or a condition: (while read f, time while read f.
            if (words.slice(0, at < 0 ? undefined : at + 1).some((word) => LOOP_WORDS.has(word.replace(/^[({]+/, '')))) loops.push({ names: names ?? [], cuts });
            else if (first === 'done') {
                const loop = loops.pop();
                give(loop?.names ?? [], [...printed, ...here, ...cutBy(loop?.cuts, [...printed, ...here])]);
            }
            // An xargs that only prints or reads the names it is fed does them no harm.
            if (/^(?:g?xargs|parallel)$/.test(program) && piped.length && !xargsRunsData(words.slice(at + 1))) fed.push([end, piped]);
            if (defined.has(program)) calls.push([program, args]);
        }
        const called = Map.groupBy(calls, ([name]) => name);
        for (const [names, start, end] of bodies.sort((a, b) => b[1] - a[1])) {
            const code = text.slice(start, end);
            const body = names.flatMap((name) => called.get(name) ?? []).reduce((read, [, args]) => spellArguments(read, args), code);
            if (body !== code) text = `${text.slice(0, start)}${body}${text.slice(end)}`;
        }
        const fresh = new Map([...tails].filter(([name, tail]) => tail && !spelled.has(name)));
        for (const [name, tail] of fresh) {
            spelled.add(name);
            written?.push([name, tail]);
        }
        // Every name in one pass over the text.
        if (fresh.size) {
            const line = text;
            text = line.replace(UNSPELLED_EXPANSION, (all, bare, braced, at) => {
                const tail = fresh.get(bare ?? braced);
                return tail && !PATTERN_BEFORE.test(line.slice(Math.max(0, at - 24), at)) ? `${all}${tail}` : all;
            });
        }
        if (text !== before && round < 8) continue;
        // Nothing moved in this round, so each xargs still ends where it was found.
        for (const [end, paths] of text === before ? fed.reverse() : []) {
            text = `${text.slice(0, end)} ${unique(paths.map(gitTail)).map((tail) => tail.slice(1)).join(' ')}${text.slice(end)}`;
        }
        return text;
    }
}

// Whether every mention of the name in the text sets it, declares it, or expands it with that
// path spelled behind it: what the name holds is then judged where it is used.
function spelledThroughout(text, name, tail) {
    const known = new RegExp([
        String.raw`${expansionOf(name)}["']?${tail.replace(/[.*?]/g, '\\$&')}(?![\w.-])`,
        String.raw`(?<![\w$])${name}(?:\[[^\]]*\])?\+?=`,
        String.raw`\b(?:for|select)\s+${name}\s+in\b`,
        // local i dir declares both: options and other names may stand before it.
        String.raw`\b(?:declare|export|local|readonly|typeset|unset)[^\S\n]+(?:[-\w]+[^\S\n]+)*${name}(?![\w=])`,
    ].join('|'), 'g');
    return !new RegExp(String.raw`(?<![\w./-])${name}(?![\w./-])`).test(text.replace(known, ' '));
}

// What the substitutions run that a line keeps as text in a word with a subscript: 'a[$(...)]',
// or the same with a backslash before the $ or the backtick. bash works out the value of a name
// where the name stands in arithmetic, and runs every substitution in a subscript of that value:
// after X='a[$(cmd)]', (( X )), $(( X )), ${list[X]} and [[ $X -eq 1 ]] run cmd. zsh runs it
// in one form, where the name is the subscript of an element being set: a[X]=1.
function keptSubscripts(line) {
    if (!line.includes('[') || !/\$\(|`|\$'/.test(line)) return [];
    const text = line.includes("$'") ? normalizeAnsiCQuotes(line) : line;
    const marks = quoting(text);
    const kept = new Set();
    // How many brackets of a subscript are open: bash runs what stands inside them, a[0] $(cmd) runs nothing.
    let open = 0;
    // The character of the word in front of the one read: a quote mark and the backslash before
    // a character are none, so 'a''[', a'[' and a\[ all open a subscript of a.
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
            // The rest of what is kept: to the quote that ends it, or the end of the word.
            const single = marks[at] === SINGLE;
            let stop = at + 1;
            while (stop < text.length && (single ? marks[stop] === SINGLE : marks[stop] || !/[\s;&|<>]/.test(text[stop]))) stop += 1;
            const rest = single ? text.slice(at, stop) : text.slice(at, stop).replace(/\\([^])/g, '$1');
            for (const { start, inner } of substitutionSpans(rest)) if (inner !== null && rest[start] !== '<' && rest[start] !== '>') kept.add(inner);
            at = stop - 1;
        }
        before = !marks[at] && /[\s;&|()<>]/.test(char) ? '' : char;
    }
    return [...kept];
}

function parseGitLine(command, initialCwd, posix, environment) {
    const second = posix && parseDepth === 1 ? valuesWritten(command) : null;
    if (second) writtenInSecond = second.over ? new Set() : second.names;
    if (second && !second.over) writtenAway = second;
    // Where this line has IFS cut words that a shell's own IFS leaves whole: X=-n,-a is two words then.
    const cutAt = posix && writtenInSecond.size ? separatorsGiven(command) : '';
    // Only a value in force wherever this line expands the name is left to that reading: one the
    // line sets first, while it is the one word it shows. A line a shell is handed has no value of
    // the line around it, unless that one exported it, which is not followed. A path is asked
    // about in lower case, with the names in it.
    const known = new Set(posix && writtenInSecond.size && cutAt === '' ? namesSetFirst(command, writtenInSecond) : []);
    // $x is not $X: a name answers for its lower-case spelling only where the line expands no other spelling of it.
    if (known.size) {
        const expanded = new Set([...command.matchAll(/\$\{?[#!=~^]*([A-Za-z_]\w*)/g)].map(([, name]) => name));
        for (const name of [...known]) {
            if (![...expanded].some((other) => other !== name && other.toLowerCase() === name.toLowerCase())) known.add(`\0${name.toLowerCase()}`);
        }
    }
    writtenOut = known;
    const spelled = [];
    const cmd = calledFunctionBody(readableLine(command, posix, spelled, initialCwd));
    // The paths spelled behind a name, here and in the lines around: asked by name, so that a
    // line in a line does not list them all again.
    const tailsAround = spelledAround;
    let tailsHere = null;
    const tailsOf = (name) => [
        ...((tailsHere ??= Map.groupBy(spelled, ([one]) => one)).get(name) ?? []).map(([, tail]) => tail),
        ...(tailsAround?.(name) ?? []),
    ];
    spelledAround = tailsOf;
    // A unit as the line wrote it: a path spelled behind a name is the name's, and no word of the unit's.
    const asWritten = (text) => {
        if (!text.includes('$')) return text;
        let written = '';
        let from = 0;
        for (const match of text.matchAll(ANY_EXPANSION)) {
            const end = match.index + match[0].length;
            const tail = tailsOf(match[1] ?? match[2]).find((one) => text.startsWith(one, end) && !/[\w.-]/.test(text[end + one.length] ?? ''));
            if (!tail) continue;
            written += `${text.slice(from, match.index)} `;
            from = end + tail.length;
        }
        return written + text.slice(from);
    };
    let commit = false;
    let noVerify = false;
    let bypassHooks = false;
    let uncertainShell = false;
    let sawAdd = false;
    const addPaths = [];
    const gitCwds = new Set();
    const commands = [];
    // What a substitution runs and keeps its hooks (a commit, a push, a ref update) is no
    // reason to refuse the line; it is kept apart so the managed guards can still be
    // asked for in the repository it reaches, and with what it stages so the project
    // policy file can be looked for.
    const nestedMutations = [];
    // What a program the line starts stages or commits (caffeinate git commit -a, xargs git add).
    // Git runs its hooks there, so only the project policy file is looked for in it.
    const started = [];
    let changedDirectory = false;
    if (!cmd) {
        return {
            commit,
            noVerify,
            bypassHooks,
            uncertainShell,
            classification: 'none',
            environmentRisk: [],
            prefixRisk: false,
            prefixHooksRisk: false,
            addPaths,
            gitCwds: [],
            commands,
            nestedMutations,
            started,
        };
    }
    const substitutions = substitutionSpans(cmd, posix);
    uncertainShell = hasUncertainShellSyntax(cmd) || substitutions.length > 0;
    // The units are cut from the line with each substitution that holds a quote, a
    // comment or a line break reduced to $(X): what is inside it is read on its
    // own below, and must not change where the line around it splits or what is
    // inside a quote.
    const unitCmd = maskHazardousSubstitutions(cmd, substitutions, posix);
    const outside = valuesAround;
    const read = {};
    const valuesFor = (code) => valuesOn(cmd, unitCmd, substitutions, posix, outside?.(code ?? command), code, read);
    let own;
    const assigned = () => (own ??= valuesFor(null));
    // Code that stands in a word of this line is read with what the line gives less that word:
    // sh -c 'A=1; ls > "$OUT"' starts like a value and is the code being read. The line is gone
    // through again for it, so for a few pieces of code only.
    let again = 0;
    valuesAround = (code) => {
        const all = assigned();
        return (all.paths || all.hooks || all.state) && (again += 1) <= 16 ? valuesFor(code) : all;
    };
    const units = commandUnits(unitCmd, posix);
    const places = unitPlaces(units, initialCwd, posix, uncertainShell, cmd);
    // A substitution runs where the command around it runs.
    let around = 0;
    const substitutionPlaces = substitutions.map(({ start }) => {
        while (units[around + 1]?.start <= start) around += 1;
        return places[around];
    });
    const substitutionRuns = substitutions.map(({ inner }, index) => (
        inner === null ? null : parseGit(inner, substitutionPlaces[index].cwd, { posix })
    ));
    // A substitution that was read, runs nothing that moves a ref or touches the
    // hooks, and feeds a program that takes data, as gh pr create --body "$(cat
    // file)" or kill $(pgrep node), only supplies text. It is set aside, like a
    // variable, when the line is asked what else in it is uncertain; the checks
    // that read the line one word at a time still see it.
    const settled = settledSubstitutions(cmd, substitutions, substitutionRuns);
    const looseCmd = looseLine(cmd, substitutions, settled);
    // An output redirect cannot hide a commit, and a nested shell read in full
    // hides nothing. The line stays uncertain for the checks around a commit, but
    // only the rest of what makes it uncertain can make it opaque. A redirect
    // that lands on the hooks or the index is caught at the return below.
    const uncertain = hasUncertainShellSyntax(looseCmd) || substitutions.length > settled.size;
    const redirectOnly = uncertain && !hasUnquotedPipe(looseCmd) && !hasUncertainShellSyntax(looseCmd, { payload: true });
    // What can run a command this parser never reads: a pipe into a program that
    // is not a text filter or tee, a script fed to one, eval. A substitution it did
    // read is not one, so a line that only holds git add $(git ls-files -m), or pipes
    // npm test into tail or tee, is not opaque; nor is a group or a loop, whose commands
    // are read one by one. A background job or a file handed over with < hides nothing
    // either, but a commit beside a job may take what the job is still writing.
    const feedsCode = (onlyCode) => hasUncertainShellSyntax(blankGroups(maskSubstitutions(looseCmd, substitutionSpans(looseCmd, posix))), {
        payload: true,
        safePipes: PIPE_SINKS_THAT_ONLY_STORE,
        controlFlow: false,
        programFilters: true,
        onlyCode,
    });
    const loose = { uncertain, redirectOnly, opaque: uncertain && !redirectOnly, sink: false, code: false };
    // The shape of the line around its substitutions, where what one of them runs stands: a
    // group, a loop, an if, a pipe or a job, as the line itself is asked above.
    let shapedAround;
    const shapeAround = () => {
        if (shapedAround === undefined) {
            const rest = looseLine(cmd, substitutions, new Set(substitutions.keys()));
            shapedAround = hasUncertainShellSyntax(rest) && (hasUnquotedPipe(rest) || hasUncertainShellSyntax(rest, { payload: true }));
        }
        return shapedAround;
    };
    loose.sink = loose.opaque && feedsCode(false);
    loose.code = loose.sink && feedsCode(true);
    // What the shape of the line alone says, before any word of it is read.
    const pipesIntoCode = loose.code;
    // Uncertain, and opaque to the checks that ask for any command at all, but
    // not a place for code to hide: a loop, a group or an env flag whose
    // commands are read like the rest.
    const markRead = () => {
        uncertainShell = true;
        loose.uncertain = true;
        loose.opaque = true;
    };
    const markUncertain = () => {
        markRead();
        loose.sink = true;
        loose.code = true;
    };
    // Code nobody read is no safer beside a commit than alone: an eval of a value, code with a
    // substitution in it, and what a command takes from its input and runs. runsInput holds the
    // units with such a command that a pipe or a file feeds, and opened those of them whose text the
    // guard reads. Another program is only fed data: git diff --name-only | xargs git add.
    let unreadCode = false;
    const runsInput = new Set();
    const opened = new Set();
    const markUnread = () => {
        markUncertain();
        unreadCode = true;
    };
    // Whether such a command takes what feeds the group, the code or the line it stands in.
    let readsAround = false;
    // How many groups, loops and conditions are open, and how many were where a pipe fed one: that
    // one feeds each command in it, to its end.
    let compoundDepth = 0;
    let fedFrom = null;
    let unreadable = payloadUnreadable(cmd);
    const wordReads = new Map();
    // Whether a unit reads its own input as code (a bare sh, python -), for the
    // >( ) that holds one; and the text echo and printf units write to files.
    let stdinCode = false;
    let namesGitDirectory = substitutionRuns.some((run, index) => !settled.has(index) && run?.namesGitDirectory);
    const writtenFiles = writtenInLine;
    let echoedBefore = null;
    // Whether the shell puts anything of its own into that text.
    let echoExpands = false;
    let filesBefore = null;
    let filesWhole = false;
    // The files the line writes with a text it does not show: curl ... > r.sh.
    const rewritten = new Set();
    const rewrittenHere = (path) => rewritten.has(placeOf(place.cwd, path));
    // A command before Git can take the hooks away when its words name them, unless it only
    // reads what they name, when it runs inside .git (cd .git && rm -rf hooks), or when it expands
    // a word and the line assigns a value that names them (H=.git/hooks; rm -rf $H).
    const prefixTouchesHooks = (tokens, text, cwd) => (onlyReads(tokens)
        ? writesProtectedPath(tokens, text, cwd, posix) : commandMayTouchHooks(tokens, text, cwd, posix))
        || ((!FILE_READERS.has(shellExecutable(tokens[0])) && (insideGitDirectory(cwd)
            || ((EXPANDS.test(text) || place.expandedCwd) && assigned().hooks)))
            || ((redirectTargets(text, { escape: posix }).some((target) => /[$`]/.test(target))
                || (place.expandedCwd && redirectTargets(text, { escape: posix }).length > 0))
                && assigned().hooks));
    const directlyTampersHooks = (tokens, text, cwd) => {
        if (writesProtectedPath(tokens, text, cwd, posix)) return true;
        const reader = DATA_ARGUMENT_PROGRAMS.has(shellExecutable(tokens[0])) || onlyReads(tokens);
        if (!reader && (
            /--git-path\s+hooks\b/i.test(pathText(tokens, text))
            || interpreterCodeTouchesHooks(tokens, cwd)
        )) {
            return true;
        }
        const targets = redirectTargets(text, { escape: posix });
        return ((!reader && (EXPANDS.test(text) || place.expandedCwd))
            || targets.some((target) => /[$`]/.test(target))
            || (place.expandedCwd && targets.length > 0))
            && (assigned().paths || tampersAtHome(tokens, text, cwd));
    };
    // $1, $d or a cd to one leads to the home directory where the line hands that on: set -- ~.
    // A name with a value on the line is that value.
    const tampersAtHome = (tokens, text, cwd) => [...assigned().homes].some((home) => {
        const at = (one) => one.replace(EXPANSION_BEFORE_PATH, (all, braced, bare) => (typeof assigned().valueOf(braced ?? bare) === 'string' ? all : home));
        return writesProtectedPath(tokens.map(at), at(text), place.expandedCwd ? resolveShellPath(cwd, home) : cwd, posix);
    });
    // Where the unit that is being read runs.
    let place;
    // After an alias, a source or a function nothing says what a command name runs, or where.
    let targetLost = false;
    let inLoop = false;
    // A trap and the body of a function run later than they are written, with the risky variables
    // set by then: those the line sets for the rest of the shell or in front of a word that can call
    // a function. One in front of another program stays with that program.
    let named = null;
    let copies = null;
    const ifsCopy = (name) => (copies ??= ifsCopies(cmd)).has(name);
    const namedRisks = () => (named ??= assignmentRiskNames([...cmd.replace(/["']/g, '').matchAll(ASSIGNMENTS_BEFORE)]
        .flatMap(([, assignments, word]) => {
            const next = word?.replace(/\\/g, '');
            return !next || functions.has(next) || /[$`]/.test(next) || CURRENT_SHELL_MUTATORS.has(next)
                ? assignments.match(/\S+/g) : [];
        }), ifsCopy));
    // The risky variables this code runs with, and those the line exports as it goes.
    const persistentEnvironmentRisk = new Set(environment);
    let prefixRisk = false;
    let prefixIndexMutationRisk = false;
    let prefixIndexRedirectRisk = false;
    let prefixHooksRisk = false;
    // git init takes no hooks away, but a commit after it runs those of the repository it made.
    let hooksRenewed = false;
    let policyTransitionRisk = false;
    // Whether the line can give Git an alias: what git <name> then runs is not in the config yet.
    let setsAlias = false;
    // Whether code the line hands to a shell has a pipe into code in it.
    let pipesBelow = false;
    // What Git runs for the line (an --exec, a command-valued config key or
    // environment variable) is read as a sh -c payload is. Git picks where it
    // runs, so a guarded Git command in it has no known target. Only what it
    // can do to Git counts against the rest of the line; a pager or a test
    // run does not, and neither does a read-only listing such as git branch.
    const mergeGitRun = (ran, cwd) => {
        pipesBelow ||= Boolean(ran.pipesIntoCode || ran.pipesBelow);
        for (const dir of ran.gitCwds ?? []) gitCwds.add(dir);
        for (const candidate of ran.commands) {
            if (!gitReadOnlyRefCommand(candidate.verb, candidate.args || [])) {
                if (candidate.verb === 'commit') {
                    commit = true;
                    noVerify ||= Boolean(candidate.noVerify);
                    bypassHooks ||= Boolean(candidate.bypassHooks);
                }
                commands.push({ ...candidate, targetUncertain: true });
            }
        }
        if (ran.unreadable && ran.opaqueCommitHiding && !ran.shapeOnly) commands.push(unreadableCommand(cwd));
        else if (ran.unreadable) markRead();
        for (const item of ran.started ?? []) started.push(item);
        prefixRisk ||= ran.prefixHooksRisk || Boolean(ran.hooksRenewed);
        prefixHooksRisk ||= Boolean(ran.prefixHooksRisk);
        hooksRenewed ||= Boolean(ran.hooksRenewed);
    };
    const noteStarted = (ran, { paths = [], ...marks } = {}) => {
        for (const list of [ran.commands, ran.nestedMutations]) {
            for (const candidate of list ?? []) {
                const { verb, args, subcommand } = candidate;
                if (args && (
                    verb === 'add'
                    || verb === 'commit'
                    || GIT_POLICY_TRANSITION_COMMANDS.has(verb)
                    || (verb === 'unknown' && subcommand)
                )) {
                    started.push({ ...candidate, ...marks, args: [...args, ...paths] });
                }
            }
        }
    };
    // No shell runs a line that ends inside a quote. One that does was not read as it reads it.
    if (posix && endsInQuote(unitCmd)) {
        markUncertain();
        commands.push({ ...unreadableCommand(initialCwd), unclosed: true });
    }
    // echo $(git push --no-verify) runs that push before echo starts. Only what
    // skips or repoints the hooks, loosens the policy or runs a script counts
    // against the rest of the line: a substitution that reads (git branch
    // --show-current) or runs Git with its hooks is no reason to refuse. One
    // that cannot be read to its end is unreadable.
    for (const [index, { inner, kind, start }] of substitutions.entries()) {
        // Another shell's code is not read as that shell reads it, so only Git that reads is let through.
        if (!posix) prefixRisk ||= runsUnreadGit(inner ?? cmd.slice(start));
        if (inner === null) {
            if (posix) {
                markUncertain();
                commands.push({ ...unreadableCommand(initialCwd), unclosed: true });
            }
            continue;
        }
        const ran = substitutionRuns[index];
        // Code in it that was not read counts like the same code in front of the line.
        const unread = posix ? ran.opaqueCommitHiding && !ran.shapeOnly : ran.stdinCode;
        loose.sink ||= unread;
        loose.code ||= unread || (!settled.has(index) && !movesNothing(ran));
        unreadCode ||= Boolean(ran.unreadCode);
        prefixRisk ||= unread;
        setsAlias ||= Boolean(ran.setsAlias);
        const { cwd, targetUncertain, pathDialectUncertain } = substitutionPlaces[index];
        // Git told to run code that nothing shows: git submodule foreach 'eval "$X"'.
        if (posix && ran.commands.some((candidate) => candidate.unreadable)) commands.push(unreadableCommand(cwd));
        // A ref update in a pipe, a group or a loop of the substitution is that shape to the hook.
        const shaped = Boolean(ran.opaqueCommitHiding || ran.hiddenCode);
        nestedMutations.push(...[
            ...ran.commands.filter((candidate) => (
                !runsBeyondTheLine(candidate)
                && (candidate.verb !== 'unknown' || candidate.inlineAliasRisk || candidate.subcommand)
                && (candidate.verb === 'add'
                    || (isProtectedMutation(candidate) && !gitReadOnlyRefCommand(candidate.verb, candidate.args || [])))
            )).map((candidate) => ({ ...candidate, shapeRisk: shaped, hiddenCode: Boolean(ran.hiddenCode) })),
            ...(ran.nestedMutations || []),
        ].map((candidate) => ({
            ...candidate,
            targetUncertain: candidate.targetUncertain || targetUncertain,
            pathDialectUncertain: candidate.pathDialectUncertain || pathDialectUncertain,
        })));
        mergeGitRun({ ...ran, unreadable: false, commands: ran.commands.filter(runsBeyondTheLine) }, cwd);
        // tee >(sh) writes text into a shell: the substitution that was read is
        // the program that runs it.
        if (kind === 'process' && ran.stdinCode) markUncertain();
        if (kind === 'process' && ran.readsAround) unreadCode = true;
    }
    const inspectUnitRedirects = (text, cwd) => {
        // A substitution is part of the word it stands in, read here as a name would be: the
        // target of > $(pwd -P)/.git/config is all of that, not what stands before its (.
        const spans = posix ? substitutionSpans(text).filter(({ start }) => text[start] === '$' || text[start] === '`') : [];
        const targets = redirectTargets(maskSubstitutions(text, spans, '$X'), { escape: posix });
        let pushedHooks = false;
        let pushedState = false;
        if (!targets.length) return { targets, pushedHooks, pushedState };
        const inGit = insideGitDirectory(cwd);
        const gitBase = inGit ? String(cwd).replace(/\\/g, '/') : '';
        const inState = namesAimhoomanState(gitBase);
        // The whole path of a plain name written from inside .git.
        const insideGit = (target) => (inGit && !/[\r\n\t]|^\s|\s$/.test(target) && !/^[/~\\$]/.test(target)
            ? posixPath.join(gitBase, target.replace(/\\/g, '/'))
            : '');
        if (targets.some((target) => commandMayReplaceIndex([], target) || commandMayReplaceIndex([], insideGit(target)))) {
            prefixRisk = true;
            prefixIndexMutationRisk = true;
            prefixIndexRedirectRisk = true;
        }
        const touchesState = inState || targets.some((target) => {
            const cleanTarget = unescapeNonPosix(target, posix);
            return namesAimhoomanState(cleanTarget) || namesAimhoomanState(insideGit(cleanTarget));
        }) || ((targets.some((target) => /[$`]/.test(target)) || place.expandedCwd)
            && assigned().state);
        if (touchesState) {
            commands.push({ verb: 'aimhooman-state', cwd });
            pushedState = true;
        }
        const touchesHooks = targets.some((target) => {
            const cleanTarget = unescapeNonPosix(target, posix);
            return namesGitInternals(cleanTarget, false) || namesGitInternals(insideGit(cleanTarget), false);
        }) || ((targets.some((target) => /[$`]/.test(target)) || place.expandedCwd)
            && assigned().hooks);
        if (touchesHooks) {
            prefixRisk = true;
            prefixHooksRisk = true;
            commands.push({ verb: 'aimhooman-hooks', cwd });
            pushedHooks = true;
        }
        return { targets, pushedHooks, pushedState };
    };
    const definesFunction = units.some((unit) => unit.inFunction);
    const functions = new Set(units.flatMap((unit) => unit.functions));
    // The commands read in the body of a function or of a loop, which runs later than it is
    // written, or again. A body is followed to the end of its { } or ( ); another kind of body,
    // as in f() if ..., to the end of the line.
    const runLater = new Map();
    const bodies = [];
    let awaitsBody = false;
    let braceDepth = 0;
    let parenDepth = 0;
    let loopDepth = 0;
    // What a loop exports is known where it ends: the list is filled there.
    let loopRisk = [];
    let unitFrom = 0;
    let unitRunsLater = null;
    const closeUnit = () => {
        if (unitRunsLater) for (const candidate of commands.slice(unitFrom)) runLater.set(candidate, unitRunsLater);
        unitFrom = commands.length;
    };
    for (const [index, unit] of units.entries()) {
        place = places[index];
        const { precedingOperator, control } = place;
        closeUnit();
        if (control.tokens[0] === 'done' && loopDepth > 0) {
            loopDepth -= 1;
            if (!loopDepth) {
                loopRisk.push(...persistentEnvironmentRisk);
                loopRisk = [];
            }
        }
        // From its first word: the condition of a loop runs again after its body.
        loopDepth += [...control.keywords, control.tokens[0]].filter((word) => LOOP_WORDS.has(word)).length;
        const outside = [braceDepth, parenDepth];
        braceDepth += unit.subshells.braces;
        parenDepth += unit.subshells.delta;
        if (unit.inFunction || awaitsBody) {
            const opens = unit.subshells.braces > 0 || unit.subshells.opens > 0;
            awaitsBody = !opens && !unit.text.trim();
            if (!awaitsBody) bodies.push(opens ? outside : [-Infinity, -Infinity]);
        }
        unitRunsLater = bodies.length ? 'function' : loopDepth > 0 ? loopRisk : null;
        while (bodies.length && braceDepth <= bodies.at(-1)[0] && parenDepth <= bodies.at(-1)[1]) bodies.pop();
        // Where a group or a loop that ran as a job began is not kept.
        if (precedingOperator === '&' && places[index - 1].endsCompound && changedDirectory) markUncertain();
        const { texts: hereTexts, rest: withoutTexts, at: textsAt } = takeHereStrings(posix ? unit.text : '');
        // A } on its own runs nothing, but what is fed to it goes to the group it closes.
        // The < of a command in a substitution is not this command's.
        const readsFile = unit.text.includes('<')
            && inputRedirectTargets(maskSubstitutions(unit.text, substitutionSpans(unit.text, posix)), { escape: posix }).some((path) => path !== '/dev/null');
        const words = !control.tokens.length && (hereTexts.length || readsFile) ? ['}'] : control.tokens;
        if (control.keywords.length) markRead();
        const redirectInfo = inspectUnitRedirects(unit.text, place.cwd);
        const unitRedirects = redirectInfo.targets;
        for (const target of unitRedirects) rewritten.add(placeOf(place.cwd, target));
        // What a pipe feeds: this command alone, or the group, the loop or the condition it opens.
        const opensCompoundHere = control.keywords.length > 0 || /^\s*[({]/.test(unit.text) || opensCompound(words[0]);
        if (fedFrom !== null && compoundDepth <= fedFrom) fedFrom = null;
        if (precedingOperator === '|' && opensCompoundHere) fedFrom ??= compoundDepth;
        compoundDepth += [...control.keywords, control.tokens[0]].filter((word) => OPENS_COMPOUND.has(word)).length
            - Number(['done', 'esac', 'fi'].includes(control.tokens[0])) + unit.subshells.braces + unit.subshells.delta;
        const notesInput = () => {
            if (readsFile || hereTexts.length || (precedingOperator === '|' && !opensCompoundHere)) runsInput.add(index);
            else if (fedFrom !== null) markUnread();
            else readsAround = true;
        };
        if (updatePersistentEnvironment(words, persistentEnvironmentRisk, ifsCopy)) {
            // An exported GIT_SSH_COMMAND runs under the Git commands after it.
            const assigned = words.filter(isAssignment);
            const exported = environmentCommands(assigned);
            const text = exported.join('\n');
            if (assigned.some(takesHooksAway)) commands.push({ verb: 'aimhooman-hooks', cwd: place.cwd });
            if (exported.length) mergeGitRun(parseGit(text, place.cwd, { environment: persistentEnvironmentRisk }), place.cwd);
            continue;
        }
        // Stripping prefixes one word at a time is quadratic, and a real command
        // has a handful. Past the limit the line cannot be read in time.
        if (prefixChainTooLong(words)) {
            markUncertain();
            commands.push(unreadableCommand(place.cwd));
            continue;
        }
        const unwrapped = control.tokens.length ? place.unwrapped : unwrapCommand(words, place.cwd);
        let toks = dashedGitInvocation(unwrapped.tokens) ?? gitExtension(unwrapped.tokens) ?? unwrapped.tokens;
        const environmentRisk = unique([...persistentEnvironmentRisk, ...assignmentRiskNames(unwrapped.assignments)]);
        if (unwrapped.uncertain) markRead();
        // The text of a here-string is read where the command line would hold it. What only
        // prints or stores it runs none of it, and the names in it are no paths of the command.
        let source = unit.text;
        let passedOn = null;
        if (hereTexts.length) {
            const text = hereTexts.join('\n');
            if (!toks.length || toks[0] === '}' || SHELL_CONTROL_DECLARATIONS.has(toks[0])) {
                // } and done feed the whole group: a read in it, or a shell.
                if (stdinCode) markUncertain();
                unreadCode ||= readsAround;
                toks = ['read', '-c', text];
            } else if (shellSubshellState(unit.text.slice(0, textsAt)).delta < 0) {
                // ( ... ) <<< text feeds the subshell, whichever command in it reads.
                markUncertain();
                unreadCode ||= readsAround || runsItsInput(toks);
            } else if (isGitExecutable(toks[0]) || takesInputAsData(toks)) {
                source = withoutTexts;
                passedOn = text;
            } else {
                const fed = wordsWithInput(toks, text);
                if (fed) toks = fed;
                else if (runsItsInput(toks)) markUnread();
                else markUncertain();
            }
        }
        // A group feeds what each command in it prints, and the last one is only a part of that.
        const groupBefore = index > 0 && (places[index - 1].endsCompound || units[index - 1].subshells.delta < 0 || units[index - 1].subshells.braces < 0);
        // echo 'print(1)' | python3 runs python3 -c 'print(1)'. A shell is asked for the text below.
        const reader = shellExecutable(toks[0] ?? '');
        if (posix && precedingOperator === '|' && echoedBefore !== null && !groupBefore && !echoExpands
            && isCodeReader(reader) && !WRAPPED_SHELLS.has(reader) && readsStdinAsCode(toks)) toks = wordsWithInput(toks, echoedBefore) ?? toks;
        // What a < hands over is not on the line to read, so it counts as what a pipe does: fine for
        // a program that takes data and for a loop that reads it, unless something before took code.
        if (readsFile && !(toks[0] === 'done' || takesInputAsData(toks))) markUncertain();
        // So are the words xargs and parallel take from a file: xargs -a flags.txt git push.
        if (readsWordsFromFile(toks) && !takesInputAsData(toks)) markUncertain();
        if (readsFile && stdinCode && (toks[0] === 'done' || unit.subshells.delta < 0)) markUncertain();
        if (readsFile && readsAround && (/^(?:\}|done|esac|fi)$/.test(toks[0] ?? '}') || unit.subshells.delta < 0)) markUnread();
        // Code with a substitution in it was not read to its end: ruby -e "$(curl ...)" runs what
        // curl prints, as curl ... | ruby does, and so does the script of a sed that a pipe feeds.
        if (/\$\(|`/.test(unit.text)) {
            const printed = substitutionSpans(unit.text, posix).map((span) => unit.text.slice(span.start, span.end));
            // What find runs is a command of its own.
            const codes = [toks, ...wrappedCommands(shellExecutable(toks[0] ?? ''), toks.slice(1))].map((words) => interpreterCode(words, false)?.code);
            if (precedingOperator === '|' && /^g?sed$/.test(shellExecutable(toks[0] ?? ''))) codes.push(...collectSedScripts(toks, false).scripts);
            if (codes.some((code) => code && printed.some((text) => code.includes(text)))) markUnread();
        }
        namesGitDirectory ||= GIT_DIRECTORY.test(asWritten(source).replace(SKIPPED_PATHS, ' '))
            || (isFind(toks[0]) && findInGit(toks, unwrapped.cwd).prints.some((file) => !file.state && !file.home));
        const dynamicAimhoomanState = !FILE_READERS.has(shellExecutable(toks[0]))
            && (EXPANDS.test(source) || place.expandedCwd)
            && assigned().state;
        let unitPushedState = redirectInfo.pushedState;
        if (!unitPushedState
            && (mayChangeAimhoomanState(toks, source, unwrapped.cwd, posix) || dynamicAimhoomanState)) {
            commands.push({ verb: 'aimhooman-state', cwd: unwrapped.cwd });
            unitPushedState = true;
        }
        // A word that is all one parameter, element or name the line sets to a value it does not
        // show hands on what set, an array, a loop, a read or a printf -v holds.
        const carries = (word) => /^\$(?:[@*0-9]|\{[@*0-9][^{}]*\})$/.test(word)
            || assigned().valueOf(/^\$(?:([A-Za-z_]\w*)|\{([A-Za-z_]\w*)[^{}]*\})$/.exec(word)?.slice(1).find(Boolean)) === null;
        // Such a word is more than one word where it stands for all that set or an array holds, or
        // where a value with a blank in it is cut: "$1" alone stays one word.
        const spreads = (word) => carries(word) && (/^\$\{?(?:[@*]|\w+\[[@*]\])/.test(word)
            || (assigned().carriesBlank && (cutWhere().all
                || (/^\$\{?\d/.test(word) ? cutWhere().positional : cutWhere().names.has(/[A-Za-z_]\w*/.exec(word)?.[0])))));
        // What a word leaves of a value it rewrites is not on the line, and can be more than the
        // program: ${S%x} of S="aimhooman uninstallx", as the command's word or a launcher's.
        const leftOfAimhooman = posix && (AIMHOOMAN_LAUNCHERS.has(shellExecutable(toks[0])) ? toks : toks.slice(0, 1))
            .find((word) => leavesAimhooman(word, assigned));
        if (leftOfAimhooman) commands.push({ verb: 'aimhooman', subcommand: leftOfAimhooman, profile: null, dynamic: true, cwd: unwrapped.cwd });
        // Such a word can hand aimhooman to the program that runs it: set -- "aimhooman uninstall"; npx $1.
        // It counts where a word that loosens the guard is carried or written beside it, or where
        // a launcher is given another word the line does not show; node --check "$f" is a file.
        const handsAimhooman = (words, strict) => posix && words.some(carries) && assigned().carriesAimhooman
            && (assigned().carriesLoosening || words.some((word) => LOOSENING_WORD.test(word))
                || (strict && words.filter((word) => /[$`*?[{]/.test(word)).length > 1));
        if (AIMHOOMAN_LAUNCHERS.has(shellExecutable(toks[0])) && handsAimhooman(toks.slice(1), true)) {
            commands.push({ verb: 'aimhooman', subcommand: toks.slice(1).find(carries), profile: null, dynamic: true, cwd: unwrapped.cwd });
        }
        // A name the line gives a value is read both ways, as it is written and as that value.
        const byName = namedWords(toks, assigned);
        for (const words of byName.some((word, at) => word !== toks[at]) ? [toks, byName] : [toks]) {
            const admin = aimhoomanInvocation(words);
            if (admin) commands.push({ verb: 'aimhooman', ...admin, cwd: unwrapped.cwd });
        }
        let commandPathDialectUncertain = place.pathDialectUncertain
            || unwrapped.pathDialectUncertain;
        let commandTargetUncertain = targetLost || place.targetUncertain || unwrapped.targetUncertain;
        let commandExplicitTargetOption = unwrapped.explicitTargetOption;
        // Git that a program runs reads these variables too, and nothing here reads the program.
        if (!isGitExecutable(toks[0]) && unwrapped.assignments.some(takesHooksAway)) {
            commands.push({ verb: 'aimhooman-hooks', cwd: unwrapped.cwd });
        }
        inLoop ||= toks[0] === 'done';
        const nested = nestedShellPayload(toks);
        if (nested !== null) {
            const nestedStartupTargetUncertain = nestedShellStartupTargetUncertain(toks);
            const outerTargetEnvironmentRisk = hasCrossTargetEnvironmentRisk(environmentRisk, 'git');
            // sh -c 'rm -rf "$1/hooks"' _ .git: the code is read with what follows it as its $1.
            const code = posix && toks.includes(nested) ? spellArguments(nested, toks.slice(toks.indexOf(nested) + 2)) : nested;
            const parsed = parseGit(code, unwrapped.cwd, { environment: environmentRisk });
            commit ||= parsed.commit;
            noVerify ||= parsed.noVerify;
            bypassHooks ||= parsed.bypassHooks || environmentRisk.length > 0;
            uncertainShell = true;
            loose.uncertain = true;
            pipesBelow ||= Boolean(parsed.pipesIntoCode || parsed.pipesBelow);
            // A group, a loop or a job in it is no more than one on the line, once all of it was read.
            const unread = parsed.opaqueCommitHiding && !parsed.shapeOnly;
            loose.opaque ||= parsed.opaqueCommitHiding || Boolean(parsed.unreadable);
            loose.sink ||= parsed.opaqueSink;
            loose.code ||= unread;
            unreadCode ||= Boolean(parsed.unreadCode);
            if (parsed.readsAround) notesInput();
            setsAlias ||= Boolean(parsed.setsAlias);
            // Its $1 is an argument like that of any other program.
            const given = toks.slice(toks.indexOf(nested) + 1);
            if (toks.includes(nested) && directlyTampersHooks([toks[0], ...given], given.join(' '), unwrapped.cwd)) {
                commands.push({ verb: 'aimhooman-hooks', cwd: unwrapped.cwd });
            }
            namesGitDirectory ||= parsed.namesGitDirectory;
            for (const path of parsed.addPaths) addPaths.push(path);
            const inherit = (candidate) => ({
                ...inEnvironment(candidate, environmentRisk),
                explicitTargetOption: commandExplicitTargetOption
                    || candidate.explicitTargetOption,
                targetUncertain: commandTargetUncertain
                    || nestedStartupTargetUncertain
                    || outerTargetEnvironmentRisk
                    || candidate.targetUncertain,
                pathDialectUncertain: commandPathDialectUncertain
                    || candidate.pathDialectUncertain,
            });
            for (const candidate of parsed.commands) commands.push(inherit(candidate));
            for (const dir of parsed.gitCwds ?? []) gitCwds.add(dir);
            // sh -c 'echo $(git commit ...)' runs that commit as it would outside the payload.
            for (const candidate of parsed.nestedMutations || []) nestedMutations.push(inherit(candidate));
            for (const item of parsed.started ?? []) started.push(item);
            sawAdd ||= parsed.addPaths.length > 0;
            unreadable ||= parsed.unreadable;
            // What the nested shell runs is a prefix to every command after it.
            prefixRisk ||= parsed.prefixRisk;
            prefixHooksRisk ||= parsed.prefixHooksRisk;
            hooksRenewed ||= Boolean(parsed.hooksRenewed);
            if (!parsed.commit) {
                const positional = nestedShellArgumentCommitInvocation(toks, nested, unwrapped.cwd);
                if (positional) {
                    commit = true;
                    commands.push({
                        verb: 'commit',
                        cwd: positional.cwd,
                        noVerify: false,
                        bypassHooks: environmentRisk.length > 0,
                        hooksPathOverride: environmentRisk.some(gitConfigEnvName),
                        futureIndex: true,
                        indirect: true,
                        classification: 'uncertain',
                        environmentRisk,
                        targetEnvironmentRisk: outerTargetEnvironmentRisk,
                        prefixRisk,
                        policyTransitionRisk,
                        explicitTargetOption: commandExplicitTargetOption,
                        targetUncertain: commandTargetUncertain
                            || nestedStartupTargetUncertain
                            || outerTargetEnvironmentRisk
                            || positional.targetUncertain,
                        pathDialectUncertain: commandPathDialectUncertain
                            || positional.pathDialectUncertain,
                    });
                }
            }
            continue;
        }
        if (place.changesDirectory) {
            changedDirectory = true;
            continue;
        }
        // printf -v NAME stores its output in NAME, a value this check never
        // sees. Git runs it when NAME holds a command or Git config. The
        // command still goes on below, where a redirect of it is read.
        const printfName = printfVariable(toks);
        if (printfName !== null) {
            // zsh runs a $(...) inside a subscript, so only a plain name is read.
            for (const risk of assignmentRiskNames([`${printfName}=<unseen>`])) persistentEnvironmentRisk.add(risk);
            if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(printfName)
                || COMMAND_ENVIRONMENT.has(printfName)
                || gitConfigEnvName(printfName)) {
                commands.push(unreadableCommand(place.cwd));
            }
        }
        if (SHELL_CONTROL_DECLARATIONS.has(toks[0])) continue;
        // A shell or interpreter that takes its code from a file made by a process
        // substitution, bash <(...), or reads it from its own input, runs text this
        // parser cannot see.
        if (toks.some((word) => /^[<>]\(/.test(word))
            && toks.some((word) => isCodeReader(shellExecutable(word)))) markUnread();
        if (readsStdinAsCode(toks)) stdinCode = true;
        // A function that the pipe feeds hands it to what is in its body.
        if (runsItsInput(toks) || (precedingOperator === '|' && readsAround && functions.has(toks[0]))) notesInput();
        // echo 'git push --no-verify' > r.sh writes a script that a later unit may
        // run: the file is not there yet for the guard to read, but its text is here.
        const pipedText = precedingOperator === '|' ? echoedBefore : null;
        const pipedFiles = precedingOperator === '|' ? filesBefore : null;
        const pipedWhole = filesWhole && !groupBefore;
        const written = writtenScript(toks, source, unwrapped.cwd, passedOn ?? pipedText, posix);
        if (written) {
            for (const path of written.paths) {
                writtenFiles.set(path, `${writtenFiles.get(path) ?? ''}\n${written.text}`);
                rewritten.delete(path);
            }
        } else if (shellExecutable(toks[0]) === 'tee') {
            for (const word of toks.slice(1)) rewritten.add(placeOf(place.cwd, word));
        }
        if (pipedText !== null && pipelineCommandConsumesCode(toks)) {
            const ran = parseGit(pipedText, unwrapped.cwd, { environment: environmentRisk });
            const counts = ran.commands.filter((candidate) => (skipsGitHooks(candidate) || NOTE_VERBS.has(candidate.verb)) && !candidate.dynamic);
            noteStarted(ran);
            mergeGitRun({ ...ran, unreadable: false, commands: counts.filter((candidate) => candidate.verb !== 'commit') }, unwrapped.cwd);
            // The shell runs a commit where it stands, so its target is known.
            commands.push(...counts.filter((candidate) => candidate.verb === 'commit'));
            if (!ran.unreadCode && !ran.commands.some((candidate) => candidate.unreadable) && !groupBefore && !echoExpands) opened.add(index);
        }
        const fed = stdinScript(toks, source, pipedFiles, posix);
        if (fed) {
            // The shell opens a < file where it stands, before env -C or the like moves the command.
            const paths = unwrapped.cwd === place.cwd ? fed.paths : fed.paths.map((path) => resolveShellPath(place.cwd, path));
            commands.push({ verb: 'script', ...fed, fed: true, paths, cwd: unwrapped.cwd });
            if ((fed.paths !== pipedFiles || pipedWhole) && !paths.some(rewrittenHere)) opened.add(index);
        }
        const unitExec = shellExecutable(toks[0]);
        const relays = unitExec === 'cat' || unitExec === 'tee';
        echoExpands = expandsOutsideQuotes(unit.text) || (relays && pipedText !== null && echoExpands);
        echoedBefore = printedText(toks, posix) ?? passedOn ?? (relays ? pipedText : null);
        // The files cat passes on, or what a < hands any program that relays its input
        // (tee x < r.sh), and a tee after it, for a shell the pipe ends in.
        const relayed = STDIN_RELAYS.has(unitExec) ? inputRedirectTargets(source, { escape: posix }) : [];
        const catFiles = unitExec === 'cat'
            ? [...toks.slice(1).filter((word) => !word.startsWith('-')), ...relayed]
            : relayed;
        filesBefore = catFiles.length ? catFiles : unitExec === 'cat' || unitExec === 'tee' ? pipedFiles : null;
        // sed, head and the others pass on a part of a file, or another text than it holds.
        filesWhole = (unitExec === 'cat' || unitExec === 'tee') && (catFiles.length > 0 || pipedWhole)
            && !toks.slice(1).some((word) => INPUT_NAME.test(word));
        const dynamicName = commandWordExpands(toks[0] ?? '');
        if (toks.length < 2 && !dynamicName) {
            // ./leak.sh or a bare make runs a file of its own.
            const script = toks.length ? executedScript(toks) : null;
            if (script) {
                const { packageDir, ...scriptInfo } = script;
                const scriptCwd = packageDir ? resolveShellPath(unwrapped.cwd, packageDir) : unwrapped.cwd;
                commands.push({ verb: 'script', ...scriptInfo, cwd: scriptCwd });
            }
            if (toks.length && (!READ_ONLY_SHELL_COMMANDS.has(basename(toks[0])) || unitRedirects.length > 0)) {
                prefixIndexMutationRisk ||= !onlyReads(toks) && commandMayReplaceIndex(toks, source);
                prefixHooksRisk ||= prefixTouchesHooks(toks, source, unwrapped.cwd);
                if (!redirectInfo.pushedHooks && directlyTampersHooks(toks, source, unwrapped.cwd)) {
                    commands.push({ verb: 'aimhooman-hooks', cwd: unwrapped.cwd });
                }
                prefixRisk = true;
            }
            continue;
        }
        const g0 = toks[0];
        const targetEnvironmentRisk = hasCrossTargetEnvironmentRisk(environmentRisk, g0);
        if (dynamicName || !isGitExecutable(g0)) {
            if (CURRENT_SHELL_MUTATORS.has(shellExecutable(g0))) markUncertain();
            // The text eval is given is read below, but for what the shell makes of it.
            if (shellExecutable(g0) === 'eval' && toks.some((word) => EXPANDS.test(word))) unreadCode = true;
            const word = dynamicName ? expandedWordRuns(toks, assigned, unwrapped.cwd, wordReads) : null;
            for (const note of word?.notes ?? []) commands.push({ ...note, cwd: unwrapped.cwd });
            const indirect = indirectCommitInvocation(toks, unwrapped.cwd)
                || interpretedCommitInvocation(toks, unwrapped.cwd)
                || (unwrapped.uncertain && possibleGitCommit(words)
                    ? indirectCommitDetails(words, unwrapped.cwd, true)
                    : null);
            let throughProgram = null;
            if (indirect) {
                const indirectTargetEnvironmentRisk = hasCrossTargetEnvironmentRisk(
                    environmentRisk,
                    'git',
                );
                commit = true;
                markUncertain();
                throughProgram = {
                    verb: 'commit',
                    cwd: indirect.cwd,
                    noVerify: false,
                    bypassHooks: environmentRisk.length > 0,
                    hooksPathOverride: environmentRisk.some(gitConfigEnvName),
                    futureIndex: true,
                    indirect: true,
                    classification: 'uncertain',
                    environmentRisk,
                    targetEnvironmentRisk: targetEnvironmentRisk
                        || indirectTargetEnvironmentRisk,
                    prefixRisk,
                    policyTransitionRisk,
                    explicitTargetOption: commandExplicitTargetOption
                        || indirect.explicitTargetOption,
                    targetUncertain: commandTargetUncertain
                        || indirect.targetUncertain,
                    pathDialectUncertain: commandPathDialectUncertain
                        || indirect.pathDialectUncertain,
                };
                commands.push(throughProgram);
            }
            if (!dynamicName && !NON_EXECUTING_COMMANDS.has(shellExecutable(g0))
                && !REMOTE_COMMAND_DRIVERS.has(shellExecutable(g0))) {
                // Any program can run Git: a wrapper such as find -exec, xargs
                // or caffeinate runs the command from its first Git or shell
                // word, su -c and watch a command line, and an interpreter the
                // Git its code spells. That Git is read at a target the program
                // may change. Only a skipped hook counts: Git run with its hooks
                // is no reason to refuse, nor is a loop the wrapper's shell
                // runs, or grep -l "git push" under find.
                const args = toks.slice(1);
                // pnpm in shell mode makes one shell line of all its words, as eval, parallel, trap and watch
                // do. tmux hands a word to a shell or types it into one.
                const wholeLine = ['eval', 'parallel', 'tmux', 'trap', 'watch'].includes(shellExecutable(g0))
                    || (/^pnp[mx]$/.test(shellExecutable(g0)) && args.some((word) => /^(?:-c$|--(?:config\.)?shell-(?:mode|emulator)\b)/.test(word)));
                const texts = args.flatMap((word, index) => {
                    if (!/\s/.test(word)) return [];
                    if (wholeLine || SHELL_LINE_OPTION.test(args[index - 1] ?? '')) return [word];
                    // An editor takes the same behind a +: vim +'!git push'.
                    const attached = /^(?:-\w*c=?|--(?:call|cmd|command)=|\+)/.exec(word);
                    return attached ? [word.slice(attached[0].length)] : [];
                });
                // parallel gives its command the inputs after :::.
                const rest = shellExecutable(g0) === 'parallel' ? args.filter((word) => !/^::::?\+?$/.test(word)) : args;
                const at = rest.findIndex((word) => (
                    isGitExecutable(word)
                    || WRAPPED_SHELLS.has(shellExecutable(word))
                    || WINDOWS_SHELLS.has(shellExecutable(word))
                ));
                if (at >= 0) texts.unshift(rest.slice(at).map(quoteShellWord).join(' '));
                if (runsItsInput(runnersCommand(shellExecutable(g0), args))) notesInput();
                // The wrapper passes its input on to the shell it runs: caffeinate sh < r.sh.
                // xargs and parallel read that input themselves.
                const fedByWrapper = at >= 0 && WRAPPED_SHELLS.has(shellExecutable(rest[at])) && !['parallel', 'xargs'].includes(shellExecutable(g0))
                    ? stdinScript(rest.slice(at), source, pipedFiles, posix)
                    : null;
                if (fedByWrapper) {
                    commands.push({ verb: 'script', ...fedByWrapper, fed: true, cwd: unwrapped.cwd });
                    if ((fedByWrapper.paths !== pipedFiles || pipedWhole) && !fedByWrapper.paths.some(rewrittenHere)) opened.add(index);
                }
                // aimhooman among the words is a command of its own, up to the
                // next one: find -exec aimhooman allow x \;. Its subcommand is the
                // next word, so gh --repo owner/aimhooman --label review is not
                // one, and printed or searched for (xargs echo aimhooman allow) it
                // is only text.
                if (handsAimhooman(rest, false)) {
                    commands.push({ verb: 'aimhooman', subcommand: rest.find(carries), profile: null, dynamic: true, cwd: unwrapped.cwd });
                }
                const byName = namedWords(rest, assigned);
                const adminAt = byName.flatMap((word, index) => (
                    namesAimhooman(word) && !NON_EXECUTING_COMMANDS.has(shellExecutable(byName[index - 1]))
                        && !DIRECTORY_OPTION.test(byName[index - 1] ?? '') ? [index] : []
                ));
                adminAt.forEach((from, next) => {
                    const admin = aimhoomanInvocation(byName.slice(from, adminAt[next + 1]), { adjacent: true });
                    if (admin) commands.push({ verb: 'aimhooman', ...admin, cwd: unwrapped.cwd });
                });
                for (const command of wrappedCommands(shellExecutable(g0), args)) texts.push(command.map(quoteShellWord).join(' '));
                // make runs each line of a recipe as SHELL -c line: what SHELL= is given is a command line.
                if (SHELL_CODE_PROGRAMS.has(shellExecutable(g0))) {
                    texts.push(...args.flatMap((word) => /^SHELL=([^]*\s[^]*)$/.exec(word)?.[1] ?? []));
                }
                // Another program hands a command to a shell in a form of its own.
                for (const text of [...texts]) {
                    const escaped = commandEscapes(text);
                    if (escaped !== text) texts.push(escaped);
                }
                // A word the shell expands can be Git here too: xargs $(which git) push --no-verify.
                const expands = args.findIndex((word) => /[$`]/.test(word));
                if (expands >= 0) {
                    const [, ...after] = wholeCommandWord(args.slice(expands));
                    const ran = parseGit(['git', ...after].map(quoteShellWord).join(' '), unwrapped.cwd);
                    mergeGitRun({ commands: guardTamperNotes(ran) }, unwrapped.cwd);
                }
                const winPayload = windowsShellPayload(shellExecutable(g0), args);
                if (winPayload) {
                    const ran = parseGit(winPayload, unwrapped.cwd, { posix: false, environment: environmentRisk });
                    noteStarted(ran, { posix: false });
                    mergeGitRun({
                        ...ran,
                        unreadable: false,
                        commands: ran.commands.filter((candidate) => (skipsGitHooks(candidate) || NOTE_VERBS.has(candidate.verb)) && !candidate.dynamic),
                    }, unwrapped.cwd);
                }
                const program = interpreterCode(toks);
                // The code make is given is a makefile like the one it reads.
                const makefile = program && SHELL_CODE_PROGRAMS.has(shellExecutable(g0)) ? { inline: [program.code] } : null;
                if (program && !makefile && CODE_RUNS_COMMANDS.test(program.code)) {
                    texts.push(...embeddedGitTexts([program.code, ...program.rest].join(' ')));
                }
                const script = executedScript(toks);
                if (script) {
                    const { packageDir, ...scriptInfo } = script;
                    const scriptCwd = packageDir ? resolveShellPath(unwrapped.cwd, packageDir) : unwrapped.cwd;
                    commands.push({ verb: 'script', ...scriptInfo, ...makefile, fed: SOURCES_A_FILE.has(shellExecutable(g0)), cwd: scriptCwd });
                }
                const environment = shellExecutable(g0) === 'trap' ? unique([...environmentRisk, ...namedRisks()]) : environmentRisk;
                // {} is a path like any other to find, and stands here for those the others add.
                const paths = ['fd', 'fdfind', 'parallel', 'xargs'].includes(shellExecutable(g0)) ? ['{}'] : [];
                for (const text of texts) {
                    const ran = parseGit(text, unwrapped.cwd, { environment });
                    noteStarted(ran, { paths });
                    const counts = ran.commands.filter((candidate) => (
                        (skipsGitHooks(candidate) || NOTE_VERBS.has(candidate.verb)) && !candidate.dynamic
                    ) || (wholeLine && candidate.unreadable));
                    // The commit noted above is this one: what skips its hooks is a mark on it.
                    const commits = throughProgram ? counts.filter((candidate) => candidate.verb === 'commit') : [];
                    for (const mark of ['noVerify', 'bypassHooks', 'hooksPathOverride']) {
                        if (commits.some((candidate) => candidate[mark])) throughProgram[mark] = true;
                    }
                    mergeGitRun({ ...ran, unreadable: false, commands: counts.filter((candidate) => !commits.includes(candidate)) }, unwrapped.cwd);
                }
            } else if (dynamicName && !indirect) {
                if (word.payload !== null) {
                    const ran = parseGit(word.payload, unwrapped.cwd, { environment: environmentRisk });
                    noteStarted(ran);
                    mergeGitRun({
                        ...ran,
                        unreadable: false,
                        commands: ran.commands.filter((candidate) => (
                            (skipsGitHooks(candidate) || NOTE_VERBS.has(candidate.verb)) && !candidate.dynamic
                        )),
                    }, unwrapped.cwd);
                }
                if (word.mayRunGit) {
                    // The expanded name can be Git with arguments this check
                    // cannot read.
                    markUncertain();
                    commands.push(unreadableCommand(unwrapped.cwd));
                }
            }
            // echo and printf only read, unless the line writes their output
            // to a file: `echo ... >> .git/config` repoints the hooks.
            if ((!READ_ONLY_SHELL_COMMANDS.has(basename(g0)) || unitRedirects.length > 0)
                && !PASSTHROUGH_PREFIX_EXECUTORS.has(shellExecutable(g0))) {
                prefixIndexMutationRisk ||= !onlyReads(toks) && commandMayReplaceIndex(toks, source);
                prefixHooksRisk ||= prefixTouchesHooks(toks, source, unwrapped.cwd);
                if (!redirectInfo.pushedHooks && directlyTampersHooks(toks, source, unwrapped.cwd)) {
                    commands.push({ verb: 'aimhooman-hooks', cwd: unwrapped.cwd });
                }
                prefixRisk = true;
                if (CURRENT_SHELL_MUTATORS.has(shellExecutable(g0)) || definesFunction) targetLost = true;
            }
            continue;
        }
        let i = 1;
        let cwd = unwrapped.cwd;
        let commandBypass = environmentRisk.length > 0;
        let commandHooksPathOverride = environmentRisk.some(gitConfigEnvName);
        let commandTargetEnvironmentRisk = targetEnvironmentRisk;
        let aliasResolutionRisk = !canResolveGitAlias(g0);
        let inlineAliasRisk = false;
        let commandConfigIncludeRisk = false;
        let unknownGlobalOption = false;
        let unseenConfig = null;
        const configRuns = [];
        let workTree = null;
        const setting = (text, fromEnvironment = false) => {
            const key = text.split('=', 1)[0];
            // A command-valued key read from the environment is a command this check cannot see.
            if (fromEnvironment) unknownGlobalOption ||= commandConfigKey(key);
            else configRuns.push(...configCommands(text));
            unseenConfig ||= unseenConfigKey(text);
            if (/^(?:include\.path|includeif\.)/i.test(key)) commandConfigIncludeRisk = true;
            if (hookAffectingConfig(text)) commandBypass = true;
            if (hooksPathOverrideConfig(text)) commandHooksPathOverride = true;
            if (aliasAffectingConfig(text)) {
                aliasResolutionRisk = true;
                inlineAliasRisk = true;
            }
            if (/^core\.worktree$/i.test(key)) workTree = `${fromEnvironment ? '$' : ''}${text.slice(key.length + 1)}`;
        };
        while (i < toks.length && toks[i].startsWith('-')) {
            const option = toks[i];
            if (option === '-C' && toks[i + 1]) {
                commandExplicitTargetOption = true;
                commandTargetUncertain ||= shellPathHasExpansion(toks[i + 1]);
                commandPathDialectUncertain ||= shellPathIsAmbiguous(toks[i + 1]);
                cwd = resolveShellPath(cwd, toks[i + 1]);
                i += 2;
            } else if (option.startsWith('-C') && option.length > 2) {
                commandExplicitTargetOption = true;
                const target = option.slice(2);
                commandTargetUncertain ||= shellPathHasExpansion(target);
                commandPathDialectUncertain ||= shellPathIsAmbiguous(target);
                cwd = resolveShellPath(cwd, target);
                i += 1;
            } else if (option === '-c' && toks[i + 1]) {
                setting(toks[i + 1]);
                i += 2;
            } else if (option.startsWith('-c') && option.length > 2) {
                setting(option.slice(2));
                i += 1;
            } else if (option === '--config-env' && toks[i + 1]) {
                setting(toks[i + 1], true);
                i += 2;
            } else if (option.startsWith('--config-env=')) {
                setting(option.slice('--config-env='.length), true);
                i += 1;
            } else if (option === '--git-dir' && toks[i + 1]) {
                commandExplicitTargetOption = true;
                commandTargetUncertain ||= shellPathHasExpansion(toks[i + 1]);
                commandPathDialectUncertain ||= shellPathIsAmbiguous(toks[i + 1]);
                const gitDir = resolveShellPath(cwd, toks[i + 1]);
                cwd = basename(gitDir) === '.git' ? dirname(gitDir) : gitDir;
                i += 2;
            } else if (option.startsWith('--git-dir=')) {
                commandExplicitTargetOption = true;
                const target = option.slice('--git-dir='.length);
                commandTargetUncertain ||= shellPathHasExpansion(target);
                commandPathDialectUncertain ||= shellPathIsAmbiguous(target);
                const gitDir = resolveShellPath(cwd, target);
                cwd = basename(gitDir) === '.git' ? dirname(gitDir) : gitDir;
                i += 1;
            } else if (option === '--work-tree' && toks[i + 1]) {
                commandExplicitTargetOption = true;
                // --work-tree does not select Git's index, hooks, or policy
                // repository. This single-cwd model cannot safely represent a
                // split git-dir/worktree target, so guarded operations fail closed.
                commandTargetUncertain = true;
                workTree = toks[i + 1];
                commandPathDialectUncertain ||= shellPathIsAmbiguous(workTree);
                i += 2;
            } else if (option.startsWith('--work-tree=')) {
                commandExplicitTargetOption = true;
                workTree = option.slice('--work-tree='.length);
                commandTargetUncertain = true;
                commandPathDialectUncertain ||= shellPathIsAmbiguous(workTree);
                i += 1;
            } else if (option.startsWith('--exec-path=')) {
                commandBypass = true;
                if (!environmentRisk.includes('GIT_EXEC_PATH')) environmentRisk.push('GIT_EXEC_PATH');
                commandTargetEnvironmentRisk = true;
                commandTargetUncertain = true;
                i += 1;
            } else if (GIT_GLOBAL_VALUE_OPTIONS.has(option)) {
                i += 2;
            } else {
                // An option this parser does not know may take a value, and
                // then the next word is not the subcommand git runs.
                unknownGlobalOption ||= !GIT_GLOBAL_OPTIONS.has(option.split('=', 1)[0]);
                i += 1;
            }
        }
        gitCwds.add(cwd);
        const commandConfigRisk = commandConfigIncludeRisk
            || environmentRisk.some((name) => name === 'GIT_DIR' || /^GIT_CONFIG(?:_.*)?$/.test(name));
        if (unseenConfig) {
            // Whatever the subcommand, even git ls-remote: Git runs it.
            commands.push({
                verb: 'unknown',
                subcommand: toks[i] ?? '',
                args: toks.slice(i + 1),
                cwd,
                bypassHooks: true,
                hooksPathOverride: true,
                runsConfigCommand: unseenConfig,
                environmentRisk,
                targetEnvironmentRisk: commandTargetEnvironmentRisk,
                configRisk: commandConfigRisk,
                prefixRisk,
                policyTransitionRisk,
                explicitTargetOption: commandExplicitTargetOption,
                targetUncertain: true,
                pathDialectUncertain: commandPathDialectUncertain,
                classification: 'unknown',
            });
            prefixRisk = true;
            prefixHooksRisk = true;
            policyTransitionRisk = true;
            continue;
        }
        if (unknownGlobalOption) {
            commands.push({
                verb: 'unknown',
                subcommand: toks[i] ?? '',
                args: toks.slice(i + 1),
                cwd,
                bypassHooks: commandBypass,
                hooksPathOverride: commandHooksPathOverride,
                environmentRisk,
                targetEnvironmentRisk: commandTargetEnvironmentRisk,
                configRisk: commandConfigRisk,
                prefixRisk,
                policyTransitionRisk,
                explicitTargetOption: commandExplicitTargetOption,
                targetUncertain: true,
                pathDialectUncertain: commandPathDialectUncertain,
                classification: 'unknown',
            });
            policyTransitionRisk = true;
            continue;
        }
        if (i >= toks.length) {
            if (commandConfigRisk) {
                commands.push({
                    verb: 'unknown',
                    subcommand: '',
                    args: [],
                    cwd,
                    bypassHooks: commandBypass,
                    hooksPathOverride: commandHooksPathOverride,
                    environmentRisk,
                    targetEnvironmentRisk: commandTargetEnvironmentRisk,
                    configRisk: true,
                    prefixRisk,
                    policyTransitionRisk,
                    explicitTargetOption: commandExplicitTargetOption,
                    targetUncertain: commandTargetUncertain,
                    pathDialectUncertain: commandPathDialectUncertain,
                    classification: 'unknown',
                });
            }
            continue;
        }
        const verb = gitVerb(toks[i]);
        const verbArgs = toks.slice(i + 1);
        // A work tree inside .git holds the hooks as files Git checks out and cleans up.
        const outputs = [...gitWrites(verb, verbArgs), ...(workTree ? [workTree] : [])];
        if ((outputs.length && directlyTampersHooks(['rm', ...outputs], outputs.join(' '), cwd))
            || (environmentRisk.includes('GIT_WORK_TREE') && (assigned().paths || assigned().workTree))) {
            commands.push({ verb: 'aimhooman-hooks', cwd });
        }
        // A custom receive-pack can turn a seemingly remote push into a local
        // receive-pack invocation whose hook path is outside the command we
        // inspected. Treat that explicit indirection like a hook override.
        commandBypass ||= gitCommandMayBypassRefGuard(verb, verbArgs);
        // The input of git tag -F - is a message. That of another command that moves refs may
        // tell it which, as update-ref --stdin does.
        if (passedOn !== null && verb !== 'commit' && (GIT_REF_MUTATION_COMMANDS.has(verb) || verb === 'fast-import')
            && !/(?:^| )(?:-F ?|--file[ =])-(?: |$)/.test(verbArgs.join(' '))) markUncertain();
        // These commands can change the index before a later commit in the same
        // shell command. The current staged snapshot is therefore not the index
        // the commit will use, even when no literal `git add` appeared.
        if (gitIndexMutationRisk(verb, verbArgs)) sawAdd = true;
        // If what Git runs for this command touches the hooks, it does so
        // before Git's own remaining ref updates.
        const gitRun = [
            gitRunPayload(verb, verbArgs),
            ...configRuns,
            ...environmentCommands(unwrapped.assignments),
        ].filter((text) => text !== null);
        const ran = gitRun.length ? parseGit(gitRun.join('\n'), cwd, { environment: environmentRisk }) : null;
        if (ran?.prefixHooksRisk || ran?.hooksRenewed) {
            prefixRisk = true;
            prefixHooksRisk = true;
        }
        if (uncertainShell && /\$\(|`/.test(verb)) {
            commit = true;
            bypassHooks ||= commandBypass;
            commands.push({
                verb: 'commit',
                cwd,
                noVerify: false,
                bypassHooks: commandBypass,
                hooksPathOverride: commandHooksPathOverride,
                futureIndex: true,
                indirect: true,
                classification: 'uncertain',
                environmentRisk,
                targetEnvironmentRisk: commandTargetEnvironmentRisk,
                prefixRisk,
                policyTransitionRisk,
                explicitTargetOption: commandExplicitTargetOption,
                targetUncertain: commandTargetUncertain,
                pathDialectUncertain: commandPathDialectUncertain,
            });
            policyTransitionRisk = true;
            continue;
        }
        if (verb === 'commit') {
            commit = true;
            const commitOptions = inspectCommitOptions(verbArgs);
            const commandNoVerify = commitOptions.noVerify;
            noVerify ||= commandNoVerify;
            bypassHooks ||= commandBypass;
            const futureIndex = sawAdd || commitOptions.futureIndex || prefixIndexMutationRisk;
            commands.push({
                verb,
                args: verbArgs,
                cwd,
                noVerify: commandNoVerify,
                bypassHooks: commandBypass,
                hooksPathOverride: commandHooksPathOverride,
                futureIndex,
                optionsUncertain: commitOptions.substituted,
                editorRisk: commitOptions.editorRisk,
                classification: uncertainShell || commitOptions.uncertain
                    ? 'uncertain'
                    : commandNoVerify || commandBypass
                        ? 'bypass'
                        : futureIndex
                            ? 'future-index'
                            : 'direct',
                environmentRisk,
                targetEnvironmentRisk: commandTargetEnvironmentRisk,
                configRisk: commandConfigRisk,
                prefixRisk,
                indexMutationRisk: prefixIndexMutationRisk,
                policyTransitionRisk,
                explicitTargetOption: commandExplicitTargetOption,
                targetUncertain: commandTargetUncertain,
                pathDialectUncertain: commandPathDialectUncertain,
            });
            policyTransitionRisk ||= raisesPolicyTransitionRisk(verb, verbArgs);
        }
        else if (verb === 'add') {
            const paths = verbArgs.filter((t) => !t.startsWith('-'));
            for (const path of paths) addPaths.push(path);
            commands.push({
                verb,
                args: verbArgs,
                cwd,
                addPaths: paths,
                environmentRisk,
                targetEnvironmentRisk: commandTargetEnvironmentRisk,
                configRisk: commandConfigRisk,
                explicitTargetOption: commandExplicitTargetOption,
                targetUncertain: commandTargetUncertain,
                pathDialectUncertain: commandPathDialectUncertain,
            });
            sawAdd = true;
        } else if (verb === 'config') {
            // One word that is cut can be a key and its value: set -- "core.hooksPath /dev/null"; git config $1.
            const readsOnly = () => {
                const parsed = parseGitConfigArgs(verbArgs);
                return parsed.leadingReadOnlyFlag || GIT_CONFIG_READONLY_SUBCOMMANDS.has(parsed.subcommand);
            };
            if (gitConfigMayMutate(verbArgs) || (posix && verbArgs.some(spreads) && assigned().carriesHooks && !readsOnly())) {
                prefixRisk = true;
                const risk = gitConfigHookRisk(verbArgs, toks, source, cwd, posix);
                const { subcommand, positionals } = parseGitConfigArgs(verbArgs);
                const key = positionals[subcommand ? 1 : 0];
                // An alias, a file that can hold one, a key the line does not show, or none in an editor.
                setsAlias ||= key === undefined || dynamicConfigKey(key)
                    || positionals.some((word) => /^(?:alias|include(?:if)?)(?:\.|$)/i.test(word));
                const dynamicHookConfig = (verbArgs.some((arg) => /[$`]/.test(arg)) && assigned().hooks)
                    || (dynamicConfigKey(key) && assigned().namesHooksPath);
                prefixHooksRisk ||= risk.touches || dynamicHookConfig;
                if (risk.tampers || dynamicHookConfig) commands.push({ verb: 'aimhooman-hooks', cwd });
                if (!unitPushedState && gitConfigStateRisk(verbArgs, cwd)) {
                    commands.push({ verb: 'aimhooman-state', cwd });
                    unitPushedState = true;
                }
            }
            if (commandConfigRisk) {
                commands.push({
                    verb,
                    args: verbArgs,
                    cwd,
                    bypassHooks: commandBypass,
                    hooksPathOverride: commandHooksPathOverride,
                    environmentRisk,
                    targetEnvironmentRisk: commandTargetEnvironmentRisk,
                    configRisk: true,
                    explicitTargetOption: commandExplicitTargetOption,
                    targetUncertain: commandTargetUncertain,
                    pathDialectUncertain: commandPathDialectUncertain,
                    classification: 'read',
                });
            }
        } else if (verb === 'init') {
            // init copies the hook templates into the hooks directory, and
            // --separate-git-dir moves the directory itself, so the hooks read
            // here are not necessarily the ones the commit runs.
            prefixRisk = true;
            hooksRenewed = true;
            if (commandConfigRisk) {
                commands.push({
                    verb,
                    args: verbArgs,
                    cwd,
                    bypassHooks: commandBypass,
                    hooksPathOverride: commandHooksPathOverride,
                    environmentRisk,
                    targetEnvironmentRisk: commandTargetEnvironmentRisk,
                    configRisk: true,
                    explicitTargetOption: commandExplicitTargetOption,
                    targetUncertain: commandTargetUncertain,
                    pathDialectUncertain: commandPathDialectUncertain,
                    classification: 'read',
                });
            }
        } else if (!knownGit(verb)) {
            commands.push({
                verb: 'unknown',
                subcommand: verb,
                args: verbArgs,
                cwd,
                bypassHooks: commandBypass,
                environmentRisk,
                targetEnvironmentRisk: commandTargetEnvironmentRisk,
                configRisk: commandConfigRisk,
                prefixRisk,
                policyTransitionRisk,
                aliasResolutionRisk,
                inlineAliasRisk,
                explicitTargetOption: commandExplicitTargetOption,
                targetUncertain: commandTargetUncertain,
                pathDialectUncertain: commandPathDialectUncertain,
                classification: 'unknown',
            });
            policyTransitionRisk ||= raisesPolicyTransitionRisk(verb, verbArgs);
        } else if (GIT_POLICY_TRANSITION_COMMANDS.has(verb)
            || GIT_REF_MUTATION_COMMANDS.has(verb)) {
            const skip = hookSkipOptions(verb, verbArgs);
            // A value the line sets and then trims, cuts or rewrites in a word of the command is
            // not the value it shows: X=--no-verify_ and "${X%_}". An option needs a dash from
            // the value or the word, or the value of another name: ${!X}.
            const rewritten = verbArgs.some((arg) => [...arg.matchAll(REWRITTEN_NAME)].some((found) => {
                const value = assigned().valueOf(found[1] ?? found[2] ?? found[3]);
                return value !== undefined && (found[1] !== undefined || value === null || `${value}${arg}`.includes('-'));
            }));
            commands.push({
                verb,
                args: verbArgs,
                cwd,
                rewrittenValue: rewritten,
                noVerify: skip.noVerify,
                noVerifyGuessed: skip.guessed,
                bypassHooks: commandBypass,
                hooksPathOverride: commandHooksPathOverride,
                environmentRisk,
                targetEnvironmentRisk: commandTargetEnvironmentRisk,
                configRisk: commandConfigRisk,
                prefixRisk,
                policyTransitionRisk,
                explicitTargetOption: commandExplicitTargetOption,
                targetUncertain: commandTargetUncertain,
                pathDialectUncertain: commandPathDialectUncertain,
                expansionMaySkipHooks: skip.expanded,
                classification: skip.uncertain || (verb === 'push' && rewritten) ? 'uncertain' : 'mutation',
            });
            policyTransitionRisk ||= raisesPolicyTransitionRisk(verb, verbArgs);
        } else if (commandConfigRisk) {
            commands.push({
                verb,
                args: verbArgs,
                cwd,
                bypassHooks: commandBypass,
                hooksPathOverride: commandHooksPathOverride,
                environmentRisk,
                targetEnvironmentRisk: commandTargetEnvironmentRisk,
                configRisk: true,
                explicitTargetOption: commandExplicitTargetOption,
                targetUncertain: commandTargetUncertain,
                pathDialectUncertain: commandPathDialectUncertain,
                classification: 'read',
            });
        }
        // git submodule foreach git pull runs with each submodule's own hooks.
        if (ran) {
            mergeGitRun(verb === 'submodule'
                ? { ...ran, commands: ran.commands.filter((candidate) => candidate.verb === 'commit' || skipsGitHooks(candidate) || NOTE_VERBS.has(candidate.verb)) }
                : ran, cwd);
        }
    }
    // A name the line gives a value is read both ways: as it is written, above, and here as that
    // value. This reading adds what takes the guard away, and Git that skips a hook.
    if (second?.over) {
        markUncertain();
        commands.push(unreadableCommand(initialCwd));
    } else if (second) {
        // With IFS given another character the values are read as the words it cuts them into
        // as well: zsh cuts none, and a value in double quotes stays whole in any shell.
        const cut = cutAt ? valuesWritten(command, (value) => value.replace(new RegExp(`[${cutAt.replace(/[\\\]^-]/g, '\\$&')}]+`, 'g'), ' ')).text : command;
        for (const written of unique([second.text, cut])) {
            if (written === command) continue;
            // An expansion that is left in this text is one of a value the line does not show.
            writtenInSecond = new Set();
            const ran = parseGitNested(written, initialCwd, posix, environment);
            writtenInSecond = second.names;
            writtenOut = known;
            // A value holds no operator, so this text has the pipes of the line and no other: one
            // that feeds code nothing read there feeds it here. S=e; ls | sed $S is ls | sed e.
            if (ran.pipesIntoCode || (ran.pipesBelow && !pipesBelow)) {
                markUncertain();
                unreadCode ||= ran.unreadCode;
                prefixRisk = true;
            }
            // Git that skips its hooks here is the Git read above, where both readings find the
            // same commands. Where they find it in the same place too, it takes that one's place
            // and is judged like the option written out. Elsewhere the one above is marked, and
            // keeps what it does not know: a directory that came through a name.
            const here = commands.flatMap((candidate, at) => (NOTE_VERBS.has(candidate.verb) ? [] : at));
            const there = ran.commands.filter((candidate) => !NOTE_VERBS.has(candidate.verb));
            const same = here.length === there.length && here.every((at, nth) => commands[at].verb === there[nth].verb);
            for (const [nth, candidate] of (same ? there : []).entries()) {
                if (!skipsGitHooks(candidate)) continue;
                const asWritten = commands[here[nth]];
                if (!asWritten.targetUncertain && asWritten.cwd === candidate.cwd && cutAt === '') commands[here[nth]] = candidate;
                else {
                    for (const mark of ['noVerify', 'bypassHooks', 'hooksPathOverride']) asWritten[mark] ||= Boolean(candidate[mark]);
                    if (candidate.noVerify && !candidate.noVerifyGuessed) asWritten.noVerifyGuessed = false;
                }
                if (candidate.verb === 'commit') {
                    noVerify ||= Boolean(candidate.noVerify);
                    bypassHooks ||= Boolean(candidate.bypassHooks);
                }
            }
            mergeGitRun({ gitCwds: ran.gitCwds, commands: guardTamperNotes(ran, true).filter((candidate) => !same || NOTE_VERBS.has(candidate.verb)) }, initialCwd);
        }
    }
    // What bash can run from a kept subscript adds the same, each piece read by itself: the text
    // may as well be code for another program, so nothing else in it counts.
    for (const code of posix ? keptSubscripts(command) : []) {
        const ran = parseGitNested(code, initialCwd, posix, environment);
        mergeGitRun({ gitCwds: ran.gitCwds, commands: guardTamperNotes(ran, true) }, initialCwd);
    }
    // printf, echo -e and the strings of most languages take \x2e, \056 and \u002e for the
    // character. With those that spell a part of a name written out, the line adds the same.
    if (posix && parseDepth === 1 && command.includes('\\')) {
        const spelledOut = command.replace(ESCAPED_CHARACTER, (all, hex, wide, octal) => {
            const char = String.fromCodePoint(parseInt(hex ?? wide ?? octal, octal ? 8 : 16));
            return /[\w./~-]/.test(char) ? char : all;
        });
        if (spelledOut !== command) {
            const ran = parseGitNested(spelledOut, initialCwd, posix, environment);
            mergeGitRun({ gitCwds: ran.gitCwds, commands: guardTamperNotes(ran, true) }, initialCwd);
        }
    }
    // zsh reads a ( ) glued into a bare word as a part of its pattern: .g(i)t is .git, and so is
    // .(git|svn). With each such group as the * it can be, the line adds the same, and so does
    // code it hands to a shell.
    if (posix && !groupsAreGlobs && withGroupsAsGlobs(command) !== command) {
        groupsAreGlobs = true;
        try {
            const ran = parseGitNested(command, initialCwd, posix, environment);
            mergeGitRun({ gitCwds: ran.gitCwds, commands: guardTamperNotes(ran, true) }, initialCwd);
        } finally {
            groupsAreGlobs = false;
        }
    }
    // A function runs where it is called, and was read where it is written.
    if (changedDirectory && definesFunction) loose.code = true;
    if (posix && loose.opaque && !loose.code) {
        loose.code = opensGroupLater(maskSubstitutions(cmd, substitutions));
        unreadCode ||= loose.code;
    }
    unreadCode ||= loose.code && [...runsInput].some((at) => !opened.has(at));
    closeUnit();
    // A commit found below in the text of a function or of what a pipe feeds runs later, too.
    loopRisk.push(...persistentEnvironmentRisk);
    unitRunsLater = definesFunction ? 'function' : inLoop ? [...persistentEnvironmentRisk] : null;
    const indirectCommits = [
        ...pipedShellCommitInvocations(unitCmd, initialCwd),
        ...calledFunctionCommits(cmd, initialCwd),
    ];
    for (const indirect of indirectCommits) {
        const indirectBypass = Boolean(
            indirect.bypassHooks || indirect.environmentRisk?.length,
        );
        commit = true;
        markUncertain();
        bypassHooks ||= indirectBypass;
        commands.push({
            verb: 'commit',
            cwd: indirect.cwd,
            noVerify: false,
            bypassHooks: indirectBypass,
            futureIndex: true,
            indirect: true,
            classification: 'uncertain',
            environmentRisk: indirect.environmentRisk || [],
            targetEnvironmentRisk: indirect.targetEnvironmentRisk || false,
            prefixRisk,
            policyTransitionRisk,
            explicitTargetOption: indirect.explicitTargetOption || false,
            targetUncertain: indirect.targetUncertain,
            pathDialectUncertain: indirect.pathDialectUncertain,
        });
    }
    closeUnit();
    // The next round of a loop runs with what the one before it exported. A script and code that
    // was not read are no Git to run with a variable.
    const functionRisk = unique([...persistentEnvironmentRisk, ...(definesFunction ? namedRisks() : [])]);
    const reached = commands.map((candidate) => (NOTE_VERBS.has(candidate.verb) || candidate.unreadable
        ? candidate
        : inEnvironment(candidate, runLater.get(candidate) === 'function' ? functionRisk : runLater.get(candidate) ?? [])));
    const classification = !commit
        ? 'none'
        : uncertainShell
            ? 'uncertain'
            : noVerify || bypassHooks
                ? 'bypass'
                : commands.some((candidate) => candidate.verb === 'commit' && candidate.futureIndex)
                    ? 'future-index'
                    : 'direct';
    // opaqueCommitHiding narrows uncertainShell to uncertainty that can hide or
    // feed a commit (subshells, substitution, script-feeds, code-executing or
    // unlisted pipe segments). A bare pipeline of known read-only commands
    // (gh ... | tail) cannot, so it is not treated as a potential commit.
    const opaqueCommitHiding = (loose.opaque || (loose.redirectOnly && prefixIndexRedirectRisk))
        && (prefixIndexRedirectRisk || !benignReadOnlyPipeline(looseCmd));
    return {
        commit,
        noVerify,
        bypassHooks,
        uncertainShell: loose.uncertain,
        // Code the line runs that nothing here read: a pipe into a shell or an
        // interpreter, a script fed to one, a background job, eval, a payload that
        // would not parse. A redirect, a pipe into a text filter, a group, a loop
        // and a substitution that was read are not.
        hiddenCode: loose.sink,
        unreadCode,
        readsAround,
        setsAlias,
        pipesIntoCode,
        pipesBelow,
        // Opaque only in its shape: programs piped into text filters, a group, a loop, a
        // background job or a substitution, each of whose commands was read. That lends
        // them nothing they lack alone, so it is not a reason to refuse a line that holds no
        // Git command. A loop or a substitution can also hand a path to a command that
        // does not name it, so beyond a plain pipeline no word may name the .git directory.
        shapeOnly: loose.opaque && !loose.code && !prefixHooksRisk && !prefixIndexMutationRisk && !pipesIntoGitViaXargs(looseCmd)
            && (!namesGitDirectory || (!loose.sink && !containsOpaquePipeLexeme(looseCmd) && !hasShellControlWord(looseCmd))),
        namesGitDirectory,
        opaqueCommitHiding,
        opaqueSink: opaqueCommitHiding && (loose.sink || loose.redirectOnly),
        stdinCode,
        classification,
        environmentRisk: unique(reached.flatMap((candidate) => candidate.environmentRisk || [])),
        prefixRisk,
        prefixHooksRisk,
        hooksRenewed,
        unreadable,
        addPaths,
        gitCwds: [...gitCwds],
        commands: reached,
        // What the line exports reaches a substitution that runs after it.
        nestedMutations: nestedMutations.map((candidate) => (
            inEnvironment({ ...candidate, shapeRisk: candidate.shapeRisk || shapeAround(), hiddenCode: candidate.hiddenCode || loose.sink }, functionRisk)
        )),
        started,
    };
}

const READ_ONLY_SHELL_COMMANDS = new Set(['echo', 'printf', 'pwd', 'test', 'true', '[']);

const SHELL_CONTROL_PREFIXES = new Set([
    '!', 'if', 'then', 'elif', 'else', 'while', 'until', 'do',
]);

const SHELL_CONTROL_WORDS = new Set([
    ...SHELL_CONTROL_PREFIXES,
    'case', 'esac', 'fi', 'for', 'function', 'done', 'select',
]);

const SHELL_CONTROL_DECLARATIONS = new Set([
    'case', 'done', 'esac', 'fi', 'for', 'function', 'select',
]);

const OPENS_COMPOUND = new Set(['case', 'for', 'foreach', 'if', 'select', 'until', 'while']);
const INSIDE_COMPOUND = new Set(['do', 'elif', 'else', 'then']);
const LOOP_WORDS = new Set(['for', 'foreach', 'repeat', 'select', 'until', 'while']);

const CURRENT_SHELL_MUTATORS = new Set([
    '.', 'alias', 'autoload', 'enable', 'eval', 'hash', 'rehash', 'setopt',
    'source', 'unalias', 'unfunction',
]);

// Whether a word opens a compound command, which time runs as it runs a simple one.
function opensCompound(word) {
    return /^[({]/.test(word ?? '') || SHELL_CONTROL_WORDS.has(word);
}

// A compound shell segment such as `then git commit` is still tokenized as a
// command whose first word is `then`. Strip only reserved prefixes that can be
// followed by an executable command. The whole input remains uncertain so
// strict denies it, while clean/compliance can inspect the surfaced commit's
// staged content before a host allows execution.
export function unwrapShellControl(input) {
    const tokens = [...input];
    const keywords = [];
    for (;;) {
        let count;
        if (SHELL_CONTROL_PREFIXES.has(tokens[0])) {
            count = 1;
        } else if (tokens[0] === 'case' && (tokens[2] === 'in' || tokens[2] === '{')) {
            // case WORD in PATTERN) COMMAND runs the command like any other. ksh and zsh take a { too.
            count = 3;
        } else if (tokens.length > 1 && /^\(?[^()]*\)$/.test(tokens[0])) {
            // A case pattern such as a), *) or x|y) ahead of its command.
            count = 1;
        } else if (tokens[0] === 'time') {
            // No program is named time where a compound command, an assignment or a builtin that
            // changes the shell follows: time set -- a b sets $1 here. The last two are no nesting.
            const at = tokens[1] === '-p' ? 2 : 1;
            if (isAssignment(tokens[at]) || CHANGES_THE_SHELL.has(tokens[at])) {
                tokens.splice(0, at);
                continue;
            }
            if (!opensCompound(tokens[at])) break;
            count = at;
        } else break;
        keywords.push(tokens.splice(0, count)[0]);
    }
    return { tokens, keywords };
}

// A cd is left out: where time is a program, as in some sh, the line stays where it is.
const CHANGES_THE_SHELL = new Set([
    ...CURRENT_SHELL_MUTATORS, 'declare', 'export', 'local', 'mapfile', 'printf', 'read', 'readarray', 'readonly',
    'set', 'shift', 'trap', 'typeset', 'unset',
]);

// The guard's own notes among the commands of a line: a script it is to read, an
// aimhooman command, a write into its state. They are not Git, and a line that
// holds only these has no Git command in it.
const NOTE_VERBS = new Set(['aimhooman', 'aimhooman-state', 'aimhooman-hooks', 'script']);

export function hasGitCandidate(commands) {
    return commands.some((candidate) => !NOTE_VERBS.has(candidate.verb));
}

// What a nested parse hands back to the line around it: Git that skips or
// repoints the hooks, a command Git runs from a setting, aimhooman commands that
// loosen the policy, and scripts, which are read. Git run with its hooks is no
// reason to refuse.
function runsBeyondTheLine(candidate) {
    return skipsGitHooks(candidate)
        || Boolean(candidate.runsConfigCommand)
        || Boolean(candidate.configRisk)
        || NOTE_VERBS.has(candidate.verb);
}

// <<WORD, <<-WORD, <<'WORD' and <<"WORD" at text[at]: the delimiter, whether it
// was quoted (a quoted delimiter keeps the body from being expanded), and where
// the operator ends. <<< is a here-string, not a heredoc. null when the shells read the
// delimiter in more than one way, as <<$'E'.
function heredocOperator(text, at) {
    if (text[at + 2] === '<') return { hereString: true, end: at + 3 };
    let i = at + 2;
    const dash = text[i] === '-';
    if (dash) i += 1;
    while (text[i] === ' ' || text[i] === '\t') i += 1;
    let delimiter = '';
    let quoted = false;
    for (; i < text.length && !/[ \t\n;&|<>()]/.test(text[i]); i += 1) {
        const char = text[i];
        if (char === '`' || (char === '$' && /['"({]/.test(text[i + 1] ?? ''))) return null;
        if (char === "'" || char === '"') {
            const close = text.indexOf(char, i + 1);
            if (close < 0 || (char === '"' ? /[\n\\$`]/ : /\n/).test(text.slice(i + 1, close))) return null;
            delimiter += text.slice(i + 1, close);
            quoted = true;
            i = close;
        } else if (char === '\\' && i + 1 < text.length) {
            delimiter += text[++i];
            quoted = true;
        } else {
            delimiter += char;
        }
    }
    return delimiter ? { delimiter, dash, quoted, end: i } : null;
}

// Where the body of a heredoc that starts at `from`, just after a newline, ends:
// the start of the line that is the delimiter, and the index past that line. null for a
// body with no such line. Where the body expands, a line that ends in a backslash runs on
// into the next, which is then no delimiter by itself. The two joined can spell one: bash and
// zsh end the body there, dash and ksh do not, so that is null too.
function heredocBody(text, from, { delimiter, dash, quoted }) {
    // What the line before runs on with, as far as the delimiter can still match it.
    let held = null;
    for (let line = from; line < text.length;) {
        let end = text.indexOf('\n', line);
        if (end < 0) end = text.length;
        let content = (held ?? '') + text.slice(line, end);
        if (dash) content = content.replace(/^\t+/, '');
        // After a line that is the delimiter and a backslash, ksh looks for it on the next one.
        if (content === delimiter || held === delimiter) return held === null ? { end: line, after: Math.min(end + 1, text.length) } : null;
        let slashes = 0;
        while (end - slashes > line && text[end - slashes - 1] === '\\') slashes += 1;
        held = !quoted && slashes % 2 ? content.slice(0, -1).slice(0, delimiter.length + 1) : null;
        line = end + 1;
    }
    return null;
}

// The line with each heredoc as the here-string that says the same: cat <<'E' > f, its body
// and E become cat <<<'body' > f. A quote or a command in the body then opens and runs nothing,
// and one reader serves both. What cannot be read of one is left as it is written, so that a
// command in it is still seen: the line from a heredoc whose end cannot be told, or at the end
// of the line the part of a body whose expansion never closes. After it stands a $( that no
// quote hides and nothing closes, which every reader takes for a line it cannot read.
function inlineHeredocs(text) {
    if (!text.includes('<<')) return text;
    const closing = arithmeticReader(text);
    const pending = [];
    let out = '';
    let copied = 0;
    // a[1<<2]=x and $[1<<2] shift a number: an open [ in the word the << is in.
    let subscript = false;
    let unread = '';
    const unreadable = () => `${out}${text.slice(copied)}\n${unread}\n$('$(`;
    const word = wordTracker();
    for (let i = 0; i < text.length; i += 1) {
        const char = text[i];
        if (char === '\\' && text[i + 1] === '\n') {
            i += 1;
            continue;
        }
        let end = contextEnd(text, i);
        if (char === '(' && text[i + 1] === '(' && (i === 0 || /[\s;&|(){]/.test(text[i - 1]))) end = Math.max(closing(i + 2), i);
        else if (char === '#' && word.starts()) end = (text.indexOf('\n', i) + 1 || text.length + 1) - 2;
        // Past an opener that is never closed, no heredoc can be told from text.
        if (end !== null && end < i) return pending.length || unread || text.includes('<<', i) ? unreadable() : out + text.slice(copied);
        if (end !== null) {
            i = end;
        } else if (char === '<' && text[i + 1] === '<') {
            const operator = heredocOperator(text, i);
            if (!operator || subscript) return unreadable();
            if (!operator.hereString) pending.push({ ...operator, start: i });
            i = operator.end - 1;
        } else if (char === '\n' && pending.length) {
            let at = i + 1;
            for (const operator of pending.splice(0)) {
                const body = heredocBody(text, at, operator);
                if (!body) return unreadable();
                const value = heredocWord(text.slice(at, body.end), operator);
                unread += value.rest;
                out += `${text.slice(copied, operator.start)}<<<${value.word}`;
                copied = operator.end;
                at = body.after;
            }
            out += text.slice(copied, i + 1);
            copied = at;
            i = at - 1;
        }
        subscript = char === '[' || (subscript && !/[\]\s]/.test(char));
        if (end === null) word.pass(char);
        else word.stepOver();
    }
    return pending.length || unread ? unreadable() : out + text.slice(copied);
}

// The line with each "$( )" that only prints a text the line gives as that text:
// python3 -c "$(cat <<'E'), its body and E run the body, as python3 -c 'body' does. The heredoc
// is read as the here-string that says the same, and the substitution has to be all that its
// quotes hold. A text with a substitution of its own is none the line gives, and what an echo
// prints is not its word: that of zsh and of sh turns \n into a line break.
const PRINTS_ITS_TEXT = /^\s*(?:\/(?:usr\/)?bin\/)?cat\s*<<<\s*('(?:[^']|'\\'')*'|"(?:[^"\\$`]|\\[^]|\$(?!\())*")\s*$/;
function withPrintedTexts(text) {
    if (!text.includes('<<') || !text.includes('"$(')) return text;
    let out = '';
    let copied = 0;
    for (const span of substitutionSpans(text)) {
        const word = span.inner?.includes('<<') && span.opened === span.start - 1 && text[span.end] === '"'
            ? PRINTS_ITS_TEXT.exec(inlineHeredocs(span.inner))?.[1] : null;
        if (!word) continue;
        out += text.slice(copied, span.opened) + word;
        copied = span.end + 1;
    }
    return out + text.slice(copied);
}

// A heredoc's body as one word, and the rest of it from an expansion on that cannot be read.
// Where it expands it reads as text in double quotes does, except that a " is a character of it.
function heredocWord(body, { quoted, dash }) {
    // <<- drops the tabs a line starts with, but not those of a line the one before runs on into.
    const tabs = quoted ? /^\t+/gm : /\\\n\t*|\\.|^\t+/gm;
    const text = (dash ? body.replace(tabs, (found) => (found[0] === '\t' ? '' : found)) : body).replace(/\n$/, '');
    if (quoted) return { word: `'${text.replaceAll("'", "'\\''")}'`, rest: '' };
    let out = '';
    for (let i = 0; i < text.length; i += 1) {
        const char = text[i];
        const end = nestedConstructEnd(text, i, 0, true);
        if (end !== null && end < 0) return { word: `"${out}"`, rest: text.slice(i) };
        if (end !== null) {
            out += text.slice(i, end + 1);
            i = end;
        } else if (char === '\\' && /[$`\\\n]/.test(text[i + 1] ?? '')) {
            out += char + text[++i];
        } else {
            out += char === '"' || char === '\\' ? `\\${char}` : char;
        }
    }
    return { word: `"${out}"`, rest: '' };
}

// How deep substitutions and expansions may nest inside quotes before the text
// is given up on as unreadable, ahead of the stack.
const MAX_NESTING = 64;

// The index of the ` that closes a backtick substitution whose text starts at
// `from`, or -1. The shell looks for the closing backtick first and reads what
// is between afterwards, so a quote inside it opens nothing.
function closingBacktick(text, from) {
    for (let i = from; i < text.length; i += 1) {
        if (text[i] === '\\') i += 1;
        else if (text[i] === '`') return i;
    }
    return -1;
}

// The index of the ' that closes a $'...' string whose text starts at `from`, or
// -1. Unlike a plain single quote it ends at the first ' no backslash escapes.
function closingAnsiC(text, from) {
    for (let i = from; i < text.length; i += 1) {
        if (text[i] === '\\') i += 1;
        else if (text[i] === "'") return i;
    }
    return -1;
}

// The index of the last character of the quote, $'...', substitution or expansion that starts at
// text[at], or null when none does, or -1 when its end cannot be told. What is in one, be it a
// quote, a comment or a heredoc, belongs to it: a reader of the line passes it on whole, and it
// is read where it is parsed.
function contextEnd(text, at) {
    if (text[at] === '$' && text[at + 1] === "'") return closingAnsiC(text, at + 2);
    if ((text[at] === '<' || text[at] === '>') && text[at + 1] === '(') return closingParen(text, at + 2);
    return quotedEnd(text, at) ?? nestedConstructEnd(text, at);
}

function endsInQuote(text) {
    for (let i = 0; i < text.length; i += 1) {
        const end = text[i] === '\\' ? i + 1 : quotedEnd(text, i);
        if (end === null) continue;
        if (end < 0) return true;
        i = end;
    }
    return false;
}

// The index of the last character of the $( ), $(( )), ${ } or ` ` that starts
// at text[at], or null when none does, or -1 when its end cannot be told. Inside
// double quotes (and anywhere else) each is a context of its own: a quote in it
// belongs to it.
function nestedConstructEnd(text, at, nesting = 0, inDouble = false) {
    if (text[at] === '`') return closingBacktick(text, at + 1);
    if (text[at] !== '$') return null;
    if (text[at + 1] === '{') return closingBrace(text, at + 2, inDouble, nesting + 1);
    if (text[at + 1] !== '(') return null;
    if (!madeFor(constructEnds, text)) constructEnds = { text, ends: new Map() };
    const { ends } = constructEnds;
    if (!ends.has(at)) {
        const arithmetic = text[at + 2] === '(' ? closingArithmetic(text, at + 3, nesting + 1) : -1;
        ends.set(at, arithmetic < 0 ? closingParen(text, at + 2, nesting + 1) : arithmetic);
    }
    return ends.get(at);
}

// Where the $( ) and $(( )) of the text last read end. What is nested in a (( is read again when
// that turns out to be two subshells, which without this doubles the work with every level.
let constructEnds = { text: '', ends: new Map() };

// The index where what a quote mark or a backslash at text[at] opens ends: the mark that
// closes it, or the character the backslash escapes. -1 when it never closes, null for any
// other character. What is inside "..." is read with the substitutions in it.
function quotedEnd(text, at, nesting = 0) {
    if (text[at] === '\\') return at + 1;
    if (text[at] === "'") return text.indexOf("'", at + 1);
    return text[at] === '"' ? closingQuote(text, at + 1, nesting) : null;
}

// The index of the " that closes a double-quoted string whose text starts at
// `from`, or -1. "$(echo "it's")" is one string, not a string, a word and an open
// single quote.
function closingQuote(text, from, nesting = 0) {
    if (nesting > MAX_NESTING) return -1;
    for (let i = from; i < text.length; i += 1) {
        const char = text[i];
        if (char === '\\') {
            i += 1;
            continue;
        }
        if (char === '"') return i;
        const end = nestedConstructEnd(text, i, nesting, true);
        if (end === null) continue;
        if (end < 0) return -1;
        i = end;
    }
    return -1;
}

// A quoted part that every shell ends in the same place, inside an expansion in double quotes too.
const PLAIN_QUOTED = /(["'])[^"'\\`{}]*\1/y;

// The index of the } that closes a ${ } expansion whose text starts at `from`, or
// -1. A quote inside one that sits in double quotes can be read differently from one
// shell to the next ("${x:-"it's"}"), so any but one as in "${file#"$dir"/}" is given up
// on: the caller treats it as unreadable.
function closingBrace(text, from, inDouble, nesting = 0) {
    if (nesting > MAX_NESTING) return -1;
    for (let i = from; i < text.length; i += 1) {
        const char = text[i];
        if (char === '}') return i;
        if (inDouble && (char === "'" || char === '"')) {
            PLAIN_QUOTED.lastIndex = i;
            if (!PLAIN_QUOTED.test(text)) return -1;
            i = PLAIN_QUOTED.lastIndex - 1;
            continue;
        }
        let end = quotedEnd(text, i, nesting + 1) ?? nestedConstructEnd(text, i, nesting, inDouble);
        if (char === '$' && text[i + 1] === "'" && !inDouble) end = closingAnsiC(text, i + 2);
        if (end === null) continue;
        if (end < 0) return -1;
        i = end;
    }
    return -1;
}

// The index of the last ) of a $(( )) or (( )) whose text starts at `from`, just
// after the two opening parentheses, or -1 where it is none: the shells take ((ls) 2>&1),
// whose last two ) stand apart, for a subshell in a subshell. Arithmetic holds no heredoc
// (1 << 2 is a shift), and a line break in it is given up on.
function closingArithmetic(text, from, nesting = 0) {
    if (nesting > MAX_NESTING) return -1;
    let depth = 2;
    for (let i = from; i < text.length; i += 1) {
        const char = text[i];
        if (char === '\n') return -1;
        // Only these start something: a call for every other character is most of the work.
        let end = null;
        if (char === '\\' || char === "'" || char === '"' || char === '`' || char === '$') {
            end = quotedEnd(text, i, nesting + 1) ?? nestedConstructEnd(text, i, nesting, false);
            if (char === '$' && text[i + 1] === "'") end = closingAnsiC(text, i + 2);
        }
        if (end === null) {
            if (char === '(') depth += 1;
            else if (char === ')') {
                depth -= 1;
                if (depth === 1) return text[i + 1] === ')' ? i + 1 : -1;
            }
            continue;
        }
        if (end < 0) return -1;
        i = end;
    }
    return -1;
}

// closingArithmetic for the openers of one text. A run of ((, as in ((a ((a ((a, reads to the
// end of the text from each of them without finding a close, so the reads that fail share a
// budget, and past it an opener counts as one that never closes: the text is read as it
// stands, with more of it taken for code and less for arithmetic.
function budgetedReader(read, closing) {
    let budget = 8 * read.text.length + 256;
    const ends = new Map();
    return (from) => {
        if (ends.has(from)) return ends.get(from);
        if (budget <= 0) return -1;
        // The string of the pass that asked last, as its other calls have it.
        const end = closing(read.text, from);
        if (end < 0) budget -= read.text.length - from;
        ends.set(from, end);
        return end;
    };
}

// Every pass over a text asks about the same openers, so the passes share one reader, with its
// answers and its budget, for the text last read. The key tells the readers of a text apart.
let arithmeticReaders = { text: '', readers: new Map() };
function arithmeticReader(text, closing = closingArithmetic, key = closing) {
    if (!madeFor(arithmeticReaders, text)) arithmeticReaders = { text, readers: new Map() };
    const read = arithmeticReaders;
    if (!read.readers.has(key)) read.readers.set(key, budgetedReader(read, closing));
    return read.readers.get(key);
}

// Whether what was kept for one text serves a string: one with the same characters. Each pass
// over a text has a string of its own, and two strings are compared character by character. The
// string that asks takes the place of its equal, so that a pass that asks again for every
// construct it reads is told at once.
function madeFor(kept, text) {
    if (kept.text !== text) return false;
    kept.text = text;
    return true;
}

// A $(( )) over numbers and names reads as a number to the shell: its < > | & are
// comparison and bit operators, not a redirect, a pipe or a list. Anything else in
// it (a quote, a substitution, a path, two words side by side) may be a command
// the shell reads another way, and stays with the checks for what cannot be read.
const ARITHMETIC_OPERAND = /(?:0[xX][0-9a-fA-F]+|[0-9]+#[0-9A-Za-z@_]+|[0-9]+|\$\{#?[A-Za-z_]\w*(?:\[(?:[@*]|\$?\w+)\]|:-\w*)?\}|\$[0-9#?$]|\$?[A-Za-z_]\w*(?:\[\$?\w+\])?)/y;
const ARITHMETIC_OPERATOR = /(?:<<=|>>=|\*\*|<<|>>|<=|>=|==|!=|&&|\|\||\+\+|--|[-+*/%&|^]=|[-+*/%&|^~!<>=?:,])/y;
const ARITHMETIC_PREFIX = new Set(['+', '-', '!', '~', '++', '--']);

function isPlainArithmetic(body) {
    if (!body.trim()) return false;
    let at = 0;
    let depth = 0;
    let operand = true;
    while (at < body.length) {
        const char = body[at];
        if (char === ' ' || char === '\t') {
            at += 1;
            continue;
        }
        if (char === '(' || char === ')') {
            if (char === '(' ? !operand : operand || depth === 0) return false;
            depth += char === '(' ? 1 : -1;
            at += 1;
            continue;
        }
        ARITHMETIC_OPERAND.lastIndex = at;
        if (ARITHMETIC_OPERAND.test(body)) {
            if (!operand) return false;
            operand = false;
            at = ARITHMETIC_OPERAND.lastIndex;
            continue;
        }
        ARITHMETIC_OPERATOR.lastIndex = at;
        const found = ARITHMETIC_OPERATOR.exec(body);
        if (!found) return false;
        at = ARITHMETIC_OPERATOR.lastIndex;
        if (operand) {
            if (!ARITHMETIC_PREFIX.has(found[0])) return false;
        } else if (found[0] !== '++' && found[0] !== '--') {
            operand = true;
        }
    }
    return !operand && depth === 0;
}

// [[ ... ]] with no substitution in it, and the patterns of a case branch when there are several.
// The bounds keep a run of openers that never close from being read to the end each.
const TEST_EXPRESSION = /(?<![^\s;&|(){}!])\[\[\s(?:"(?:[^"\\`$]|\\.|\$(?!\())*"|'[^']*'|\\.|(?![$<>]\()[^"'\\`;\n]){0,512}?\s\]\](?![^\s;&|)}])/g;
const CASE_PATTERNS = /((?:(?:^|[\n;&|(){!]|\b(?:do|elif|else|if|then|time(?:\s+-p)?|until|while)\b)[^\S\n]*case\s+\S+\s+in\s+|;;&?\s*|;&\s*)(?:\(\s*)?)((?:[^()|;&\s"'`$\\]|"[^"\\`$\n]*"|'[^'\n]*')+(?:\s*\|\s*(?:[^()|;&\s"'`$\\]|"[^"\\`$\n]*"|'[^'\n]*')+)*)\s*(?=\))/g;

// The names a pattern of bash and ksh takes one of: src/@(a|b).o, ls !(dist|build). Where a command
// starts, !( is a ! in front of a subshell, and a (?: is one of a regex in the code of a program.
const EXTENDED_GLOB = /(?<=[\w./\]*?~=:-]|[^\s;&|(){}!][^\S\n]{1,8})[@+!?*]\((?!\?[:=!<])[^()\s;&<>`$'"|]*(?:\|[^()\s;&<>`$'"|]*)+\)/g;

// The end of a text behind which a command starts, after a keyword, in code given in quotes too.
const STARTS_COMMAND = /(?:^|[\s;&|(){}'"`])(?:!|do|elif|else|if|then|time(?:\s+-p)?|until|while)\s+$/;

// The index of the last ] of a [[ ]] whose text starts at `from`, or -1.
function closingTest(text, from) {
    for (let i = from; i < text.length && text[i] !== ';'; i += 1) {
        const end = quotedEnd(text, i) ?? nestedConstructEnd(text, i);
        if (end === null) {
            if (text.startsWith(']]', i) && /\s/.test(text[i - 1]) && !/[^\s;&|)]/.test(text[i + 2] ?? '')) return i + 1;
        } else if (end < 0) return -1;
        else i = end;
    }
    return -1;
}

const BEFORE_COMMAND = new Set([...SHELL_CONTROL_PREFIXES, '{', 'coproc', 'time']);
const ENDS_COMPOUND = new Set(['}', 'done', 'esac', 'fi']);
const NO_ARGUMENTS = /\(\s*\)/y;
const NAMES_BEFORE_GROUP = /(?:[^\S\n]+[^\s(){};&|<>"'$`=]+)*[^\S\n]*(?=[({])/y;
const REDIRECTION = /[^\S\n]*(?:\d+|&)?(?:<<<|<&|<>|<(?!\()|>>|>&|>\||>(?!\())[^\S\n]*/y;
const KEYWORD_AFTER_BRACE = /[^\S\n]*(?:do|done|elif|else|esac|fi|then)(?![\w-])/y;

// ( and ) are operators, which need no blank beside them, and what follows the end of a compound
// command is the next one, with no ; between: if(ls)then ls, ( (ls) 2>&1 ), x)ls;; and, in zsh,
// if [[ x ]] ls. The checks after this one cut words at blanks and commands at operators, so the
// blank and the ; are put in here. groups takes the place of each ( that opens a subshell and
// each ) that ends one.
function separateGroups(text, groups = []) {
    if (!/[)}]|\]\]|\b(?:done|esac|fi)\b/.test(text)) return text;
    const construct = arithmeticReader(text, nestedConstructEnd);
    const arithmetic = arithmeticReader(text);
    const test = arithmeticReader(text, closingTest);
    // What each construct still open is: a 'group', a '{', a 'case', the 'label' of a branch, the
    // 'list' of a for, or part of a 'word' as in a=(1 2) and a glob.
    const open = [];
    // What the next word is: the start of a 'command', a 'label', or a 'word' of the command.
    let next = 'command';
    let out = '';
    let copied = 0;
    let i = 0;
    const put = (what) => {
        out += text.slice(copied, i) + what;
        copied = i;
    };
    const wordEnd = (at) => {
        while (at < text.length && !/[\s;&|<>()]/.test(text[at])) {
            const quoted = quotedEnd(text, at);
            if (quoted !== null && quoted < 0) return text.length;
            at = Math.max(at, quoted ?? construct(at) ?? at) + 1;
        }
        return at;
    };
    const matches = (pattern) => {
        pattern.lastIndex = i;
        return pattern.test(text);
    };
    const endCompound = () => {
        while (matches(REDIRECTION)) i = wordEnd(REDIRECTION.lastIndex);
        while (text[i] === ' ' || text[i] === '\t') i += 1;
        const ends = i >= text.length || /[;&|<>\n]/.test(text[i]) || (text[i] === ')' && open.at(-1) !== 'group');
        if (!ends) put(';');
        next = 'command';
    };
    while (i < text.length) {
        const char = text[i];
        const inside = open.at(-1);
        if ((char === '<' || char === '>' || char === '&') && matches(REDIRECTION)) {
            i = wordEnd(REDIRECTION.lastIndex);
        } else if (/[\n;&|]/.test(char)) {
            const label = inside === 'case' && char === ';' && /[;&|]/.test(text[i + 1] ?? '');
            if (label) next = 'label';
            else if (char !== '\n' || next !== 'label') next = inside === 'word' || inside === 'list' ? 'word' : 'command';
            i += label ? 2 : 1;
        } else if (char === '(') {
            const end = next === 'command' && text[i + 1] === '(' ? arithmetic(i + 2) : -1;
            if (matches(NO_ARGUMENTS)) {
                // f() names a function, and its body follows.
                i = NO_ARGUMENTS.lastIndex;
                next = 'command';
            } else if (end >= 0) {
                i = end + 1;
                endCompound();
            } else {
                open.push(next === 'command' ? 'group' : next);
                if (next === 'command') groups.push({ at: i, step: 1 });
                if (next === 'label') next = 'word';
                i += 1;
            }
        } else if (char === ')' && inside === 'list') {
            put(';');
            copied = i += 1;
            open.pop();
            next = 'command';
        } else if (char === ')') {
            if (inside === 'group') groups.push({ at: i, step: -1 });
            i += 1;
            if (['group', 'label', 'word'].includes(inside)) open.pop();
            if (inside === 'group') endCompound();
            else if (inside !== 'word') {
                next = 'command';
                if (/[^\s;&|<>)]/.test(text[i] ?? '')) put(' ');
            }
        } else if (/\s/.test(char)) {
            i += 1;
        } else if (char === '<' || char === '>') {
            next = 'word';
            i += 1;
        } else {
            const from = i;
            i = wordEnd(i);
            const word = text.slice(from, i);
            if (next === 'word') {
                if (inside === 'case' && (word === 'in' || word === '{')) {
                    next = 'label';
                    if (text[i] === '(') put(' ');
                } else if (inside === '{' && word === '}' && matches(KEYWORD_AFTER_BRACE)) {
                    open.pop();
                    endCompound();
                }
            } else if (ENDS_COMPOUND.has(word)) {
                if (word === '}' ? inside === '{' || inside === 'case' : word === 'esac' && inside === 'case') open.pop();
                endCompound();
            } else if (next === 'label') {
                next = 'word';
            } else if (word === 'case') {
                open.push('case');
                next = 'word';
            } else if (BEFORE_COMMAND.has(word)) {
                if (text[i] === '(') put(' ');
                if (word === '{') open.push('{');
            } else if (['for', 'foreach', 'function', 'select'].includes(word) && matches(NAMES_BEFORE_GROUP)) {
                i = NAMES_BEFORE_GROUP.lastIndex;
                if (word !== 'function' && text[i] === '(') {
                    // for f (a b) ls is zsh for: for f in a b; ls
                    put(' in ');
                    copied = i += 1;
                    open.push('list');
                    next = 'word';
                }
            } else {
                const end = word === '[[' ? test(i) : -1;
                if (end >= 0) {
                    i = end + 1;
                    endCompound();
                } else if (!word.startsWith('-')) next = 'word';
            }
        }
    }
    return copied ? out + text.slice(copied) : text;
}

// The line with a comma for each < | ( ) that is no operator: the < of [[ a < b ]], the pattern
// after =~, and the | of case x in a | b ), whose blanks go too. The words around them are still
// read, for a shell without [[ runs what stands after a ||. Not so where that is a value and its
// comparison: || $1 == b would hand a program an == and a word, which no Git command is.
function maskPatterns(text) {
    return text
        .replace(TEST_EXPRESSION, (expression) => expression
            .replace(/(\s)<(?=\s)/g, '$1,')
            .replace(/(?:\|\||&&)(?=\s*(?:!\s+|\(\s*)*(?:"\$[^"`]*"|\$(?:[\w@*#?!-]+|\{[^{}"'`]*\}))\s+(?:[=!]=|=~|[=<>,]|-(?:eq|ne|lt|le|gt|ge|nt|ot|ef))\s)/g, ',')
            .replace(/(=~\s+)(\S+)(?=\s+(?:\]\]|&&|\|\||\)))/g, (all, operator, pattern) => operator + pattern.replace(/[<|()]/g, ',')))
        .replace(CASE_PATTERNS, (all, head, patterns) => head.replace(/\(\s*$/, '(') + patterns.replace(/\s*\|\s*/g, ','))
        .replace(EXTENDED_GLOB, (group, at, line) => (STARTS_COMMAND.test(line.slice(Math.max(0, at - 24), at)) ? group : group.replaceAll('|', ',')));
}

// ((i < 3)) and for ((i = 0; i < 3; i++)) over numbers and names as (0) and for i in 0: their <
// opens no file and their ; ends no command. What a substitution in them runs is kept, to be
// read. null for any other body.
function plainArithmeticCommand(body, inFor) {
    const spans = substitutionSpans(body);
    const parts = maskSubstitutions(body, spans, '0').split(inFor ? ';' : '\0');
    if (!parts.every((part) => (inFor && !part.trim()) || isPlainArithmetic(part))) return null;
    const words = ['0', ...spans.map((span) => body.slice(span.start, span.end))].join(' ');
    return inFor ? `i in ${words}\n` : `(${words})`;
}

// Whether a shell can take the text of a $(( )) for commands: two words stand side by side in
// it, which no arithmetic has, and a parenthesis, in a quote or after a case pattern, which the
// shells pair in more than one way. Without one it is arithmetic to all of them, if a wrong one.
function mayHoldCommands(body) {
    const text = maskSubstitutions(body, substitutionSpans(body), '0');
    return /[()]/.test(text) && /[\w"'})]\s+["'\w$({]/.test(text);
}

// The line with each plain $(( )) in it replaced by a variable's expansion: a value
// the shell makes of it, and one no path, option or Git subcommand it sits in can be
// read from (git -C g$((0)) is not the directory g000000). A single-quoted one is
// text and is left alone.
function maskPlainArithmetic(text) {
    if (!text.includes('((')) return text;
    let doubled = MAX_NESTING;
    const closing = arithmeticReader(text);
    const closingCommand = arithmeticReader(text, closingParen);
    let masked = '';
    let copied = 0;
    let quote = null;
    for (let i = 0; i < text.length; i += 1) {
        const char = text[i];
        if (quote === "'") {
            if (char === "'") quote = null;
        } else if (char === '\\') {
            i += 1;
        } else if (char === '"') {
            quote = quote === '"' ? null : '"';
        } else if (char === "'") {
            if (quote === null) quote = "'";
        } else if (char === '$' && text[i + 1] === '(' && text[i + 2] === '(') {
            const end = closing(i + 3);
            const inner = end > 0 ? end - 1 : closingCommand(i + 3);
            if (end > 0 && isPlainArithmetic(text.slice(i + 3, inner))) {
                masked += `${text.slice(copied, i)}$AIMHNUM`;
                copied = end + 1;
                i = end;
            } else if (inner > 0 && (text[inner + 1] !== ')' || mayHoldCommands(text.slice(i + 3, inner))) && closingCommand(i + 2) > 0) {
                // $((ls) 2>&1): the inner ( ) closes before the end, so it is a subshell in a
                // substitution, and so is one that holds the words of a command. A blank says
                // so to every check after this one.
                masked += `${text.slice(copied, i)}$( `;
                copied = i + 2;
                i += 1;
            }
        } else if (char === '(' && text[i + 1] === '(' && quote === null && doubled > 0 && (i === 0 || /[\s;&|(){]/.test(text[i - 1]))) {
            const end = closing(i + 2);
            const inner = end > 0 ? end - 1 : closingCommand(i + 2);
            if (end > 0) {
                const plain = plainArithmeticCommand(text.slice(i + 2, inner), /\bfor\s*$/.test(text.slice(Math.max(0, i - 16), i)));
                if (plain !== null) {
                    masked += text.slice(copied, i) + plain;
                    copied = end + 1;
                    i = end;
                    continue;
                }
            }
            // ((ls); pwd) is a subshell in a subshell too, and to dash so is every other ((ls)).
            doubled -= 1;
            if (inner > 0 && closingCommand(i + 1) > 0) {
                masked += `${text.slice(copied, i)}( `;
                copied = i + 1;
            }
        }
    }
    return copied ? masked + text.slice(copied) : text;
}

// The index of the ) that closes a substitution whose text starts at `from`, or
// -1. A heredoc body is data to the matching: its quotes and parentheses open
// and close nothing, so a commit message that says "don't" still closes. A quote
// opens a context of its own, with the substitutions in it, as the shell reads
// it, and a comment ends at the line break whatever it holds.
function closingParen(text, from, nesting = 0) {
    if (nesting > MAX_NESTING) return -1;
    let depth = 1;
    // The depth of each case statement still open: a ) there ends a pattern and closes nothing.
    const cases = [];
    const braced = [];
    const pending = [];
    const arithmetic = arithmeticReader(text, (line, at) => closingArithmetic(line, at, nesting + 1), nesting + 1);
    const word = wordTracker();
    for (let i = from; i < text.length; i += 1) {
        const char = text[i];
        const start = i;
        if (char === '\\' && text[i + 1] === '\n') {
            i += 1;
            continue;
        }
        const quoted = char === '\\' || char === "'" || char === '"' ? quotedEnd(text, i, nesting + 1) : null;
        if (quoted !== null) {
            if (quoted < 0) return -1;
            i = quoted;
        } else if (char === '$' && text[i + 1] === "'") {
            const close = closingAnsiC(text, i + 2);
            if (close < 0) return -1;
            i = close;
        } else if (char === '`' || (char === '$' && (text[i + 1] === '{' || (text[i + 1] === '(' && text[i + 2] === '(')))) {
            const close = nestedConstructEnd(text, i, nesting, false);
            if (close < 0) return -1;
            i = close;
        } else if (char === '(' && text[i + 1] === '(' && arithmetic(i + 2) >= 0) {
            i = arithmetic(i + 2);
        } else if (char === '<' && text[i + 1] === '<') {
            const operator = heredocOperator(text, i);
            if (!operator) return -1;
            if (!operator.hereString) pending.push(operator);
            i = operator.end - 1;
        } else if (char === '\n' && pending.length) {
            let at = i + 1;
            for (const operator of pending.splice(0)) at = heredocBody(text, at, operator)?.after ?? text.length;
            i = at - 1;
        } else if (char === '#' && word.starts()) {
            const end = text.indexOf('\n', i);
            if (end < 0) return -1;
            i = end - 1;
        } else if (char === 'c' && text.startsWith('case', i) && COMMAND_START.test(text.slice(Math.max(from, i - 16), i))
            && CASE_STATEMENT.test(text.slice(i, i + 512))) {
            cases.push(depth);
            // zsh takes a { } for the in and the esac.
            braced.push(CASE_STATEMENT.exec(text.slice(i, i + 512))[0].endsWith('{'));
        } else if (cases.at(-1) === depth && (braced.at(-1)
            ? char === '}' && /[\s;]/.test(text[i - 1])
            : char === 'e' && /(?<![\w-])esac(?![\w-])/.test(text.slice(i - 1, i + 5)))) {
            cases.pop();
            braced.pop();
        } else if (char === '(') {
            depth += 1;
        } else if (char === ')' && cases.at(-1) !== depth) {
            depth -= 1;
            if (!depth) return i;
        }
        if (i === start || char === '\n') word.pass(char);
        else word.stepOver();
    }
    return -1;
}

const CASE_STATEMENT = /^case\s+(?:[^\s"'$`]|\$(?!\()|"(?:[^"\\]|\\.)*"|'[^']*'|\$\([^()]*\)|`[^`]*`)+\s+(?:in(?![\w-])|\{)/;
const COMMAND_START = /(?:^|[\n;&|(){]|(?<![\w-])(?:then|do|else|time|!))\s*$/;

// What follows the ( of a zsh glob qualifier that runs code: an e, then any
// character that delimits the code. A function the qualifier calls, (+fn), is
// defined in the line, where its body is read like any other command.
const GLOB_QUALIFIER_CODE = /^[^)]*?(?:^|[^\w])e[^\w\s]/;
// The flags of ${(...)x} when one of them is e, which evaluates the value.
const ZSH_EVAL_FLAG = /^\([^)]*e[^)]*\)/;
// ${x@P}: bash expands the value as it does a prompt, and runs the substitutions in it.
const BASH_PROMPT_FORM = /^!?(?:\w+|[@*])(?:\[[^\]]*\])?@P\}/;

// The substitutions a line runs, $(...), `...`, <(...) and >(...), outermost
// only: parsing each finds the ones inside it. A single quote keeps them text, a
// double quote does not. Each is {start, end, inner} in the text, with inner null
// when its end cannot be found.
// PowerShell escapes with a backtick, not with a backslash, and it and fish run what stands in
// ( ) among the words of a command, as the for of cmd does.
function substitutionSpans(text, posix = true) {
    const spans = [];
    let quote = '';
    // Where the double quote that is open was opened.
    let opened = -1;
    let arithmeticEnd = -1;
    const closing = arithmeticReader(text);
    for (let i = 0; i < text.length; i += 1) {
        const char = text[i];
        if (quote === "'") {
            if (char === "'") quote = '';
            continue;
        }
        if (char === (posix ? '\\' : '`')) {
            i += 1;
            continue;
        }
        if (char === '"') {
            quote = quote ? '' : '"';
            opened = i;
            continue;
        }
        if (char === "'" && !quote) {
            quote = "'";
            continue;
        }
        if (char === '`') {
            let end = i + 1;
            while (end < text.length && text[end] !== '`') end += text[end] === '\\' ? 2 : 1;
            if (end >= text.length) {
                spans.push({ start: i, end: text.length, inner: null, kind: 'command' });
                break;
            }
            spans.push({ start: i, end: end + 1, inner: text.slice(i + 1, end), kind: 'command' });
            i = end;
            continue;
        }
        // "${x:-"it's"}" can be read differently from one shell to the next, and the
        // quotes in it would pair differently here: it cannot be read.
        if (char === '$' && text[i + 1] === '{' && quote === '"' && closingBrace(text, i + 2, true) < 0) {
            spans.push({ start: i, end: text.length, inner: null, kind: 'command' });
            break;
        }
        // Arithmetic is read for the substitutions in it, but 2*(e+1) in it is no
        // glob qualifier.
        if (!quote && i > arithmeticEnd && ((char === '$' && text[i + 1] === '(' && text[i + 2] === '(')
            || (char === '(' && text[i + 1] === '(' && (i === 0 || /[\s;&|(){]/.test(text[i - 1]))))) {
            arithmeticEnd = closing(i + (char === '$' ? 3 : 2));
        }
        // zsh runs the code of a glob qualifier, *(e:cmd:), and of the flag e in
        // ${(e)x}, and bash that of a value in ${x@P}. None is a command this parser reads.
        if ((char === '(' && !quote && i > arithmeticEnd && /[*?\])]/.test(text[i - 1] ?? '')
                && GLOB_QUALIFIER_CODE.test(text.slice(i + 1, i + 257)))
            || (char === '$' && text[i + 1] === '{' && (ZSH_EVAL_FLAG.test(text.slice(i + 2, i + 40))
                || BASH_PROMPT_FORM.test(text.slice(i + 2, i + 258))))) {
            spans.push({ start: i, end: text.length, inner: null, kind: 'command' });
            break;
        }
        // =( ) at the start of a word is zsh's process substitution into a file.
        const opens = text[i + 1] === '(' && (char === '$' ? text[i + 2] !== '('
            : !quote && (char === '<' || char === '>' || (char === '=' && (i === 0 || /[\s;&|(){]/.test(text[i - 1])))));
        const argument = !posix && !opens && !quote && char === '(' && /[^\s;&|(){]\s*$/.test(text.slice(Math.max(0, i - 64), i));
        if (!opens && !argument) continue;
        // $( ) and backticks hand their output to the line as text; <( ) and >( )
        // hand a file, or a pipe into a program.
        const kind = char === '$' || argument ? 'command' : 'process';
        const from = i + (argument ? 1 : 2);
        const close = closingParen(text, from);
        if (close < 0) {
            spans.push({ start: i, end: text.length, inner: null, kind });
            break;
        }
        spans.push({ start: i, end: close + 1, inner: text.slice(from, close), kind, opened: quote ? opened : -1 });
        i = close;
    }
    return spans;
}

// The line with the ( ) and { } blanked: the guard reads what a group holds, so
// the group itself hides nothing.
function blankGroups(text) {
    const marks = quoting(text);
    // A brace inside a word, as in xargs -I{} or {a,b}, is not a group.
    return text.replace(/[(){}]/g, (char, i) => (
        !marks[i] && (char === '(' || char === ')' || isBraceGroupToken(text, i)) ? ' ' : char
    ));
}

// The line, at its length, with each substitution whose text holds a quote, a backslash, a # or
// a line break reduced to its delimiters around a plain word: $(XX), `XX`, <(XX). Such text
// changes how a splitter that tracks quotes without nesting reads the rest of the line
// ("$(echo "it's")" leaves a single quote open). So is one in the value of a variable, whose
// words are none of the command. The others keep their words, without the operators, which end a
// command of the substitution and not of the line. In another shell than a POSIX one they stay as
// they are, and are read twice.
function maskHazardousSubstitutions(text, spans, posix) {
    let out = '';
    // The end of out, kept beside it: to cut it from out is to copy all of out, at each substitution.
    let tail = '';
    let at = 0;
    const put = (piece) => {
        out += piece;
        tail = `${tail}${piece}`.slice(-256);
    };
    for (const span of spans) {
        if (span.inner === null || span.start < at) continue;
        const hazardous = /["'\\#\n]/.test(span.inner);
        if (!posix && (!hazardous || text[span.start] === '(')) continue;
        put(text.slice(at, span.start));
        const plainWord = hazardous || endsInAssignment(tail);
        const body = plainWord ? 'X'.repeat(span.inner.length) : span.inner.replace(/[;|]|(?<![<>])&(?!>)/g, ' ');
        put(`${opener(text, span)}${body}${text[span.end - 1]}`);
        at = span.end;
    }
    return at ? out + text.slice(at) : text;
}

// What a substitution opens with: $(, <(, a backtick.
function opener(text, { start, end, inner }) {
    return text.slice(start, end - inner.length - 1);
}

// Whether the word a text ends in is an assignment. Its last 256 characters tell.
function endsInAssignment(text) {
    return /[\s;&|({][A-Za-z_]\w*\+?=[^\s;&|]*$/.test(text.length < 256 ? `\n${text}` : text.slice(-256));
}

// The line with each settled substitution replaced by a plain word, and each
// other that holds a quote, a comment or a line break reduced to its delimiters.
function looseLine(text, spans, settled) {
    let out = '';
    let at = 0;
    for (const [index, span] of spans.entries()) {
        if (span.inner === null || span.start < at) continue;
        const hazardous = /["'\\#\n]/.test(span.inner);
        if (!settled.has(index) && !hazardous) continue;
        out += `${text.slice(at, span.start)}${settled.has(index) ? '$AIMHSUB' : `${opener(text, span)}X${text[span.end - 1]}`}`;
        at = span.end;
    }
    return at ? out + text.slice(at) : text;
}

// The units of a line as parseGit cuts them.
export function lineUnits(command, posix = true) {
    const text = readableLine(command, posix);
    return commandUnits(maskHazardousSubstitutions(text, substitutionSpans(text, posix), posix), posix);
}

// The units of a line without the name of a function in front of its body, which is read
// like any other group, and with the subshells each of them opens and ends. The parentheses of
// $( ), of a case pattern, an array or a glob are none.
function commandUnits(text, posix) {
    const groups = [];
    if (posix) separateGroups(text, groups);
    let next = 0;
    return shellUnits(text, { escape: posix }).map((unit) => {
        const functions = [];
        const body = unit.text.replace(FUNCTION_NAME, (all, lead) => {
            functions.push(...all.slice(lead.length).replace(/^function(?=[\s({])|\(\s*\)\s*$/g, '').match(/\S+/g) ?? []);
            return lead;
        });
        const subshells = shellSubshellState(body);
        if (posix) {
            subshells.opens = 0;
            subshells.delta = 0;
            for (; groups[next]?.at < unit.start + unit.text.length; next += 1) {
                if (groups[next].step > 0) subshells.opens += 1;
                subshells.delta += groups[next].step;
            }
        }
        return { ...unit, text: body, inFunction: body !== unit.text, functions, subshells };
    });
}

// The text each substitution of a line runs, outermost only, $( ) and backticks as
// well as <( ) and >( ): a writer inside one is a command of the line.
export function substitutionBodies(command, posix = true) {
    const text = readableLine(command, posix);
    return substitutionSpans(text, posix)
        .filter((span) => span.inner !== null)
        .map((span) => span.inner);
}

// The line with every substitution that was read replaced by a plain word, to
// ask what else in it is opaque.
function maskSubstitutions(text, spans, word = 'X') {
    let out = '';
    let at = 0;
    for (const span of spans) {
        if (span.inner === null || span.start < at) continue;
        out += `${text.slice(at, span.start)}${word}`;
        at = span.end;
    }
    return out + text.slice(at);
}

// Whether what a substitution ran leaves the line as it was: nothing beyond a
// read-only Git command or a note the guard follows up, and no touch of the
// hooks.
function readsOnly(run) {
    return !run.opaqueCommitHiding && movesNothing(run);
}

function movesNothing(run) {
    return !run.prefixHooksRisk
        && run.commands.every((candidate) => NOTE_VERBS.has(candidate.verb)
            || (candidate.verb !== 'unknown' && gitReadOnlyRefCommand(candidate.verb, candidate.args || [])));
}

// Whether a unit hands its words to a program that takes them as data, and
// writes no file of its own: a redirect can name a path the substitution builds.
function feedsData(unitText) {
    const words = commandWords(shellWords(unitText.trim()), unitText, { posix: false }).tokens;
    // An assignment in front is an environment the program may act on (LESSOPEN,
    // PAGER), not an argument.
    const program = words[0];
    return Boolean(program) && !isAssignment(program) && !/[$`(]/.test(program) && DATA_ARGUMENT_PROGRAMS.has(shellExecutable(program))
        && redirectTargets(unitText).every((target) => target === '/dev/null');
}

// The indexes of the substitutions that only supply text. The units are read
// with every substitution replaced by a marker word, so the quotes inside a
// substitution cannot change what the line around it is: a substitution is
// settled when every unit that holds it passes its words to a program that takes
// data. None is settled in a line with more substitutions or units than a
// command line has.
function settledSubstitutions(cmd, spans, runs) {
    const settled = new Set();
    if (!spans.length || spans.length > 64) return settled;
    let masked = '';
    let at = 0;
    for (const [index, span] of spans.entries()) {
        if (span.inner === null || span.start < at) continue;
        masked += `${cmd.slice(at, span.start)}$AIMHSUB${index}X`;
        at = span.end;
    }
    const units = shellUnits(masked + cmd.slice(at));
    if (units.length > 2000) return settled;
    for (const [index, span] of spans.entries()) {
        const run = runs[index];
        if (span.kind !== 'command' || !run || !readsOnly(run)) continue;
        const holders = units.filter((unit) => unit.text.includes(`$AIMHSUB${index}X`));
        if (holders.length && holders.every((unit) => feedsData(unit.text))) settled.add(index);
    }
    return settled;
}

// The words of the command a unit runs, and the keywords in front of it: both ( if { ls and
// time (ls) run ls.
export function commandWords(input, text, { posix = true } = {}) {
    // How many ( of the unit an ) of a later one closes, or below zero how many ) it holds that
    // close one of an earlier unit.
    const unclosed = posix ? shellSubshellState(text).delta : 0;
    const read = withoutGrouping(input, unclosed);
    // The ) of a case pattern closes none.
    const patterns = posix ? read.keywords.filter((word) => /^[^(]*\)$/.test(word)).length : 0;
    return patterns ? withoutGrouping(input, unclosed + patterns) : read;
}

function withoutGrouping(input, unclosed) {
    let { tokens, keywords } = unwrapShellControl(input);
    const open = { count: unclosed };
    tokens = stripCommandGrouping(tokens, open);
    for (let round = 0; round < MAX_NESTING; round += 1) {
        const control = unwrapShellControl(tokens);
        if (!control.keywords.length) break;
        keywords = [...keywords, ...control.keywords];
        tokens = stripCommandGrouping(control.tokens, open);
    }
    return { tokens, keywords };
}

// Whether a group opens in the middle of a command of the line, as in if [[ x ]] { ls } or
// (f() { ls; }): what is in it was read as arguments. The ( ) of a test only group its
// conditions: [[ ( -d a ) ]].
function opensGroupLater(line) {
    const marks = quoting(line);
    const bare = line.replace(/[^]/g, (char, i) => (marks[i] ? 'X' : char)).replace(TEST_EXPRESSION, 'X');
    return commandUnits(bare, true).some((unit) => {
        const words = commandWords(shellWords(unit.text), unit.text).tokens;
        return words[0] === 'function' || words.some((word) => /^\{$|^\(|(?<!=)\(\)/.test(word));
    });
}

// ( and { group commands without changing what the words inside run, so
// (git -c core.hooksPath=/dev/null commit) is that commit. The shell splits a parenthesis off a
// word and this tokenizer does not, so one glued to the first word is taken off, and at the end
// each ) that closes one, here or in an earlier unit: the subcommand of aimhooman uninstall) is
// uninstall. Behind a ( that a later unit closes, the ) of "$(cat x)" is the word's own. (( is
// arithmetic and stays. A lone } or ) only closes a group an earlier unit opened.
function stripCommandGrouping(tokens, open) {
    // Positions, not slices: a line of nothing but ( made every slice copy the rest.
    let start = 0;
    let first = tokens[0];
    let parens = -open.count;
    let braces = 0;
    while (start < tokens.length) {
        if (first === '{') {
            braces += 1;
        } else if (first !== '}' && first !== ')') {
            if (!first.startsWith('(') || first.startsWith('((')) break;
            parens += 1;
            first = first.slice(1);
            if (first) continue;
        }
        start += 1;
        first = tokens[start];
    }
    open.count = Math.max(0, -parens);
    const words = tokens.slice(start);
    if (words.length) words[0] = first;
    let end = words.length;
    while (braces && end > 0 && words[end - 1] === '}') {
        end -= 1;
        braces -= 1;
    }
    let tail;
    while (parens > 0 && end > 0) {
        const last = tail ?? words[end - 1];
        if (!last.endsWith(')')) break;
        parens -= 1;
        if (last === ')') {
            end -= 1;
            tail = undefined;
        } else {
            tail = last.slice(0, -1);
        }
    }
    words.length = end;
    if (tail !== undefined && end > 0) words[end - 1] = tail;
    return words;
}

// Where each unit of a line runs and whether that is sure, with the words of its command. After a
// cd that may have been skipped (npm test && cd web) only the rest of its && list surely runs there.
// line is the text the units were cut from, with what is inside its substitutions.
function unitPlaces(units, initialCwd, posix, uncertain, line) {
    const here = {
        cwd: initialCwd,
        directoryStack: [],
        targetUncertain: false,
        pathDialectUncertain: false,
        expandedCwd: false,
        skippable: false,
    };
    const startsIn = directoryScopes({ ...here });
    let precedingOperator = null;
    let subshellDepth = 0;
    let openCompounds = 0;
    let definesFunction = false;
    let nothingRan = posix && parseDepth === 1;
    return units.map((unit, index) => {
        if (here.skippable && !['&&', '|'].includes(precedingOperator)) here.targetUncertain = true;
        const start = startsIn(unit, { ...here });
        // Only a POSIX shell takes back what a ( ) did to its directory.
        Object.assign(here, posix ? { ...start, directoryStack: [...start.directoryStack] } : { cwd: start.cwd });
        const inSubshell = subshellDepth > 0 || unit.subshells.opens > 0;
        subshellDepth = Math.max(0, subshellDepth + unit.subshells.delta);
        const control = commandWords(shellWords(withoutRedirections(unit.text.trim(), posix), Infinity, { escape: posix }), unit.text, { posix });
        const words = [...control.keywords, control.tokens[0]];
        if (words.some((word) => INSIDE_COMPOUND.has(word))) openCompounds ||= 1;
        openCompounds += words.filter((word) => OPENS_COMPOUND.has(word)).length + Math.max(0, unit.subshells.braces);
        definesFunction ||= unit.inFunction;
        const maySkip = control.keywords.length > 0 || openCompounds > 0 || definesFunction;
        const endsCompound = /^\s*(?:\}|(?:done|fi|esac)(?![\w-]))/.test(unit.text);
        if (endsCompound && openCompounds) openCompounds -= 1;
        const unwrapped = unwrapPrefixes(control.tokens, here.cwd);
        const place = { ...here, precedingOperator, endsCompound, control, unwrapped };
        const unsure = posix
            ? precedingOperator === '||' || precedingOperator === '|' || unit.operator === '|'
            : inSubshell || uncertain || precedingOperator === '&&' || precedingOperator === '||';
        // A cd into a directory that is there does not fail, unless something ran that took it away.
        const [name, path] = unwrapped.tokens;
        const surely = nothingRan && name === 'cd' && unwrapped.tokens.length === 2 && isDirectory(directoryAfter(here.cwd, path));
        const said = line.slice(unit.start, units[index + 1]?.start);
        place.changesDirectory = applyDirectoryChange(here, unwrapped.tokens, unwrapped, surely ? '&&' : unit.operator, unsure, !posix && inSubshell, said);
        nothingRan &&= place.changesDirectory && surely;
        if (place.changesDirectory && posix) {
            here.skippable ||= precedingOperator === '&&' && !surely;
            // A loop, a condition or a function may skip it, or run it again.
            here.targetUncertain ||= maySkip;
        }
        precedingOperator = unit.operator;
        return place;
    });
}

// Where each unit of a POSIX line starts, given where the one before it ended. A cd in a ( ) or a
// job ends with it: outside holds where the line was before each ( still open, listStart where
// the list began that a & would end.
export function directoryScopes(start) {
    const outside = [];
    let listStart = start;
    let depth = 0;
    let operator = null;
    return (unit, cwd) => {
        while (outside.length > depth) [cwd, listStart] = outside.pop();
        if (operator === '&') cwd = listStart;
        if (!['&&', '||', '|'].includes(operator)) listStart = cwd;
        operator = unit.operator;
        const { delta, opens } = unit.subshells;
        for (let opened = 0; opened < opens; opened += 1) outside.push([cwd, listStart]);
        depth = Math.max(0, depth + delta);
        return cwd;
    };
}

// Where cd leads. A path longer than any system takes names no directory, and following it
// would cost more with every cd of the line.
function directoryAfter(cwd, path) {
    const next = resolveShellPath(cwd, path);
    return next?.length > 4096 ? cwd : next;
}

// Where a cd to an expanded path leads, as far as the command says: "$REPO/.git/hooks" into a .git,
// and "$(realpath .git)/hooks" too, as a substitution prints the path it names or, with dirname,
// the one above. The .git of basename "$URL" .git is no path.
function expandedDirectory(cwd, path, said) {
    const atHome = defaultOf(path).replace(/^\$(?:HOME|\{HOME\})(?=\/|$)/, '~');
    if (atHome !== path && !shellPathHasExpansion(atHome)) return directoryAfter(cwd, atHome);
    const printed = path.replace(/^(?:\$\(|`)[^]*[)`](?!\/\.git\/)/, (all) => {
        const named = !/\bbasename\s/.test(said) && /(?<![\w.-])\.git(?![\w.-])[^\s"'`);|&]*/i.exec(said.replace(SKIPPED_PATHS, ' '));
        return named ? `${named[0]}${'/..'.repeat(said.match(/\bdirname\s/g)?.length ?? 0)}` : all;
    });
    const names = maskSubstitutions(printed, substitutionSpans(printed)).split('/');
    for (const [at, name] of names.entries()) {
        const kept = name[0] === '.' && ['.git', '.aimhooman', '.config'].find((one) => matchesName(name.toLowerCase(), one));
        if (kept) return directoryAfter(cwd, [kept, ...names.slice(at + 1)].join('/'));
    }
    return cwd;
}

function applyDirectoryChange(state, tokens, unwrapped, operator, directoryExecutionUncertain, unitInSubshell, said) {
    const directoryTokens = directoryCommandTokens(tokens);
    directoryExecutionUncertain ||= unwrapped.inProgram;
    if (String(directoryTokens[0]).replace(/^[({]+/, '') === 'cd') {
        // An option can lead elsewhere behind a link; what runs next still runs in that directory.
        const words = directoryTokens.slice(1);
        const args = words.slice(Math.max(0, words.findIndex((word) => !/^-[LPeqs@]+$/.test(word))));
        const hasEndOfOptions = args[0] === '--';
        const positionals = hasEndOfOptions ? args.slice(1) : args;
        const path = positionals[0];
        const directoryEnvironmentRisk = assignmentRiskNames(unwrapped.assignments)
            .some((name) => name === 'CDPATH' || name === 'HOME');
        const hasExpansion = shellPathHasExpansion(path);
        if (hasExpansion) {
            state.expandedCwd = true;
            state.cwd = expandedDirectory(state.cwd, positionals.join(' '), said);
        }
        if (unitInSubshell || unwrapped.targetUncertain) {
            state.targetUncertain = true;
            state.pathDialectUncertain ||= shellPathIsAmbiguous(path);
            // Git run in there is not answered for, but a script is still read.
            if (unitInSubshell && positionals.length === 1 && path !== '-' && !hasExpansion) state.cwd = directoryAfter(state.cwd, path);
        } else if (positionals.length !== 1
            || (!hasEndOfOptions && path?.startsWith('-'))
            || path === '-'
            || hasExpansion) {
            // cd alone goes home, where a .a* can be ~/.aimhooman.
            if (!positionals.length) state.cwd = homedir();
            state.targetUncertain = true;
        } else {
            state.cwd = directoryAfter(state.cwd, path);
            if (isAbsolute(path) || path.startsWith('~')) state.expandedCwd = false;
            state.targetUncertain ||= directoryExecutionUncertain
                || directoryEnvironmentRisk
                || cdpathMayRedirect(path)
                || args.length < words.length
                || (operator !== '&&' && operator !== null);
            state.pathDialectUncertain ||= unwrapped.pathDialectUncertain
                || shellPathIsAmbiguous(path);
        }
        return true;
    }
    if ((unitInSubshell || unwrapped.targetUncertain)
        && ['pushd', 'popd'].includes(shellExecutable(directoryTokens[0]))) {
        state.targetUncertain = true;
        if (shellExecutable(directoryTokens[0]) === 'pushd'
            && directoryTokens.slice(1).some((arg) => !arg.startsWith('-') && shellPathHasExpansion(arg))) {
            state.expandedCwd = true;
        }
        return true;
    }
    const stackChange = updateDirectoryStack(
        tokens,
        state.cwd,
        state.directoryStack,
        operator,
        said,
    );
    if (stackChange) {
        state.cwd = stackChange.cwd;
        if (stackChange.expanded) state.expandedCwd = true;
        const directoryEnvironmentRisk = assignmentRiskNames(unwrapped.assignments)
            .some((name) => name === 'CDPATH' || name === 'HOME');
        state.targetUncertain ||= directoryExecutionUncertain
            || stackChange.uncertain
            || directoryEnvironmentRisk;
        state.pathDialectUncertain ||= stackChange.pathDialectUncertain;
        return true;
    }
    return false;
}

function updateDirectoryStack(tokens, cwd, stack, followingOperator, said) {
    const command = directoryCommandTokens(tokens);
    const executable = shellExecutable(command[0]);
    if (executable !== 'pushd' && executable !== 'popd') return null;
    const args = command.slice(1);
    const conditionalOnSuccess = followingOperator === '&&' || followingOperator === null;
    // The words of an unquoted $( ) are all of them one path: pushd $(git rev-parse --git-dir).
    const operand = args.findIndex((arg) => !arg.startsWith('-'));
    if (executable === 'pushd' && shellPathHasExpansion(args[operand])) {
        stack.push(cwd);
        return { cwd: expandedDirectory(cwd, args.slice(operand).join(' '), said), uncertain: true, pathDialectUncertain: false, expanded: true };
    }
    if (args.some((arg) => arg.startsWith('-') && arg !== '--')
        || args.some((arg) => /^[+-]\d+$/.test(arg))) {
        return { cwd, uncertain: true, pathDialectUncertain: false };
    }
    const positionals = args.filter((arg) => arg !== '--');
    if (executable === 'pushd') {
        if (positionals.length > 1) return { cwd, uncertain: true, pathDialectUncertain: false };
        if (positionals.length === 0) {
            if (!stack.length) return { cwd, uncertain: true, pathDialectUncertain: false };
            const previous = stack.pop();
            stack.push(cwd);
            return {
                cwd: previous,
                uncertain: !conditionalOnSuccess,
                pathDialectUncertain: false,
            };
        }
        const path = positionals[0];
        stack.push(cwd);
        return {
            cwd: directoryAfter(cwd, path),
            uncertain: !conditionalOnSuccess || cdpathMayRedirect(path),
            pathDialectUncertain: shellPathIsAmbiguous(path),
        };
    }
    if (positionals.length || !stack.length) {
        return { cwd, uncertain: true, pathDialectUncertain: false };
    }
    return { cwd: stack.pop(), uncertain: !conditionalOnSuccess, pathDialectUncertain: false };
}

function directoryCommandTokens(tokens) {
    let command = tokens;
    let executable = shellExecutable(command[0]);
    while (executable === '-' || executable === 'nocorrect' || executable === 'noglob') {
        command = command.slice(1);
        executable = shellExecutable(command[0]);
    }
    if (executable === 'builtin') {
        command = command.slice(1);
        if (command[0] === '--') command = command.slice(1);
    }
    return command;
}

// A literal prefix that addresses Git's index makes the staged snapshot read
// by PreToolUse stale before Git starts. This catches direct copy/install/move,
// redirection, and worktree index paths without treating every ordinary build
// command before a commit as an index replacement.
function commandMayReplaceIndex(tokens, source) {
    const text = pathText(tokens, source);
    // A path that ends in /.git/index is one whose last directory name is
    // .git; looking only at the character before it keeps the scan linear.
    return /(?:^|[\s"'=]|[^\s"']\/)\.git\/index(?:\.lock)?(?:$|[\s"'])/i.test(text)
        || /\bGIT_INDEX_FILE\b/.test(text)
        || /\bgit\s+rev-parse\b[^;&|\n]*\b--git-path(?:=|\s+)index\b/i.test(text);
}

// The same shape, asking the other question a prefix raises: it runs in the repo
// before Git starts, with write access to the hooks. A build or a test suite
// cannot take pre-commit away; writing into the hooks directory or repointing
// core.hooksPath can. Literal, like the index check above, so an ordinary
// command does not read as a bypass merely for being unmodelled.
// An include never names the hooks; it carries a core.hooksPath of its own and
// the guard is gone all the same. hooksPathOverrideConfig already counts it for
// the -c spelling, so leaving it out here would let the two spellings of one
// bypass disagree.
export function commandMayTouchHooks(tokens, source, cwd = '', isPosix = true) {
    const text = unescapeNonPosix(pathText(tokens, source), isPosix);
    // The directory need not be spelled in full to be removed: `.git/h*` takes
    // it just as well as `.git/hooks`. Match the segment and step around HEAD,
    // the only other `.git/h` an ordinary command reads.
    return /(?:^|[\s"'=/])\.git\/h(?!ead\b)/i.test(text)
        || /--git-path\s+hooks\b/i.test(text)
        || /\bhookspath\b/i.test(text)
        // A config hook runs before the managed hook of its event, and an ext
        // transport runs its URL.
        || /\bhook\.[^\s"'.=]+\.(?:command|event)\b/i.test(text)
        || /\bprotocol\.(?:ext\.)?allow\b/i.test(text)
        || namesIncludePath(text)
        // Whatever is written into .git/config can set core.hooksPath.
        || /(?:^|[\s"'=/])\.git\/config\b/i.test(text)
        || writesProtectedPath(tokens, source, cwd, isPosix);
}

// Options whose value is a pattern to match, not a path to touch:
// find -name .git, grep --exclude-dir=.git, rsync --exclude=.git.
// Single-dash predicates like -path belong to find only so PowerShell
// parameters (`Remove-Item -path .git`) are never mistaken for patterns.
const FIND_PATTERN_OPTIONS = new Set([
    '-name', '-iname', '-path', '-ipath', '-wholename', '-iwholename', '-regex', '-iregex',
]);
const PATTERN_LONG_OPTIONS = new Set([
    '--exclude', '--exclude-dir', '--exclude-from', '--include', '--ignore', '--ignore-pattern',
]);
const PATH_DESTROYERS = new Set([
    'mv', 'rm', 'rmdir', 'shred', 'unlink',
    'del', 'erase', 'move', 'rd', 'ren', 'rename',
    'remove-item', 'move-item', 'rename-item', 'ri', 'mi', 'rni',
]);

// Whether a command writes to the hooks or the config in a spelling the literal
// check misses: a glob that matches them (.git/[h]ooks, .git/*), the .git
// directory removed or moved, or the global gitconfig. A reader writes only
// through a redirect, cp, install and ln write only their last path, and a
// pattern given to find, grep or rsync is not a path.
const COPY_TARGET_DIR_COMMANDS = new Set(['cp', 'install', 'ln']);
const INSTALL_VALUE_OPTIONS = new Set([
    '-S', '--suffix', '-m', '--mode', '-o', '--owner', '-g', '--group', '--strip-program',
]);
const COPY_VALUE_OPTIONS = new Set(['-S', '--suffix', '--sparse', '--no-preserve']);
const LN_VALUE_OPTIONS = new Set(['-S', '--suffix']);

function isSedLongFlag(name, full, minLength) {
    return name.length >= minLength && full.startsWith(name);
}

function collectSedScripts(tokens, bsdSeparateDashI) {
    const scripts = [];
    let sawExplicitScript = false;
    let sawPositionalScript = false;
    let sawBareDashI = false;
    let sawFile = false;
    let sawInPlace = false;
    let afterDoubleDash = false;
    for (let i = 1; i < tokens.length; i += 1) {
        const arg = tokens[i];
        if (!afterDoubleDash && arg.startsWith('-') && arg.length > 1) {
            if (arg === '--') {
                afterDoubleDash = true;
                continue;
            }
            if (arg.startsWith('--')) {
                const eq = arg.indexOf('=');
                const flag = eq >= 0 ? arg.slice(0, eq) : arg;
                const val = eq >= 0 ? arg.slice(eq + 1) : null;
                if (isSedLongFlag(flag, '--expression', 5)) {
                    sawExplicitScript = true;
                    if (val !== null) scripts.push(val);
                    else if (typeof tokens[i + 1] === 'string') scripts.push(tokens[++i]);
                } else if (isSedLongFlag(flag, '--file', 4)) {
                    sawExplicitScript = true;
                    sawFile = true;
                    if (val === null && typeof tokens[i + 1] === 'string') i += 1;
                } else if (isSedLongFlag(flag, '--in-place', 3)) {
                    sawInPlace = true;
                } else if (isSedLongFlag(flag, '--line-length', 3)) {
                    if (val === null && typeof tokens[i + 1] === 'string') i += 1;
                }
                continue;
            }
            const chars = arg.slice(1);
            for (let j = 0; j < chars.length; j += 1) {
                const ch = chars[j];
                if (ch === 'e') {
                    sawExplicitScript = true;
                    if (j < chars.length - 1) scripts.push(chars.slice(j + 1));
                    else if (typeof tokens[i + 1] === 'string') scripts.push(tokens[++i]);
                    break;
                }
                if (ch === 'f') {
                    sawExplicitScript = true;
                    sawFile = true;
                    if (j === chars.length - 1 && typeof tokens[i + 1] === 'string') i += 1;
                    break;
                }
                if (ch === 'i' || ch === 'I') {
                    sawInPlace = true;
                    if (j === chars.length - 1) {
                        if (tokens[i + 1] === '') {
                            i += 1;
                        } else if (bsdSeparateDashI && typeof tokens[i + 1] === 'string') {
                            i += 1;
                        } else if (!bsdSeparateDashI) {
                            sawBareDashI = true;
                        }
                    }
                    break;
                }
                if (ch === 'l') {
                    if (j < chars.length - 1 && /^\d+$/.test(chars.slice(j + 1))) break;
                    if (j === chars.length - 1 && /^\d+$/.test(tokens[i + 1] ?? '')) {
                        i += 1;
                        break;
                    }
                }
            }
            continue;
        }
        if (!sawExplicitScript && !sawPositionalScript) {
            sawPositionalScript = true;
            scripts.push(arg);
        }
    }
    return { scripts, sawBareDashI, sawFile, sawInPlace };
}

function inspectSedInvocation(tokens) {
    const empty = { targets: [], sawFile: false, sawInPlace: false, sawExec: false };
    const executable = tokens?.length ? shellExecutable(tokens[0]) : '';
    if (executable !== 'sed' && executable !== 'gsed') return empty;
    const gnu = collectSedScripts(tokens, false);
    const scripts = [...gnu.scripts];
    let sawFile = gnu.sawFile;
    let sawInPlace = gnu.sawInPlace;
    if (gnu.sawBareDashI) {
        const bsd = collectSedScripts(tokens, true);
        sawFile ||= bsd.sawFile;
        sawInPlace ||= bsd.sawInPlace;
        for (const script of bsd.scripts) {
            if (!scripts.includes(script)) scripts.push(script);
        }
    }
    const skipDelimited = (line, start, count, allowBracketInFirst = true) => {
        const delim = line[start];
        let seps = 0;
        let q = start + 1;
        for (; q < line.length && seps < count; q += 1) {
            if (line[q] === '\\') { q += 1; continue; }
            if (seps === 0 && allowBracketInFirst && line[q] === '[' && delim !== '[') {
                q += 1;
                if (q < line.length && line[q] === '^') q += 1;
                if (q < line.length && line[q] === ']') q += 1;
                while (q < line.length && line[q] !== ']') {
                    if (line[q] === '[' && q + 1 < line.length && (line[q + 1] === ':' || line[q + 1] === '.' || line[q + 1] === '=')) {
                        const marker = line[q + 1];
                        const close = line.indexOf(`${marker}]`, q + 2);
                        if (close >= 0) {
                            q = close + 2;
                            continue;
                        }
                    }
                    q += 1;
                }
                continue;
            }
            if (line[q] === delim) seps += 1;
        }
        return seps === count ? q : -1;
    };
    const targets = [];
    let sawExec = false;
    for (const script of scripts) {
        for (const rawLine of String(script).split('\n')) {
            const line = rawLine.trim();
            if (!line) continue;
            for (let p = 0; p < line.length;) {
                while (p < line.length && /[\s;{}!,0-9$]/.test(line[p])) p += 1;
                if (p >= line.length) break;
                if (line[p] === '/') {
                    const next = skipDelimited(line, p, 1, true);
                    if (next < 0) break;
                    p = next;
                    continue;
                }
                if (line[p] === '\\' && p + 1 < line.length) {
                    const next = skipDelimited(line, p + 1, 1, true);
                    if (next < 0) break;
                    p = next;
                    continue;
                }
                const cmd = line[p];
                if (cmd === '#' || cmd === 'a' || cmd === 'i' || cmd === 'c' || cmd === 'r' || cmd === 'R') {
                    break;
                }
                if (cmd === 'e') {
                    sawExec = true;
                    break;
                }
                if (cmd === 's' && p + 1 < line.length && !/\s/.test(line[p + 1])) {
                    let q = skipDelimited(line, p + 1, 2, true);
                    if (q < 0) break;
                    while (q < line.length && /[gipImMe0-9]/.test(line[q])) {
                        if (line[q] === 'e') sawExec = true;
                        q += 1;
                    }
                    if (line[q] === 'w' || line[q] === 'W') {
                        const file = line.slice(q + 1).trim();
                        if (file) targets.push(file);
                        break;
                    }
                    p = q;
                    continue;
                }
                if (cmd === 'y' && p + 1 < line.length && !/\s/.test(line[p + 1])) {
                    const q = skipDelimited(line, p + 1, 2, false);
                    if (q < 0) break;
                    p = q;
                    continue;
                }
                if (cmd === 'w' || cmd === 'W') {
                    const file = line.slice(p + 1).trim();
                    if (file) targets.push(file);
                    break;
                }
                if (cmd === ':' || cmd === 'b' || cmd === 't' || cmd === 'T') {
                    const stop = line.slice(p + 1).search(/[;}]/);
                    if (stop < 0) break;
                    p = p + 1 + stop + 1;
                    continue;
                }
                p += 1;
            }
        }
    }
    return { targets, sawFile, sawInPlace, sawExec };
}

function sedWriteTargets(tokens) {
    return inspectSedInvocation(tokens).targets;
}

export function sedInPlace(tokens) {
    return inspectSedInvocation(tokens).sawInPlace;
}

const SHORT_PATH_FLAGS = new Map([
    ['curl', 'o'],
    ['patch', 'od'],
    ['sort', 'o'],
    ['tar', 'Cf'],
    ['unzip', 'd'],
    ['wget', 'OP'],
]);

function attachedShortPathValues(executable, word) {
    if (!word.startsWith('-') || word.startsWith('--') || word.length <= 2) return [];
    const values = [];
    const flagChars = SHORT_PATH_FLAGS.get(executable);
    if (flagChars) {
        const chars = word.slice(1);
        for (const flagChar of flagChars) {
            const at = chars.indexOf(flagChar);
            if (at >= 0 && at < chars.length - 1) values.push(chars.slice(at + 1));
        }
    }
    const general = /^-[A-Za-z]+((?:~\/|\/|\.{1,2}[/\\]|\.(?:git(?:[/\\]|config)|config[/\\]git)).+)$/i.exec(word);
    if (general) values.push(general[1]);
    return values;
}

const isTargetDirLong = (flag) => flag.length >= 4 && '--target-directory'.startsWith(flag);
const PS_DEST_FLAG = /^-(?:des|dest|desti|destin|destina|destinat|destinati|destinatio|destination)(?::(.+))?$/i;
const PS_COPY_SOURCE_FLAG = /^-(?:p|pa|pat|path|li|lit|lite|liter|litera|literal|literalp|literalpa|literalpat|literalpath)(?::(.+))?$/i;
const PS_COPY_OTHER_VALUE_FLAG = /^-(?:fi|fil|filt|filte|filter|in|inc|incl|inclu|includ|include|ex|exc|excl|exclu|exclud|exclude|cr|cre|cred|crede|creden|credent|credenti|credentia|credential|fr|fro|from|froms|fromse|fromses|fromsess|fromsessi|fromsessio|fromsession|to|tos|tose|toses|tosess|tosessi|tosessio|tosession)(?::(.*))?$/i;
const PS_COPY_SWITCH_FLAG = /^-(?:fo|for|forc|force|re|rec|recu|recur|recurs|recurse|pas|pass|passt|passth|passthr|passthru|con|cont|conta|contai|contain|containe|container|conf|confi|confir|confirm|wh|wha|what|whati|whatif)(?::.*)?$/i;

export function unescapeNonPosix(word, isPosix) {
    const text = String(word || '');
    if (isPosix) return text;
    return text
        .replace(/`u\{([0-9a-fA-F]{1,6})\}/g, (match, hex) => {
            const code = parseInt(hex, 16);
            return code <= 0x10ffff ? String.fromCodePoint(code) : match;
        })
        .replace(/`/g, '')
        .replace(/(?<!\[)\^(.)/g, '$1');
}

function pathLastSegment(word) {
    const normalized = String(word || '').replace(/\\/g, '/').replace(/\/+$/, '');
    return normalized ? normalized.split('/').at(-1) : '';
}

function writesProtectedPath(tokens, source, cwd = '', isPosix = true) {
    const executable = shellExecutable(unescapeNonPosix(tokens[0], isPosix));
    const reader = DATA_ARGUMENT_PROGRAMS.has(executable) || onlyReads(tokens);
    const targets = [
        ...redirectTargets(source, { escape: isPosix }),
        ...sedWriteTargets(tokens),
    ];
    if (namesHooksPath(cwd) && (!reader || targets.some((target) => /[$`]/.test(target)))) return true;
    const targetDirCopy = COPY_TARGET_DIR_COMMANDS.has(executable);
    const hasTargetDirFlag = targetDirCopy || executable === 'mv';
    const copyValueOptions = executable === 'install'
        ? INSTALL_VALUE_OPTIONS
        : executable === 'cp'
            ? COPY_VALUE_OPTIONS
            : LN_VALUE_OPTIONS;
    const copyValueShortChars = executable === 'install' ? 'Smog' : 'S';
    const psCopyCommand = !isPosix && (executable === 'cp' || executable === 'copy');
    const written = [];
    const psSources = [];
    const optionValues = [];
    const targetDirs = [];
    let sawTrailingOption = false;
    if (!reader) {
        let afterDoubleDash = false;
        const isPatternOption = (flag) => (
            (executable === 'find' && FIND_PATTERN_OPTIONS.has(flag))
            || (!PATH_DESTROYERS.has(executable) && PATTERN_LONG_OPTIONS.has(flag))
        );
        for (let i = 1; i < tokens.length; i += 1) {
            const word = tokens[i];
            const cleanWord = unescapeNonPosix(word, isPosix);
            if (afterDoubleDash) {
                written.push(word);
                continue;
            }
            if (word === '--') {
                afterDoubleDash = true;
                continue;
            }
            if (targetDirCopy && written.length >= 2 && word.startsWith('-')) {
                sawTrailingOption = true;
            }
            const psDest = psCopyCommand ? PS_DEST_FLAG.exec(cleanWord) : null;
            const psSource = psCopyCommand && !psDest ? PS_COPY_SOURCE_FLAG.exec(cleanWord) : null;
            const psOtherValue = psCopyCommand && !psDest && !psSource
                ? PS_COPY_OTHER_VALUE_FLAG.exec(cleanWord)
                : null;
            const attached = !targetDirCopy && cleanWord.startsWith('-') && !cleanWord.startsWith('--')
                ? /^(-[A-Za-z][A-Za-z0-9_-]*)[:=](.+)$/.exec(cleanWord)
                : null;
            if (isPatternOption(word)) {
                i += 1;
            } else if (psDest) {
                if (psDest[1] !== undefined) targetDirs.push(psDest[1]);
                else if (typeof tokens[i + 1] === 'string') targetDirs.push(tokens[++i]);
            } else if (psSource) {
                if (psSource[1] !== undefined) psSources.push(psSource[1]);
                else if (typeof tokens[i + 1] === 'string') psSources.push(tokens[++i]);
            } else if (psOtherValue) {
                if (psOtherValue[1] === undefined && typeof tokens[i + 1] === 'string') i += 1;
            } else if (psCopyCommand && PS_COPY_SWITCH_FLAG.test(cleanWord)) {
                continue;
            } else if (attached) {
                if (!isPatternOption(attached[1])) optionValues.push(attached[2]);
            } else if (hasTargetDirFlag && (word === '-t' || isTargetDirLong(word))
                && typeof tokens[i + 1] === 'string') {
                targetDirs.push(tokens[++i]);
            } else if (hasTargetDirFlag && copyValueOptions.has(word) && typeof tokens[i + 1] === 'string') {
                i += 1;
            } else if (word.startsWith('--') && word.includes('=')) {
                const eq = word.indexOf('=');
                const flag = word.slice(0, eq);
                const value = word.slice(eq + 1);
                if (isPatternOption(flag)) continue;
                if (hasTargetDirFlag && isTargetDirLong(flag)) targetDirs.push(value);
                else optionValues.push(value);
            } else if (hasTargetDirFlag && word.startsWith('-') && !word.startsWith('--') && word.length > 2) {
                const chars = word.slice(1);
                for (let j = 0; j < chars.length; j += 1) {
                    const ch = chars[j];
                    if (ch === 't') {
                        if (j < chars.length - 1) targetDirs.push(chars.slice(j + 1));
                        else if (typeof tokens[i + 1] === 'string') targetDirs.push(tokens[++i]);
                        break;
                    }
                    if (copyValueShortChars.includes(ch)) {
                        if (j === chars.length - 1 && typeof tokens[i + 1] === 'string') i += 1;
                        break;
                    }
                }
            } else if (!hasTargetDirFlag && word.startsWith('-') && !word.startsWith('--')) {
                for (const val of attachedShortPathValues(executable, cleanWord)) optionValues.push(val);
            } else if (!word.startsWith('-')) {
                written.push(word);
                if (!targetDirCopy) {
                    const keyValue = /^[A-Za-z_][A-Za-z0-9_-]*=(.+)$/.exec(cleanWord);
                    if (keyValue) optionValues.push(keyValue[1]);
                }
            }
        }
    }
    const paths = targetDirCopy
        ? (targetDirs.length ? targetDirs : (sawTrailingOption && written.length > 1 ? written.slice(1) : written.slice(-1)))
        : [...written, ...targetDirs, ...optionValues];
    const destroys = PATH_DESTROYERS.has(executable)
        || (executable === 'find' && tokens.some((word) => ['-delete', '-exec', '-execdir', '-ok'].includes(word)));
    const inGit = insideGitDirectory(cwd);
    const gitBase = inGit ? String(cwd).replace(/\\/g, '/') : '';
    const matchesProtected = (word) => {
        const unescaped = unescapeNonPosix(word, isPosix);
        const candidates = unescaped === word ? [word] : [word, unescaped];
        return candidates.some((cand) => {
            if (namesGitInternals(cand, destroys)) return true;
            // After cd ~ a .a* can be ~/.aimhooman, and after cd ~/.config a git/config is the global one.
            if (cwd && (/[*?[]/.test(cand) || /[\\/]\.config(?:[\\/]git)?$/.test(cwd)) && !/[\r\n\t]|^\s|\s$|^[/~$\\]|^[A-Za-z]:/.test(cand)
                && namesGlobalGitConfig(posixPath.join(String(cwd).replace(/\\/g, '/'), String(cand).replace(/\\/g, '/')), destroys)) return true;
            // A word that starts with an expansion can be a name in this directory.
            if (!inGit || /[\r\n\t]|^\s|\s$/.test(cand) || /^[/~\\]/.test(cand)) return false;
            return namesGitInternals(posixPath.join(gitBase, String(cand).replace(/\\/g, '/')), destroys);
        });
    };
    if ([...paths, ...targets].some(matchesProtected)) return true;
    if (isFind(tokens[0]) && findInGit(tokens, cwd).harms.some((file) => !file.state)) return true;
    // Copying a file or directory named `config`, `config.worktree`, or `hooks`
    // directly into `.git` (or `.` while inside `.git`) writes `.git/config` or
    // `.git/hooks` even though the destination operand itself only names `.git`.
    if (targetDirCopy) {
        const sources = targetDirs.length
            ? [...psSources, ...written]
            : [...psSources, ...written.slice(0, -1)];
        if (sources.length) {
            for (const dest of paths) {
                const rawDest = unescapeNonPosix(dest, isPosix);
                const resolvedDest = inGit && rawDest && !/[\r\n\t]|^\s|\s$/.test(rawDest) && !/^[/~\\]/.test(rawDest)
                    ? posixPath.join(gitBase, rawDest.replace(/\\/g, '/'))
                    : rawDest;
                if (namesGitInternals(resolvedDest, true) && !namesGitInternals(resolvedDest, false)) {
                    for (const src of sources) {
                        const base = pathLastSegment(unescapeNonPosix(src, isPosix));
                        if (base && namesGitInternals(posixPath.join(resolvedDest.replace(/\\/g, '/'), base), false)) {
                            return true;
                        }
                    }
                }
            }
        }
    }
    return false;
}

// What find meets in the Git directory of a repository it starts in or above: the directories it
// walks into, then the files that hold a hook, the config or what aimhooman keeps. A rule file
// there has a name of the user's own, which only a pattern takes.
const STATE_FILES = ['config.json', 'ignored-notice.json', 'incomplete-notice.json', 'overrides.json', 'precommit-clean.json', 'refused-commits', 'reviews-shown.json'];
const GIT_TREE = [
    ...['', '/hooks', '/aimhooman', '/aimhooman/chained', '/aimhooman/rules'].map((below) => ({ below, type: 'd' })),
    ...[
        '/config', ...MANAGED_HOOKS.flatMap((name) => [`/hooks/${name}`, `/aimhooman/chained/${name}`]),
        ...STATE_FILES.map((name) => `/aimhooman/${name}`), '/aimhooman/rules/\x02.json',
    ].map((below) => ({ below, type: 'f' })),
].map((file) => ({ ...file, name: `.git${file.below}`.split('/').at(-1), state: file.below.startsWith('/aimhooman') }));

// A pattern for every file, or for every file of one kind, names none of them: *, *.*, *.json,
// */*. The kind is kept, for the one name that is all kind: .git.
const FIND_ANY_FILE = /^(?:\.\/)?(?:\*\/)*\*(\.\*|\.[^*?[\]{}$`/]+)?$/;

// find's expression as a tree: -o binds least, then the tests that stand side by side, then !
// and ( ). A test this does not know may hold, and the word behind it is its own unless it
// starts another.
function findExpression(words) {
    let at = 0;
    let depth = 0;
    const inside = (read) => {
        if ((depth += 1) > 64) throw new RangeError('find');
        const inner = read();
        depth -= 1;
        return inner;
    };
    const one = () => {
        const word = words[at++];
        if (word === undefined) return { holds: 'T' };
        if (/^\\?\($/.test(word)) {
            const inner = inside(list);
            if (/^\\?\)$/.test(words[at] ?? '')) at += 1;
            return inner;
        }
        if (/^(?:\\?!|-not)$/.test(word)) return { not: inside(one) };
        if (/^-(?:exec|execdir|ok|okdir)$/.test(word)) {
            // The program ends at a ; or at the + behind {}.
            let end = at;
            while (end < words.length && !/^\\?;$/.test(words[end]) && !(words[end] === '+' && words[end - 1] === '{}')) end += 1;
            const ran = words.slice(at, end);
            at = end + 1;
            // The program is handed the file, or runs in its directory and can reach it by a word
            // that is its name. One that only reads can still print where the file is.
            const handed = ran.some((part) => part.includes('{}'));
            if (!ran.length || !(handed || word.endsWith('dir'))) return { acts: 'runs' };
            const byName = handed ? null : [...new Set(ran.flatMap((part) => part.split(/\s+/)).map((piece) => piece.split('/').at(-1).toLowerCase()))];
            return { acts: onlyReads(ran) ? 'shows' : 'harms', byName };
        }
        if (word === '-delete') return { acts: 'harms' };
        if (/^-(?:print0?|ls)$/.test(word)) return { acts: 'prints' };
        if (/^-(?:printf|fprint0?|fls|fprintf)$/.test(word)) {
            at += word === '-fprintf' ? 2 : 1;
            return { acts: 'prints' };
        }
        if (word === '-prune') return { prunes: true };
        const test = /^-i?(?:(name)|(path|wholename)|regex)$/.exec(word);
        if (test) return { test: test[1] ?? (test[2] ? 'path' : 'regex'), pattern: String(words[at++] ?? '') };
        if (/^-x?type$/.test(word)) return { types: String(words[at++] ?? '') };
        if (/^-(?:max|min)depth$/.test(word)) {
            at += 1;
            return { holds: 'T' };
        }
        if (/^-(?:depth|d|true|mount|xdev|follow|noleaf|daystart)$/.test(word)) return { holds: 'T' };
        if (at < words.length && !/^(?:[-,]|\\?[()!]$)/.test(words[at])) at += 1;
        return { holds: 'M' };
    };
    const all = () => {
        const parts = [];
        while (at < words.length && !/^(?:-o|-or|,|\\?\))$/.test(words[at])) {
            if (/^-a(?:nd)?$/.test(words[at])) at += 1;
            else parts.push(one());
        }
        return parts.length === 1 ? parts[0] : { all: parts };
    };
    const any = () => {
        const parts = [all()];
        while (/^-o(?:r)?$/.test(words[at] ?? '')) {
            at += 1;
            parts.push(all());
        }
        return parts.length === 1 ? parts[0] : { any: parts };
    };
    function list() {
        const parts = [any()];
        while (words[at] === ',') {
            at += 1;
            parts.push(any());
        }
        return parts.length === 1 ? parts[0] : { each: parts };
    }
    const whole = [];
    while (at < words.length) {
        // A ) that closes nothing.
        if (/^\\?\)$/.test(words[at])) at += 1;
        else whole.push(list());
    }
    return { all: whole };
}

// What the expression does with one file: T it holds, F it does not, M it may. seen takes what
// was reached on the way: a test that names the file, what was done with it, and a -prune that
// is sure to run.
function findHolds(node, file, sure, seen) {
    if (node.all) {
        let value = 'T';
        for (const part of node.all) {
            const one = findHolds(part, file, sure && value === 'T', seen);
            if (one === 'F') return 'F';
            if (one === 'M') value = 'M';
        }
        return value;
    }
    if (node.any) {
        let value = 'F';
        for (const part of node.any) {
            const one = findHolds(part, file, sure && value === 'F', seen);
            if (one === 'T') return 'T';
            if (one === 'M') value = 'M';
        }
        return value;
    }
    if (node.each) return node.each.reduce((_, part) => findHolds(part, file, sure, seen), 'T');
    if (node.not) {
        const one = findHolds(node.not, file, sure, seen);
        return one === 'M' ? 'M' : one === 'T' ? 'F' : 'T';
    }
    if (node.acts) {
        const reaches = !node.byName || node.byName.some((piece) => piece.includes(file.name) || matchesName(piece, file.name));
        seen[!reaches ? 'runs' : node.acts === 'shows' ? 'prints' : node.acts] = true;
        return node.acts === 'prints' ? 'T' : 'M';
    }
    if (node.prunes) {
        seen.cut ||= sure;
        return 'T';
    }
    if (node.types !== undefined) return /[$`]/.test(node.types) ? 'M' : node.types.includes(file.type) ? 'T' : 'F';
    if (!node.test) return node.holds;
    if (node.shown === undefined) node.shown = patternsShown(node);
    // A test past reading, or a path from a root nobody knows, can be any of the files.
    if (!node.shown || (node.test !== 'name' && file.path === null)) {
        seen.named = true;
        return 'M';
    }
    let value = 'F';
    for (const pattern of node.shown) {
        let takes;
        if (node.test === 'name') takes = matchesName(pattern, file.name);
        else {
            // To find a / is a character like any other: * and ? take it too.
            node.globs ??= new Map();
            if (!node.globs.has(pattern)) node.globs.set(pattern, globToRegExp(pattern.replace(/\//g, '\x01')));
            takes = node.globs.get(pattern).test(file.path.replace(/\//g, '\x01'));
        }
        if (!takes) continue;
        value = node.open || node.test === 'regex' ? 'M' : 'T';
        const anyFile = FIND_ANY_FILE.exec(pattern);
        if (!anyFile || anyFile[1] === file.name) seen.named = true;
    }
    return value;
}

// The patterns a test of find stands for, in lower case: its own where the line shows it whole. A
// name in it is each value the line shows for the name, and any text besides, which is what an
// expansion the line does not show can be: a star. A name the second reading writes out is read
// there. Null where the patterns are past listing, or the test is a regex past reading.
function patternsShown(node) {
    const text = withoutWrittenOut(node.pattern, true);
    if (text.includes('\0')) return [];
    // A $ with nothing to expand behind it is the end of a regex.
    node.open = /`|\$[\w{(@*#?!$-]/.test(text);
    let texts = [text];
    const asked = new Set();
    for (const [all, bare, braced, changed] of text.matchAll(/\$(?:([A-Za-z_]\w*)|\{([A-Za-z_]\w*)([^{}]*)\})/g)) {
        if (asked.has(all)) continue;
        asked.add(all);
        const given = valuesShown(bare ?? braced);
        // A value the line builds, or shows and then cuts: ${NAME%_}.
        if (!given || (changed && given.length)) return null;
        texts = texts.flatMap((one) => [one, ...given.map((value) => one.replaceAll(all, () => value))]);
        if (texts.length > 64) return null;
    }
    const any = node.test === 'regex' ? '.*' : '*';
    texts = texts.map((one) => (node.open ? one.replace(EXPANSION_IN_NAME, any) : one).toLowerCase());
    if (node.test === 'regex') {
        const patterns = texts.map(regexAsPatterns);
        return patterns.includes(null) ? null : patterns.flat();
    }
    // A backslash in a pattern stands for the character behind it, and two stars for one.
    return texts.map((one) => one.replace(/\\(.)/g, '$1').replace(/\*{2,}/g, '*'));
}

// The values the whole line gives a name: each NAME=value and each word of for NAME in, as it is
// written, with the expansions in it. Null where it builds one, NAME+=, gives one this cannot
// read, or was asked about more names than it is gone through for. What a name holds from
// elsewhere (read, the environment) is no part of this.
const GIVEN_WORD = String.raw`(?:[^\s;&|()<>'"$\x60\\]|'[^'\n]*'|"[^"\\\n]*"|\$\([^()\n]*\)|\x60[^\x60\n]*\x60|\$\{[^{}\n]*\}|\$)*`;
function valuesShown(name) {
    if (shownInLine.has(name)) return shownInLine.get(name);
    let values = null;
    if (shownInLine.size < 64 && !new RegExp(String.raw`(?<![\w$])${name}\+=`).test(outerLine)) {
        values = [];
        for (const [, value, rest] of outerLine.matchAll(new RegExp(String.raw`(?<![\w$])${name}=(${GIVEN_WORD})(.?)`, 'g'))) {
            if (rest && !/[\s;&|)]/.test(rest)) {
                values = null;
                break;
            }
            values.push(value);
        }
        for (const [, list] of values ? outerLine.matchAll(new RegExp(String.raw`\b(?:for|select)\s+${name}\s+in\b([^;\n]*)`, 'g')) : []) {
            values.push(...list.match(new RegExp(GIVEN_WORD.slice(0, -1) + '+', 'g')) ?? []);
        }
        values &&= [...new Set(values.map((value) => value.replace(/["']/g, '')))];
    }
    shownInLine.set(name, values);
    return values;
}

// A regex made of text, . and .* and of groups of such alternatives, as the patterns that take
// every path it takes. Null for one that holds more: a class, a count, an escape. Either
// spelling of a group counts, \( \| \) and ( | ): a path in .git has neither sign in it.
function regexAsPatterns(regex) {
    let texts = [regex];
    const group = /\\?\(((?:[^()\\]|\\[^()])*?)\\?\)(?![*+?{]|\\[+?{])/;
    for (let found = true, groups = 0; found; groups += 1) {
        if (groups > 16) return null;
        found = false;
        texts = texts.flatMap((text) => {
            const at = group.exec(text);
            if (!at) return [text];
            found = true;
            return at[1].split(/\\?\|/).map((part) => `${text.slice(0, at.index)}${part}${text.slice(at.index + at[0].length)}`);
        });
        if (texts.length > 64) return null;
    }
    texts = texts.flatMap((text) => text.split(/\\?\|/)).map((text) => text.replace(/^\^/, '').replace(/\$$/, ''));
    if (texts.length > 64 || texts.some((text) => !/^(?:\.\*|\\[./_-]|[\w./ -])*$/.test(text))) return null;
    return texts.map((text) => text.replace(/\\([./_-])|\.\*|\./g, (all, escaped) => escaped ?? (all === '.*' ? '*' : '?')).replace(/\*{2,}/g, '*'));
}

// What a find that starts in or above the directory it runs in does with the hooks, the config
// and what aimhooman keeps: the files below .git that one of its tests names and that it prints
// (prints), and those it removes or hands to a program that can write (harms). find . -name
// pre-push -delete names a hook, find . -type f -delete names nothing, as rm -rf . does not.
const FIND_READ = new WeakMap();
// find, or GNU find under the name it has beside another.
const isFind = (word) => /^g?find$/.test(shellExecutable(word));
function findInGit(tokens, cwd = '') {
    const before = FIND_READ.get(tokens);
    if (before?.cwd === cwd) return before.found;
    let found;
    try {
        found = readFind(tokens, cwd);
    } catch {
        // An expression nested past reading: every file counts.
        found = { prints: GIT_TREE, harms: tokens.some((word) => /^-(?:delete|exec|execdir|ok|okdir)$/.test(word)) ? GIT_TREE : [] };
    }
    FIND_READ.set(tokens, { cwd, found });
    return found;
}

// Where find comes by a Git directory from one root, as it prints the path, and how deep below
// the root that is. The repository is in the directory the whole line starts in or in one above
// it, so a root reaches it from any of those: ., .., src/.., /, ~, and after cd src, .. again. A
// root below them reaches nothing. Where the line does not show the directory, path and depth
// are unknown, and a root the shell still has to expand can be any of the usual ones.
// macOS keeps /tmp, /var and /etc below /private and names a directory there either way.
const samePlace = (path) => path.replace(/^\/private(?=\/(?:tmp|var|etc)(?:\/|$))/, '');

function gitDirectoriesFrom(given, here, base) {
    const drive = /^[a-z]:/.exec(base)?.[0] ?? '';
    // /c/Users is C:/Users where the directory has a drive.
    const written = (/^~(?:\/|$)/.test(given) ? `${homedir()}${given.slice(1)}` : given).replace(/\\/g, '/').toLowerCase()
        .replace(/^\/([a-z])(?=\/|$)/, (all, letter) => (drive ? `${letter}:` : all));
    const root = samePlace(written);
    const lead = written.endsWith('/') ? written : `${written}/`;
    const repository = base.slice(drive.length).split('/').filter(Boolean);
    if (/[$`*?[\]{}]/.test(root)) {
        // A pattern takes no name that starts with a dot unless it starts with one itself.
        if (!/[$`{}]/.test(root) && !/^[.~/]|^[a-z]:|(?:^|\/)\.\.(?:\/|$)/.test(root)) return [];
        return [`${lead}.git`, './.git', ...(base ? [`${base}/.git`] : []), ...repository.slice(-3).map((_, up, last) => `${'../'.repeat(last.length - up)}${last.slice(up).join('/')}/.git`)]
            .map((path) => ({ path, depth: null }));
    }
    const rootDrive = /^[a-z]:/.exec(root)?.[0] ?? '';
    const absolute = root.startsWith('/', rootDrive.length);
    // An absolute root where nobody knows the directory, or one whose drive the line does not show.
    if (absolute && (!base || (drive && !rootDrive))) return [{ path: null, depth: null }];
    if (rootDrive !== (absolute ? drive : '')) return [];
    // A cd can go to another drive, and on Windows it gives a directory that has none the current one.
    const hereDrive = /^[a-z]:/.exec(here)?.[0] ?? '';
    if (!absolute && drive && hereDrive && hereDrive !== drive) return [];
    const parts = absolute ? [] : here.slice(hereDrive.length).split('/').filter(Boolean);
    for (const part of root.slice(rootDrive.length).split('/')) {
        if (part === '..') {
            // Above a directory nobody knows.
            if (!parts.length && !here) return [{ path: null, depth: null }];
            parts.pop();
        } else if (part && part !== '.') parts.push(part);
    }
    // In a directory nobody knows, the root that is that directory may hold the repository.
    if (!base) return parts.length ? [] : [{ path: `${lead}.git`, depth: 1 }];
    if (parts.length > repository.length || parts.some((part, at) => part !== repository[at])) return [];
    const down = repository.slice(parts.length);
    if (down.length > 16) return [{ path: null, depth: null }];
    return Array.from({ length: down.length + 1 }, (_, deep) => ({ path: `${lead}${down.slice(0, deep).map((part) => `${part}/`).join('')}.git`, depth: deep + 1 }));
}

// What it meets below the home directory: the global config, and the hooks init --global installs.
const HOME_TREE = [
    ...['/.aimhooman', '/.aimhooman/hooks', '/.config/git'].map((below) => ({ below, type: 'd' })),
    ...['/.gitconfig', '/.config/git/config', ...MANAGED_HOOKS.map((name) => `/.aimhooman/hooks/${name}`)].map((below) => ({ below, type: 'f' })),
].map((file) => ({ ...file, name: file.below.split('/').at(-1), state: false, home: true }));

// Where it comes by those from one root: the home directory, or one between it and them.
function homeFrom(given, cwd) {
    const place = /^[~$/]|^[a-z]:/i.test(given) ? given : `${cwd}/${given}`;
    const names = posixPath.normalize(place.replace(/\\/g, '/')).replace(/(?<=.)\/$/, '').split('/');
    const at = belowHome(names);
    if (at === undefined) return [];
    const root = names.slice(at).map((name) => `/${name.toLowerCase()}`).join('');
    const entries = HOME_TREE.filter(({ below }) => !root || below === root || below.startsWith(`${root}/`));
    return entries.length ? [{ path: names.slice(0, at).join('/').toLowerCase(), depth: at - names.length, entries }] : [];
}

function readFind(tokens, cwd) {
    // The options that stand before the roots.
    let from = 1;
    while (/^-[HLPEXdsx]+$/.test(tokens[from] ?? '')) from += 1;
    const args = tokens.slice(from);
    const first = args.findIndex((word) => /^(?:-|\\?[(!]$)/.test(word));
    const words = first < 0 ? [] : args.slice(first);
    const [here, base] = [cwd, outerCwd || cwd].map((directory) => samePlace(String(directory || '').replace(/\\/g, '/').replace(/\/+$/, '').toLowerCase()));
    const roots = first < 0 ? args : args.slice(0, first);
    const starts = (roots.length ? roots : ['.']).flatMap((given) => [...gitDirectoriesFrom(given, here, base), ...homeFrom(given, cwd)]);
    if (!starts.length) return { prints: [], harms: [] };
    const tree = findExpression(words);
    // An expression with more tests or longer patterns than can be tried on each file names them all.
    let tests = 0;
    let length = 0;
    words.forEach((word, at) => {
        if (!/^-i?(?:name|path|wholename|regex)$/.test(word)) return;
        tests += 1;
        length += words[at + 1]?.length ?? 0;
    });
    if (tests * starts.length > 4000 || length * starts.length > 16 * 1024) throw new RangeError('find');
    const limit = (option) => {
        const at = words.lastIndexOf(option);
        return at < 0 || !/^\d+$/.test(words[at + 1] ?? '') ? null : Number(words[at + 1]);
    };
    const deepest = limit('-maxdepth');
    const shallowest = limit('-mindepth');
    // -delete works from the leaves up, and so does -depth: -prune then cuts nothing off.
    const prunes = !tokens.some((word) => /^-(?:delete|depth|d)$/.test(word));
    // With no action of its own find prints what its expression holds for.
    const printsAll = !words.some((word) => /^-(?:delete|exec|execdir|ok|okdir|print0?|printf|ls|fls|fprint0?|fprintf)$/.test(word));
    const prints = new Set();
    const harms = new Set();
    for (const { path, depth, entries = GIT_TREE } of starts) {
        const cut = [];
        for (const entry of entries) {
            if (cut.some((below) => entry.below.startsWith(`${below}/`))) continue;
            const level = depth === null ? null : depth + entry.below.split('/').length - 1;
            if (level !== null && deepest !== null && level > deepest) continue;
            if (level !== null && shallowest !== null && level < shallowest) continue;
            const seen = {};
            const value = findHolds(tree, { ...entry, path: path === null ? null : `${path}${entry.below}` }, true, seen);
            if (prunes && seen.cut && entry.type === 'd') cut.push(entry.below);
            if (!seen.named) continue;
            if (seen.harms) harms.add(entry);
            if (seen.prints || (printsAll && value !== 'F')) prints.add(entry);
        }
    }
    return { prints: [...prints], harms: [...harms] };
}

// The line with the path in .git that a find prints spelled out behind the substitution that
// holds it, as it is behind $(git rev-parse --git-dir): rm -f $(find . -name pre-push) names
// the hook for rm. What a substitution holds inside it is spelled first, and a text that was
// spelled is not gone through again when the substitution cut from it is read.
function spellFinds(text, cwd, depth = 0) {
    if (depth > 8 || !/(?<![\w.-])g?find(?![\w.-])/.test(text) || SPELLED_FINDS.has(`${cwd}\0${text}`)) return text;
    let spelled = '';
    let from = 0;
    for (const { start, end, inner } of substitutionSpans(text, true)) {
        const open = text[start] === '`' ? 1 : 2;
        if (inner === null || text.slice(start + open, end - 1) !== inner) continue;
        const found = shellUnits(inner, { escape: true }).flatMap((unit) => {
            const words = shellWords(unit.text, Infinity, { escape: true });
            const at = words.findIndex((word) => !isAssignment(word) && !/^(?:command|env|exec|nice|nohup|sudo|time)$/.test(word));
            return at >= 0 && isFind(words[at]) ? findInGit(words.slice(at), cwd).prints.filter((file) => !file.state) : [];
        });
        const tail = found.length && !text.startsWith('/.git/', end) ? `${found[0].home ? '' : '/.git'}${found[0].below || '/'}` : '';
        spelled += `${text.slice(from, start + open)}${spellFinds(inner, cwd, depth + 1)}${text[end - 1]}${tail}`;
        from = end;
    }
    spelled += text.slice(from);
    if (SPELLED_FINDS.size >= 256) SPELLED_FINDS.clear();
    SPELLED_FINDS.add(`${cwd}\0${spelled}`);
    return spelled;
}

function interpreterCodeTouchesHooks(tokens, cwd = '') {
    const program = interpreterCode(tokens);
    if (!program?.code) return false;
    const code = program.code.replace(/\\/g, '/').replace(NESTED_GIT, '.git/');
    return /(?:^|[\s"'=/(`])\.git\/h(?!ead\b)/i.test(code)
        || /(?:^|[\s"'=/(`])\.git\/config\b/i.test(code)
        || /--git-path\s+hooks\b/i.test(code)
        || /(?:^|[\s"'=/(`])(?:\.gitconfig|\.config\/git\/config|\/etc\/gitconfig|\.aimhooman\/hooks)\b/i.test(code)
        || (insideGitDirectory(cwd) && /(?:^|[\s"'=/(`])(?:hooks|config(?:\.worktree)?)\b/i.test(code));
}

// A submodule keeps hooks, config and state of its own in .git/modules/<name>, and a worktree its
// config in .git/worktrees/<name>: they are read as those in .git.
const NESTED_GIT = /\.git\/(?:modules\/[^\s"'`]{1,200}?|worktrees\/[^\s"'`/]+)\/(?=(?:hooks|aimhooman|config)\b)/gi;

// What such a path has in it, spelled or as a glob: most words have neither.
const MAY_BE_GIT = /\.git|\.[^/\\.]*[*?[]/i;

// The names in a path from its .git on, or null where it holds no .git.
function belowGit(word) {
    const text = String(word || '');
    if (!MAY_BE_GIT.test(text) || /[\r\n\t]|^\s|\s$/.test(text)) return null;
    const segments = posixPath.normalize(text.replace(/\\/g, '/')).replace(NESTED_GIT, '.git/').replace(/\/+$/, '').toLowerCase().split('/');
    // A glob that can be .git is .git: .g?t, .gi*, .*. A * or ? does not match the dot it would need first.
    const at = segments.findIndex((segment) => segment === '.git' || (segment[0] === '.' && /[*?[]/.test(segment) && !/\s/.test(segment) && globMatches(segment, '.git')));
    if (at >= 0) return at > 0 && /\s$/.test(segments[at - 1]) ? null : segments.slice(at + 1);
    // An expansion glued to .git can be nothing, or a / and a name: .git$X is .git, and .git/hooks.
    const glued = segments.findIndex((segment) => /^\.git(?:\$[\w{(@*#?!-]|`)/.test(segment));
    return glued < 0 || (glued > 0 && /\s$/.test(segments[glued - 1])) ? null : [segments[glued].slice(4), ...segments.slice(glued + 1)];
}

// What the shell puts in the place of an expansion is not on the line: any text, as a * is. One
// that / cut short, as in $(dirname x/y), is one to the end of the name.
const EXPANSION_IN_NAME = /\$\([^()]*\)|`[^`]*`|\$\{[^{}]*\}|\$[A-Za-z_]\w*|\$[@*#?!$0-9-]|[$`].*$/g;

// Whether a name in a path is this one, or a glob or an expansion that can be it: .git/h*,
// .git/$X and .git/ho$X can be the hooks, .git/$X.lock cannot.
function matchesName(segment, name) {
    const pattern = /[$`]/.test(segment) ? withoutWrittenOut(segment, true).replace(EXPANSION_IN_NAME, '*') : segment;
    return pattern === name || (/[*?[]/.test(pattern) && !/\s/.test(pattern) && globMatches(pattern, name));
}

// Whether the last name of a path the line does not show whole can be this dotfile: by a glob,
// which has to write the dot, or by an expansion, which can hold it: .aimhooman.jso?, "$F", ".$N.json".
export function lastNameCanBe(word, name) {
    const last = String(word ?? '').replace(/\$\{[^{}]*\}|\$\([^()]*\)|`[^`]*`/g, (all) => all.replaceAll('/', '\0')).split('/').at(-1).toLowerCase();
    return /[$`*?[]/.test(last) && (last[0] === '.' || /^[$`]/.test(last)) && matchesName(last, name);
}

// The words the first brace list to close stands for, or null where the word holds none. That
// list is an innermost one, so no list is left inside its parts. ${x} is a name, not a list.
function braceParts(word) {
    const open = [];
    for (let at = 0; at < word.length; at += 1) {
        const char = word[at];
        if (char === '{') {
            open.push({ at, commas: [], name: word[at - 1] === '$' });
        } else if (char === ',' && open.length) {
            open.at(-1).commas.push(at);
        } else if (char === '}' && open.length) {
            const list = open.pop();
            if (list.name || !list.commas.length) continue;
            const cuts = [list.at, ...list.commas, at];
            return cuts.slice(1).map((cut, part) => word.slice(0, list.at) + word.slice(cuts[part] + 1, cut) + word.slice(at + 1));
        }
    }
    return null;
}

// What a word may grow by when its brace lists are written out.
const BRACE_ROOM = 1 << 16;

// The words a brace list stands for, as the shell writes them out before the command runs:
// .git/{hooks,info} is .git/hooks and .git/info. Text that is no path is left as it is, and so
// is a list that would take more room than is left.
function braceWords(word) {
    if (/[\r\n\t]|^\s|\s$/.test(word)) return [word];
    const words = [];
    const open = [word];
    for (let room = BRACE_ROOM; open.length;) {
        const one = open.pop();
        const parts = braceParts(one);
        const more = parts ? Math.max(parts.length, parts.reduce((sum, part) => sum + part.length, -one.length)) : 0;
        if (!parts || more > room) {
            words.push(one);
        } else {
            room -= more;
            open.push(...parts);
        }
    }
    return words;
}

// Whether the word is a path to the hooks directory or the config file inside a
// .git, or a glob that can match them, or the .git directory itself when the
// command removes or moves what it names; or one that Git reads for every repository.
function namesGitInternals(word, destroys) {
    return braceWords(String(word ?? '')).some((one) => {
        const below = belowGit(one);
        if (!below) return namesGlobalGitConfig(one, destroys);
        if (!below.length) return destroys;
        return matchesName(below[0], 'hooks')
            || (below.length === 1 && ['config', 'config.worktree'].some((name) => matchesName(below[0], name)));
    });
}

// What a glob can name in the home directory, and below each of these names.
const GLOBAL_NAMES = ['.gitconfig', '.config', '.aimhooman'];
const GLOBAL_NAMES_BELOW = new Map([['.aimhooman', ['hooks']], ['.config', ['git']], ['git', ['config']], ['etc', ['gitconfig']]]);

const HOME_DIRECTORY = /^(?:~[\w.-]*|\$HOME|\$\{HOME[^{}]*\}|\/root|\/(?:Users|home)\/[^/]+)$/i;

// How many names of a path lead to the home directory: ~, $HOME, /Users/me or the path this machine gives it.
function belowHome(names) {
    const home = homedir().replace(/\\/g, '/');
    return [1, 3, 2, home.split('/').length].find((count) => {
        const lead = names.slice(0, count).join('/');
        return lead === home || HOME_DIRECTORY.test(lead);
    });
}

// What a value is where the name in it has none: ${NAME:-value}, also without the } that NAME=value loses.
const defaultOf = (value) => value.replace(/^\$\{\w+:?[-=]([^{}]*)\}?$/, '$1');

// The home directory, or a directory on the way from it to the global config, where a value is one.
function homePlace(value) {
    if (!/^[~$/]|^[A-Za-z]:/.test(value)) return null;
    const shown = defaultOf(withoutCloser(value));
    if (!/^(?:[~/]|\$\{?HOME\b|[A-Za-z]:)/.test(shown)) return null;
    const names = posixPath.normalize(shown.replace(/\\/g, '/')).replace(/(?<=.)\/$/, '').split('/');
    const at = belowHome(names);
    const rest = at && names.slice(at).join('/');
    return rest === '' || rest === '.config' || rest === '.config/git' ? posixPath.join('~', rest) : null;
}

// An expansion a path goes on behind: $1/x, "${a[0]}"/x.
const EXPANSION_BEFORE_PATH = /\$(?!\{?HOME\b)(?:\{([^{}]*)\}|(\w+)|[@*])(?=["']?\/)/g;

// The global config, and the hooks that init --global installs in ~/.aimhooman, by name or by a
// glob that can be the name. A .* is one only for what removes it: cp src/.* dst/ names no file.
// Outside the home directory a glob has to spell more of the name: rm -f docs/.a* is none.
const namesGlobalGitConfig = (word, destroys) => globalTail(word, destroys) !== null;

// What such a path has in it, spelled or as a glob: most words have none of these.
const MAY_BE_GLOBAL = /gitconfig|\.aimhooman|\.config|XDG_CONFIG_HOME|\betc[\\/]|\.[^/.]*[*?[]/i;

// That path from the name on that tells it, or null. /etc/gitconfig stands for the global config as well.
function globalTail(word, destroys) {
    if (!MAY_BE_GLOBAL.test(word)) return null;
    // What a substitution in front prints is not on the line, whatever it holds: "$(realpath ~/x)/.gitconfig".
    const text = String(word || '').replace(/^(?:\$\(|`)[^]*[)`](?=\/)/, '$$_').replace(/(?<=.)\/$/, '');
    if (!text || /[\r\n\t]|^\s|\s$|\s\/|\/\s/.test(text)) return null;
    let above = '';
    const names = posixPath.normalize(text.replace(/\\/g, '/')).split('/');
    const home = belowHome(names);
    const normalized = names.map((name, index) => {
        const glob = /[*?[]/.test(name) && (destroys || /\w/.test(name) || GLOBAL_NAMES_BELOW.has(above))
            && (GLOBAL_NAMES_BELOW.has(above) || index === home || /^[^*?[]{4}/.test(name));
        const named = glob && (GLOBAL_NAMES_BELOW.get(above) ?? GLOBAL_NAMES)
            .find((one) => (one[0] !== '.' || name[0] === '.') && matchesName(name.toLowerCase(), one));
        above = named || name.toLowerCase();
        return named || name;
    }).join('/');
    if (/(?:^|\/)[^/]*\s~/.test(normalized)) return null;
    if (/^\/etc\/gitconfig$|^\$\{?XDG_CONFIG_HOME\}?\/git\/config$/i.test(normalized)) return '/.gitconfig';
    const found = /(?:^|\/)(\.gitconfig|\.config\/git\/config|\.aimhooman\/hooks(?:\/[^]*)?)$/i.exec(normalized)
        ?? (destroys ? /(?:^|\/)(\.aimhooman|\.config\/git)\/?$/i.exec(normalized) : null);
    return found && `/${found[1]}`;
}

// A shell glob segment against a name, reusing the DP matcher in rules.mjs
// and failing closed on malformed character classes.
function globMatches(pattern, name) {
    try {
        return globToRegExp(pattern).test(name);
    } catch {
        return true;
    }
}

// A path as the filesystem reads it: \ as /, and // or /./ as one /.
function pathText(tokens, source) {
    return `${tokens.join(' ')} ${source}`
        .replace(/\\/g, '/')
        .replace(/\/{2,}/g, '/')
        .replace(/\/(?:\.\/)+/g, '/');
}

// Whether a directory is a Git directory or inside one, where a relative path
// such as hooks/pre-commit names the hooks, or the one init --global keeps hooks in.
function insideGitDirectory(path) {
    return /(?:^|\/)\.(?:git|aimhooman)(?:\/|$)/i.test(String(path || '').replace(/\\/g, '/'));
}

// include.path or includeIf.<condition>.path. The condition is looked for
// once per word: a regex retried at every includeIf in one word was quadratic.
function namesIncludePath(text) {
    return text.split(/[\s"'=]+/).some((word) => {
        if (/\binclude\.path\b/i.test(word)) return true;
        const at = word.search(/\bincludeif\./i);
        return at >= 0 && /\.path\b/i.test(word.slice(at + 'includeif.'.length));
    });
}

function scanShellWordAt(text, start, escape = true) {
    let at = start;
    let word = '';
    let wordQuote = '';
    for (; at < text.length; at += 1) {
        const c = text[at];
        if (wordQuote) {
            if (c === wordQuote) {
                wordQuote = '';
            } else if (escape && c === '\\' && wordQuote === '"' && at + 1 < text.length) {
                const next = text[++at];
                if (next === '\n') continue;
                if (!['$', '`', '"', '\\'].includes(next)) word += '\\';
                word += next;
            } else {
                word += c;
            }
        } else if (escape && c === '\\' && at + 1 < text.length) {
            const next = text[++at];
            if (next !== '\n') word += next;
        } else if (c === "'" || c === '"') {
            wordQuote = c;
        } else if (/[\s;&|<>()]/.test(c)) {
            break;
        } else {
            word += c;
        }
    }
    return { word, end: at };
}

// The files the unquoted < of a command reads, as in sh < r.sh. A here document,
// a here-string, <(...) and <&N name none.
function inputRedirectTargets(text, { escape = true } = {}) {
    const targets = [];
    const marks = quoting(text, escape);
    for (let i = 0; i < text.length; i += 1) {
        if (marks[i] || text[i] !== '<') continue;
        const next = text[i + 1];
        if (next === '<') {
            i += text[i + 2] === '<' ? 2 : 1;
            continue;
        }
        if (next === '(' || next === '&') continue;
        let at = i + (next === '>' ? 2 : 1);
        while (text[at] === ' ' || text[at] === '\t') at += 1;
        const { word, end } = scanShellWordAt(text, at, escape);
        if (word) targets.push(word);
        i = Math.max(i, end - 1);
    }
    return targets;
}

// The files a shell is fed as its script, sh < r.sh or cat r.sh | sh: the text
// sh r.sh would run, found through the redirect or the pipe instead of a word.
function stdinScript(tokens, source, pipedFiles, posix) {
    if (!posix || !shellReadsStandardInput(tokens)) return null;
    const program = shellExecutable(tokens[0]);
    const redirected = inputRedirectTargets(source);
    if (redirected.length) return { kind: 'files', paths: redirected, label: `${program} < ${redirected[0]}` };
    return pipedFiles?.length ? { kind: 'files', paths: pipedFiles, label: `cat ${pipedFiles[0]} | ${program}` } : null;
}

// The files the unquoted > and >> of a command write.
// Characters are compared in place: slicing the rest of a long line at each >
// made a run of >&2 quadratic.
export function redirectTargets(text, { escape = true } = {}) {
    const targets = [];
    const marks = quoting(text, escape);
    for (let i = 0; i < text.length; i += 1) {
        if (marks[i] || text[i] !== '>' || text[i + 1] === '(' || (text[i + 1] === '&' && /[0-9-]/.test(text[i + 2] ?? ''))) continue;
        let at = i + 1;
        while (text[at] === '>' || text[at] === '|' || text[at] === '&') at += 1;
        while (at < text.length && /\s/.test(text[at])) at += 1;
        const { word, end } = scanShellWordAt(text, at, escape);
        targets.push(word);
        i = Math.max(i, end - 1);
    }
    return targets;
}

export { sedWriteTargets };

// A unit without its redirections, which are the shell's: the command never gets
// them. Each is replaced by a space, so what is left reads as the words the command
// is given, wherever the operator sits. `git push --no-verify>/dev/null origin main`
// passes the same words as `git push --no-verify origin main`. An operator ends the
// word before it, and a leading &, the number or {name} that opens its word and the
// word after it belong to it. A quoted operator is an argument, and so is <( or >( .
export function withoutRedirections(text, escape = true) {
    if (!escape || !/[<>]/.test(text)) return text;
    let out = '';
    let quote = '';
    // Where the digits that make up the word so far start in out, and where a & that
    // can open &> is, each -1 when there is none.
    let digits = -1;
    let amp = -1;
    let boundary = true;
    const closing = arithmeticReader(text);
    for (let i = 0; i < text.length; i += 1) {
        const c = text[i];
        if (quote) {
            out += c;
            if (c === quote) quote = '';
            else if (c === '\\' && quote === '"' && i + 1 < text.length) out += text[++i];
            continue;
        }
        if (c !== '<' && c !== '>') {
            // A < or > in arithmetic compares two numbers: $((1>2)), ((x < 3)).
            const arithmetic = c === '$' && text[i + 1] === '(' && text[i + 2] === '('
                ? 3
                : c === '(' && text[i + 1] === '(' && boundary ? 2 : 0;
            const arithmeticEnd = arithmetic ? closing(i + arithmetic) : -1;
            if (arithmeticEnd >= 0) {
                out += text.slice(i, arithmeticEnd + 1);
                i = arithmeticEnd;
                digits = -1;
                amp = -1;
                boundary = false;
                continue;
            }
            if (c === '\\') {
                out += c;
                if (i + 1 < text.length) out += text[++i];
                digits = -1;
                amp = -1;
                boundary = false;
                continue;
            }
            if (c === "'" || c === '"') quote = c;
            if (/[\s(]/.test(c)) {
                boundary = true;
                digits = -1;
            } else if (c >= '0' && c <= '9') {
                if (boundary) digits = out.length;
                boundary = false;
            } else {
                boundary = false;
                digits = -1;
            }
            amp = c === '&' ? out.length : -1;
            out += c;
            continue;
        }
        if (text[i + 1] === '(') {
            out += c;
            digits = -1;
            amp = -1;
            boundary = false;
            continue;
        }
        if (c === '>' && amp >= 0 && amp === out.length - 1) out = out.slice(0, -1);
        else if (digits >= 0) out = out.slice(0, digits);
        else if (out.endsWith('}')) {
            const tail = out.slice(-66);
            const open = out.length - tail.length + tail.lastIndexOf('{');
            if (tail.includes('{') && /^\{[A-Za-z_][A-Za-z0-9_]*\}$/.test(out.slice(open)) && (open === 0 || /[\s(]/.test(out[open - 1]))) {
                out = out.slice(0, open);
            }
        }
        const rest = text.slice(i, i + 3);
        const operator = c === '>'
            ? (rest[1] === '>' || rest[1] === '&' || rest[1] === '|' ? 2 : 1)
            : (rest === '<<<' || rest === '<<-' ? 3 : rest[1] === '<' || rest[1] === '&' || rest[1] === '>' ? 2 : 1);
        let at = i + operator;
        while (text[at] === ' ' || text[at] === '\t') at += 1;
        i = scanShellWordAt(text, at, escape).end - 1;
        out += ' ';
        digits = -1;
        amp = -1;
        boundary = true;
    }
    return out;
}

// The here-strings of a command, heredocs among them: their texts, and the command without them.
function takeHereStrings(source) {
    const texts = [];
    let first = -1;
    let rest = '';
    let copied = 0;
    const marks = quoting(source);
    for (let i = source.indexOf('<<<'); i >= 0; i = source.indexOf('<<<', i)) {
        if (marks[i]) {
            i += 1;
            continue;
        }
        let at = i + 3;
        while (source[at] === ' ' || source[at] === '\t') at += 1;
        const { word, end } = scanShellWordAt(source, at, true);
        if (!texts.length) first = i;
        texts.push(word);
        rest += `${source.slice(copied, i)} `;
        copied = end;
        i = end;
    }
    return { texts, rest: rest + source.slice(copied), at: first };
}

// aimhooman's own commands that loosen what this guard enforces: allow and
// review add exceptions, policy-review accepts a weaker policy, override remove
// and reset drop deny rules, uninstall takes the hooks away, and init with
// --profile can change the profile. Found at the start of a command, by name or
// path, or after the program that launches it (npx, node, npm exec); the word
// aimhooman among another command's arguments, as in cd aimhooman or a message
// that says "run aimhooman allow", is not one.
const AIMHOOMAN_LAUNCHERS = new Set(['bun', 'bunx', 'deno', 'node', 'nodejs', 'npm', 'npx', 'pnpm', 'pnpx', 'yarn']);
// An option whose value is a directory, which is not the program though it may be named like it:
// npm --prefix ../aimhooman uninstall left-pad.
const DIRECTORY_OPTION = /^(?:--cwd|--dir|--directory|--prefix|-C)$/;

function namesAimhooman(word) {
    const text = String(word ?? '');
    // A substitution that prints where the program is stands for it: $(which aimhooman).
    const printed = /^(?:\$\(([^]*)\)|`([^`]*)`)$/.exec(text);
    if (printed) return shellWords(printed[1] ?? printed[2]).some(namesAimhooman);
    return /^aimhooman(?:@\S*)?(?:\.[cm]?js)?$/i.test(text.replace(/\\/g, '/').split('/').at(-1));
}

// A word that is one of those subcommands, or the option that sets the profile.
const LOOSENING_WORD = /^(?:allow|review|policy-review|uninstall|override|--profile(?:=.*)?)$/;

// With adjacent, the subcommand is the word right after the name: the words of a
// program that merely has aimhooman among its arguments follow it.
function aimhoomanInvocation(tokens, { adjacent = false } = {}) {
    let at = 0;
    if (!namesAimhooman(tokens[0])) {
        if (!AIMHOOMAN_LAUNCHERS.has(shellExecutable(tokens[0]))) return null;
        at = 1;
        while (at < tokens.length && (tokens[at].startsWith('-') || ['dlx', 'exec', 'run', 'x'].includes(tokens[at]))) {
            at += DIRECTORY_OPTION.test(tokens[at]) ? 2 : 1;
        }
        if (!namesAimhooman(tokens[at])) return null;
    }
    let first = at + 1;
    while (namesAimhooman(tokens[first])) first += 1;
    const args = tokens.slice(first);
    const subcommand = (adjacent ? args[0] : args.find((arg) => !arg.startsWith('-'))) ?? '';
    const option = args.findIndex((arg) => arg === '--profile' || arg.startsWith('--profile='));
    const profile = option < 0 ? null
        : args[option].startsWith('--profile=') ? args[option].slice('--profile='.length) : (args[option + 1] ?? '');
    // A subcommand that expands (aimhooman $S x) is not known to be a harmless one.
    if (!adjacent && /[$`*?[{]/.test(subcommand)) return { subcommand, profile, dynamic: true };
    if (['allow', 'review', 'policy-review', 'uninstall'].includes(subcommand)
        || (subcommand === 'override' && args.some((arg) => arg === 'remove' || arg === 'reset'))
        || (subcommand === 'init' && profile !== null)) {
        return { subcommand, profile };
    }
    return null;
}

// The words of a command with each one that is a single name written out as the value the line
// gives that name: $A allow x where A=aimhooman, node "$BIN" uninstall where BIN is the path of
// its script, aimhooman $S x where S=allow. A name the line does not set, or sets to a value it
// does not show, stays as it is.
function namedWords(tokens, assigned) {
    return tokens.flatMap((token) => {
        const name = /^\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?$/.exec(token)?.[1];
        const value = name && assigned().valueOf(name)?.trim();
        if (value) return value.split(/\s+/);
        return leavesAimhooman(token, assigned) ? ['aimhooman'] : [token];
    });
}

// Whether a word can be aimhooman by what it leaves of a value that holds the name: ${S#x} of
// S=xaimhooman. The word's last name is the program, so one written out behind the expansion
// is another: "${R%/}/scripts/build.sh" runs build.sh.
function leavesAimhooman(word, assigned) {
    if (!word.includes('${')) return false;
    const last = word.replace(/\$\{[^{}]*\}/g, (all) => all.replaceAll('/', '\0')).split('/').at(-1);
    return [...last.matchAll(REWRITTEN_NAME)].some((found) => /aimhooman/i.test(assigned().valueOf(found[1] ?? found[2] ?? found[3]) ?? ''));
}

// Programs that change nothing in the files they name, so they change the
// guard's state only through a redirect.
const FILE_READERS = new Set([
    ...READ_ONLY_SHELL_COMMANDS,
    'cd', 'popd', 'pushd',
    'ack', 'ag', 'cat', 'cmp', 'diff', 'du', 'egrep', 'fgrep', 'file', 'grep', 'head',
    'hexdump', 'jq', 'less', 'ls', 'md5', 'md5sum', 'more', 'od', 'rg', 'sha1sum',
    'sha256sum', 'shasum', 'stat', 'tail', 'tree', 'wc',
]);

function namesAimhoomanState(word) {
    const below = belowGit(word);
    return Boolean(below?.length) && matchesName(below[0], 'aimhooman');
}

function extractGitConfigArgs(tokens) {
    if (!tokens?.length || !isGitExecutable(tokens[0])) return null;
    let i = 1;
    while (i < tokens.length && tokens[i].startsWith('-')) {
        const option = tokens[i];
        if (option === '--') {
            i += 1;
            break;
        }
        if (['-C', '-c', '--config-env', '--git-dir', '--work-tree'].includes(option)
            || GIT_GLOBAL_VALUE_OPTIONS.has(option)) {
            i += 2;
        } else {
            i += 1;
        }
    }
    return tokens[i] === 'config' ? tokens.slice(i + 1) : null;
}

export function gitConfigStateRisk(verbArgs, cwd = '') {
    const inGit = insideGitDirectory(cwd);
    const gitBase = inGit ? String(cwd).replace(/\\/g, '/') : '';
    return parseGitConfigArgs(verbArgs).fileTargets.some((target) => {
        if (namesAimhoomanState(target)) return true;
        const text = String(target || '');
        if (!inGit || !text || /[\r\n\t]|^\s|\s$/.test(text) || /^[/~\\$]/.test(text)) return false;
        return namesAimhoomanState(posixPath.join(gitBase, text.replace(/\\/g, '/')));
    });
}

// Whether a command writes or removes aimhooman's state in .git/aimhooman: the
// commits it refused, the overrides, the profile. Only a path word counts, so a
// commit message that mentions the directory is not a path. A reader changes it
// only through a redirect.
// The words of a command that are patterns, not paths it changes: what tar --exclude leaves
// out, and what find looks for or, once it deletes or runs a command, leaves out.
function patternWords(executable, tokens) {
    if (executable !== 'find') {
        return PATH_DESTROYERS.has(executable) ? () => false
            : (at) => PATTERN_LONG_OPTIONS.has(tokens[at].includes('=') ? tokens[at].split('=', 1)[0] : tokens[at - 1]);
    }
    const acts = tokens.some((word) => /^-(?:delete|exec|execdir|ok|okdir)$/.test(word));
    return (at) => FIND_PATTERN_OPTIONS.has(tokens[at - 1])
        && (!acts || tokens[at - 2] === '!' || tokens[at - 2] === '-not' || tokens[at + 1] === '-prune');
}

function mayChangeAimhoomanState(tokens, source, cwd, isPosix = true) {
    const inState = namesAimhoomanState(cwd);
    const inGit = insideGitDirectory(cwd);
    const gitBase = inGit ? String(cwd).replace(/\\/g, '/') : '';
    const namesSingle = (word) => {
        if (namesAimhoomanState(word)) return true;
        const text = String(word || '');
        if (!inGit || !text || /[\r\n\t]|^\s|\s$/.test(text) || /^[/~\\$]/.test(text)) return false;
        return namesAimhoomanState(posixPath.join(gitBase, text.replace(/\\/g, '/')));
    };
    const names = (word) => {
        if (namesSingle(word)) return true;
        if (isPosix) return false;
        const unescaped = unescapeNonPosix(word, false);
        return unescaped !== word && namesSingle(unescaped);
    };
    const targets = [
        ...redirectTargets(source, { escape: isPosix }),
        ...sedWriteTargets(tokens),
    ];
    const executable = shellExecutable(unescapeNonPosix(tokens[0], isPosix));
    const reader = FILE_READERS.has(executable);
    if (inState && (!reader || targets.length)) return true;
    if (isFind(tokens[0]) && findInGit(tokens, cwd).harms.some((file) => file.state)) return true;
    const argPaths = [];
    if (!reader) {
        const hasTargetDirFlag = COPY_TARGET_DIR_COMMANDS.has(executable) || executable === 'mv';
        const copyValueShortChars = executable === 'install' ? 'Smog' : 'S';
        const gitConfigArgs = extractGitConfigArgs(tokens);
        if (gitConfigArgs) {
            for (const target of parseGitConfigArgs(gitConfigArgs).fileTargets) argPaths.push(target);
        }
        const isPattern = patternWords(executable, tokens);
        for (let i = 1; i < tokens.length; i += 1) {
            const word = tokens[i];
            if (isPattern(i)) continue;
            const cleanWord = unescapeNonPosix(word, isPosix);
            argPaths.push(word);
            const eq = cleanWord.indexOf('=');
            if (eq > 0 && eq + 1 < cleanWord.length) argPaths.push(cleanWord.slice(eq + 1));
            if (cleanWord.startsWith('-') && !cleanWord.startsWith('--')) {
                const attached = /^-[A-Za-z][A-Za-z0-9_-]*[:=](.+)$/.exec(cleanWord);
                if (attached) {
                    argPaths.push(attached[1]);
                }
                if (hasTargetDirFlag && cleanWord.length > 2) {
                    const chars = cleanWord.slice(1);
                    for (let j = 0; j < chars.length; j += 1) {
                        const ch = chars[j];
                        if (ch === 't') {
                            if (j < chars.length - 1) argPaths.push(chars.slice(j + 1));
                            break;
                        }
                        if (copyValueShortChars.includes(ch)) break;
                    }
                }
                for (const val of attachedShortPathValues(executable, cleanWord)) argPaths.push(val);
            }
        }
    }
    if ([...argPaths, ...targets].some(names)) return true;
    // Copying or moving a directory/file named `aimhooman` into `.git` (or `.`
    // while inside `.git`) replaces `.git/aimhooman`.
    if (!reader && (COPY_TARGET_DIR_COMMANDS.has(executable)
        || ['mv', 'copy', 'move', 'copy-item', 'cpi', 'move-item', 'mi'].includes(executable))) {
        const namesGitDir = (word) => {
            const raw = unescapeNonPosix(word, isPosix);
            const resolved = inGit && raw && !/[\r\n\t]|^\s|\s$/.test(raw) && !/^[/~\\$]/.test(raw)
                ? posixPath.join(gitBase, raw.replace(/\\/g, '/'))
                : raw;
            return namesGitInternals(resolved, true) && !namesGitInternals(resolved, false);
        };
        if (argPaths.some(namesGitDir)
            && argPaths.some((word) => {
                const base = pathLastSegment(unescapeNonPosix(word, isPosix));
                return base && namesAimhoomanState(`.git/${base}`);
            })) {
            return true;
        }
    }
    if (!reader) {
        const program = interpreterCode(tokens);
        const code = program?.code?.replace(/\\/g, '/').replace(NESTED_GIT, '.git/') ?? '';
        if (code && (
            /(?:^|[\s"'=/(`])\.git\/aimhooman\b/i.test(code)
            || (inGit && /(?:^|[\s"'=/(`])aimhooman\b/i.test(code))
        )) {
            return true;
        }
    }
    return false;
}

export const GIT_POLICY_TRANSITION_COMMANDS = new Set([
    'am', 'apply', 'branch', 'checkout', 'cherry-pick', 'commit', 'merge', 'mv', 'pull', 'read-tree', 'rebase',
    'replace', 'reset', 'restore', 'revert', 'rm', 'switch', 'symbolic-ref', 'update-index',
    'update-ref',
]);

// Verbs whose effect a later command's policy resolution reads: they move HEAD,
// the index, or the worktree that `.aimhooman.json` is resolved from. Only these
// raise the transition flag that refuses a later Git command on the same line.
//
// Deliberately a third set rather than a narrowing of the two around it. Those
// two also decide whether a verb becomes a modelled candidate at all, so
// dropping `push` from ref mutation would take the installed-guard check for
// `git push` with it. `commit` is absent on purpose: the state it moves is state
// this tool just supervised through pre-commit, commit-msg and the ref guard,
// unlike `symbolic-ref` or `stash pop`, which move it unwatched.
export const GIT_POLICY_INPUT_COMMANDS = new Set([
    'am', 'branch', 'checkout', 'cherry-pick', 'merge', 'pull', 'read-tree', 'rebase',
    'replace', 'reset', 'restore', 'revert', 'rm', 'stash', 'subtree', 'switch', 'symbolic-ref',
    'update-index', 'update-ref',
]);

function raisesPolicyTransitionRisk(verb, args = []) {
    return GIT_POLICY_INPUT_COMMANDS.has(verb) && !gitReadOnlyRefCommand(verb, args);
}

// These verbs can create a commit or move a branch/reference. Their final
// safety boundary is the managed reference-transaction hook, so PreToolUse
// must not let config/environment/prefix indirection disable that boundary.
export const GIT_REF_MUTATION_COMMANDS = new Set([
    'am', 'bisect', 'branch', 'checkout', 'cherry-pick', 'fetch', 'maintenance', 'merge', 'notes',
    'pull', 'push', 'rebase', 'remote', 'replace', 'reset', 'revert', 'stash', 'subtree', 'switch',
    'symbolic-ref', 'tag', 'update-ref', 'worktree',
]);

// gitReadOnlyRefCommand reports whether a ref-mutation verb is used in a
// read-only listing form that cannot move a ref or mutate state, so the
// reference-transaction guard has nothing to enforce. branch/remote/stash/notes
// each have listing subcommands developers pipe every day (`git branch | grep`,
// `git remote -v | grep`, `git stash list | head`); the mutating forms keep a
// mutating flag or positional and fall through to the full guard. Conservative:
// any unknown flag combination is treated as a mutation (fail-closed).
const GIT_BRANCH_MUTATING_FLAGS = new Set([
    '-d', '--delete', '-D', '-m', '--move', '-M', '-c', '--copy', '-C',
    '-u', '--set-upstream-to', '--unset-upstream', '--set-upstream', '-t',
    '--track', '--unset-track', '-f', '--force',
]);

export function gitReadOnlyRefCommand(verb, args = []) {
    const { flags, positionals } = refListingWords(verb, args);
    const listMode = flags.some((flag) => REF_LIST_MODE_OPTIONS.has(flag));
    if (verb === 'branch') {
        // `git branch`, `git branch -a/-r/-l/--list/-v/--verbose/--all/--remotes`
        // only list. A name, a start-point, or any create/delete/move/copy flag
        // is a mutation.
        if (flags.some((flag) => GIT_BRANCH_MUTATING_FLAGS.has(flag))) return false;
        const listingOnly = flags.every((flag) => (
            GIT_BRANCH_READONLY_FLAGS.has(flag)
        ));
        if (!listingOnly) return false;
        // A positional outside list mode creates or moves a branch.
        if (positionals.length && !listMode) return false;
        return true;
    }
    if (verb === 'remote') {
        // `git remote` and `git remote -v/--verbose` list; `git remote show <n>`
        // and `git remote get-url <n>` are read-only; everything else mutates.
        if (positionals.length === 0) return flags.every((flag) => flag === '-v' || flag === '--verbose');
        const sub = positionals[0];
        return sub === 'show' || sub === 'get-url';
    }
    if (verb === 'stash') {
        // No subcommand defaults to `push` (a mutation). Only list/show are read, and
        // create, which makes the commit and stores it nowhere.
        const sub = positionals[0] || 'push';
        return sub === 'list' || sub === 'show' || sub === 'create';
    }
    // `git bisect log` and `visualize` read what a bisect recorded; the rest move HEAD.
    if (verb === 'bisect') return ['log', 'visualize', 'view'].includes(positionals[0]);
    // One name reads where it points; a second word sets it, and -d and -m change it.
    if (verb === 'symbolic-ref') {
        return positionals.length === 1 && flags.every((flag) => SYMBOLIC_REF_READ_FLAGS.has(flag));
    }
    if (verb === 'notes') {
        // No subcommand defaults to `list` (read). list/show are read-only.
        const sub = positionals[0] || 'list';
        return sub === 'list' || sub === 'show';
    }
    if (verb === 'tag') {
        // `git tag` and `git tag -l/--list` only list. A name, -d/--delete, -f/--force,
        // -a/--annotate, -s, -m, or -u creates/moves/deletes a tag.
        if (flags.some((flag) => GIT_TAG_MUTATING_FLAGS.has(flag))) return false;
        if (positionals.length && !listMode) return false;
        return true;
    }
    // `git worktree list` reads; add, move, remove, prune and the rest do not.
    if (verb === 'worktree') return args[0] === 'list';
    return false;
}

// Options of git branch and git tag that read the next word as their value,
// and those that put either command in list mode as -l does, where a word is
// a pattern rather than a name to create.
const REF_LISTING_VALUE_OPTIONS = new Set([
    '--sort', '--format', '--points-at', '--contains', '--no-contains', '--merged', '--no-merged',
]);
const REF_LIST_MODE_OPTIONS = new Set([
    '-l', '--list', '-n', '--points-at', '--contains', '--no-contains', '--merged', '--no-merged',
]);

// Options by name (--sort=x is --sort, and branch -av is -a -v) and the words
// that are not an option's value.
function refListingWords(verb, args) {
    const flags = [];
    const positionals = [];
    for (let i = 0; i < args.length; i += 1) {
        const arg = args[i];
        if (arg === '--') {
            positionals.push(...args.slice(i + 1));
            break;
        }
        if (!arg.startsWith('-')) {
            positionals.push(arg);
            continue;
        }
        const name = arg.split('=', 1)[0];
        if (verb === 'branch' && /^-[^-]/.test(name)) {
            for (const letter of name.slice(1)) flags.push(`-${letter}`);
        } else if (verb === 'tag' && /^-[^-]/.test(name)) {
            for (let j = 1; j < name.length; j += 1) {
                const letter = name[j];
                flags.push(`-${letter}`);
                if ('muFn'.includes(letter)) {
                    if (j === name.length - 1 && 'muF'.includes(letter)) i += 1;
                    break;
                }
            }
        } else flags.push(name);
        if (name === arg && REF_LISTING_VALUE_OPTIONS.has(name)) i += 1;
    }
    return { flags, positionals };
}

const GIT_TAG_MUTATING_FLAGS = new Set([
    '-d', '--delete', '-f', '--force', '-a', '--annotate', '-s', '--sign', '--no-sign',
    '-m', '--message', '-F', '--file', '-e', '--edit', '-u', '--local-user',
    '-v', '--verify', '--create-reflog', '--cleanup',
]);

const SYMBOLIC_REF_READ_FLAGS = new Set(['-q', '--quiet', '--short', '--recurse', '--no-recurse']);

const GIT_BRANCH_READONLY_FLAGS = new Set([
    '-a', '--all', '-r', '--remotes', '-l', '--list', '-v', '--verbose', '-vv',
    '-q', '--quiet', '--no-color', '--color', '--show-current',
    '--sort', '--format', '--contains', '--no-contains', '--merged', '--no-merged',
    '--points-at',
]);

export function gitCommandMayBypassRefGuard(verb, args = []) {
    if (verb !== 'push') return false;
    // Git takes any unique prefix: --rece, --e.
    return args.some((arg) => {
        const name = arg.split('=', 1)[0];
        return (name.length >= 6 && '--receive-pack'.startsWith(name))
            || (name.length >= 3 && '--exec'.startsWith(name));
    });
}

export function isProtectedMutation(candidate) {
    return candidate?.verb === 'commit'
        || candidate?.verb === 'unknown'
        || GIT_REF_MUTATION_COMMANDS.has(candidate?.verb);
}

export function isGuardedCandidate(candidate) {
    return candidate?.verb === 'add' || isProtectedMutation(candidate);
}

const GIT_INDEX_MUTATION_COMMANDS = new Set([
    'add', 'checkout', 'mergetool', 'mv', 'read-tree', 'reset', 'rm', 'switch', 'update-index',
]);

export function gitIndexMutationRisk(verb, args = []) {
    if (GIT_INDEX_MUTATION_COMMANDS.has(verb)) return true;
    if (verb === 'apply') {
        return args.some((arg) => {
            if (['--3way', '-3', '--cached', '--index', '--intent-to-add', '-N'].includes(arg)) return true;
            if (arg.startsWith('--')) {
                const name = arg.split('=', 1)[0];
                return (name.length >= 4 && '--3way'.startsWith(name))
                    || (name.length >= 5 && '--cached'.startsWith(name))
                    || (name.length >= 5 && '--index'.startsWith(name))
                    || (name.length >= 5 && '--intent-to-add'.startsWith(name));
            }
            if (arg.startsWith('-') && arg.length > 2) {
                for (const ch of arg.slice(1)) {
                    if (ch === 'p' || ch === 'C') break;
                    if (ch === '3' || ch === 'N') return true;
                }
            }
            return false;
        });
    }
    if (verb === 'restore') {
        return args.some((arg) => arg === '--staged' || arg === '-S'
            || (/^-[^-]/.test(arg) && arg.slice(1).includes('S')));
    }
    if (verb === 'stash') {
        const subcommand = args.find((arg) => !arg.startsWith('-')) || 'push';
        return !['list', 'show'].includes(subcommand);
    }
    if (verb === 'submodule') {
        return args.find((arg) => !arg.startsWith('-')) === 'add';
    }
    return false;
}

const GIT_CONFIG_MUTATING_SUBCOMMANDS = new Set(['set', 'unset', 'rename-section', 'remove-section', 'edit']);
const GIT_CONFIG_READONLY_SUBCOMMANDS = new Set(['list', 'get']);
const GIT_CONFIG_SUBCOMMANDS = new Set([
    ...GIT_CONFIG_MUTATING_SUBCOMMANDS,
    ...GIT_CONFIG_READONLY_SUBCOMMANDS,
]);
const GIT_CONFIG_READONLY_LONG_FLAGS = new Set([
    '--get', '--get-all', '--get-regexp', '--get-urlmatch', '--list',
]);

function gitConfigMatchesFlag(arg, longName, minLength, shortName = '') {
    if (shortName && arg === shortName) return true;
    const name = arg.split('=', 1)[0];
    return name.length >= minLength && longName.startsWith(name);
}

function gitConfigValueFlag(arg) {
    if (arg.includes('=')) return false;
    return arg === '-f'
        || gitConfigMatchesFlag(arg, '--file', 4)
        || gitConfigMatchesFlag(arg, '--blob', 4)
        || gitConfigMatchesFlag(arg, '--type', 4)
        || gitConfigMatchesFlag(arg, '--default', 4)
        || gitConfigMatchesFlag(arg, '--value', 4)
        || gitConfigMatchesFlag(arg, '--comment', 4);
}

function parseGitConfigArgs(args) {
    const positionals = [];
    const fileTargets = [];
    let subcommand = null;
    let seenKeyPositional = false;
    let mutatingFlag = false;
    let editFlag = false;
    let sectionOpFlag = false;
    let leadingReadOnlyFlag = false;
    let leadingUnsetFlag = false;

    const recordFlag = (arg, leading) => {
        if (gitConfigMatchesFlag(arg, '--edit', 4, '-e')) {
            mutatingFlag = true;
            editFlag = true;
        } else if (gitConfigMatchesFlag(arg, '--remove-section', 5)
            || gitConfigMatchesFlag(arg, '--rename-section', 5)) {
            mutatingFlag = true;
            sectionOpFlag = true;
        } else if (arg === '--unset' || gitConfigMatchesFlag(arg, '--unset-all', 8)) {
            mutatingFlag = true;
            if (leading && (!subcommand || subcommand === 'unset')) leadingUnsetFlag = true;
        } else if (gitConfigMatchesFlag(arg, '--add', 4)
            || gitConfigMatchesFlag(arg, '--replace-all', 5)) {
            mutatingFlag = true;
        } else if (leading && (arg === '-l' || GIT_CONFIG_READONLY_LONG_FLAGS.has(arg))) {
            leadingReadOnlyFlag = true;
        }
    };

    for (let i = 0; i < args.length; i += 1) {
        const arg = args[i];
        if (arg === '--') {
            positionals.push(...args.slice(i + 1));
            break;
        }
        if (seenKeyPositional) {
            positionals.push(arg);
            if (arg.startsWith('-')) {
                if (arg === '-f' || (!arg.includes('=') && gitConfigMatchesFlag(arg, '--file', 4))) {
                    if (typeof args[i + 1] === 'string') fileTargets.push(args[i + 1]);
                } else if (arg.includes('=') && gitConfigMatchesFlag(arg, '--file', 4)) {
                    fileTargets.push(arg.slice(arg.indexOf('=') + 1));
                } else if (!arg.startsWith('--') && arg.length > 2) {
                    const chars = arg.slice(1);
                    for (let j = 0; j < chars.length; j += 1) {
                        const ch = chars[j];
                        if (ch === 'f') {
                            if (j < chars.length - 1) fileTargets.push(chars.slice(j + 1));
                            else if (typeof args[i + 1] === 'string') fileTargets.push(args[i + 1]);
                            break;
                        }
                        if (ch === 'e') {
                            mutatingFlag = true;
                            editFlag = true;
                        }
                    }
                } else {
                    recordFlag(arg, false);
                }
            }
            continue;
        }
        if (!arg.startsWith('-')) {
            positionals.push(arg);
            if (positionals.length === 1 && GIT_CONFIG_SUBCOMMANDS.has(arg)) {
                subcommand = arg;
            } else {
                seenKeyPositional = true;
            }
            continue;
        }
        if (arg === '-f' || (!arg.includes('=') && gitConfigMatchesFlag(arg, '--file', 4))) {
            if (typeof args[i + 1] === 'string') fileTargets.push(args[++i]);
            continue;
        }
        if (arg.includes('=') && gitConfigMatchesFlag(arg, '--file', 4)) {
            fileTargets.push(arg.slice(arg.indexOf('=') + 1));
            continue;
        }
        if (gitConfigValueFlag(arg)) {
            i += 1;
            continue;
        }
        if (!arg.startsWith('--') && arg.length > 2) {
            const chars = arg.slice(1);
            for (let j = 0; j < chars.length; j += 1) {
                const ch = chars[j];
                if (ch === 'f') {
                    if (j < chars.length - 1) fileTargets.push(chars.slice(j + 1));
                    else if (typeof args[i + 1] === 'string') fileTargets.push(args[++i]);
                    break;
                }
                if (ch === 'e') {
                    mutatingFlag = true;
                    editFlag = true;
                } else if (ch === 'l') {
                    leadingReadOnlyFlag = true;
                }
            }
            continue;
        }
        recordFlag(arg, true);
    }
    return {
        subcommand,
        positionals,
        fileTargets,
        mutatingFlag,
        editFlag,
        sectionOpFlag,
        leadingReadOnlyFlag,
        leadingUnsetFlag,
    };
}

function namesHooksPath(word) {
    const below = belowGit(word);
    return Boolean(below?.length) && matchesName(below[0], 'hooks');
}

// One key of each kind that repoints the hooks, adds one or lets a remote run a command.
const HOOK_CONFIG_KEYS = ['core.hookspath', 'include.path', 'includeif.x.path', 'hook.x.command', 'hook.x.event', 'protocol.allow', 'protocol.ext.allow'];

export function gitConfigHookRisk(verbArgs, tokens, source, cwd = '', isPosix = true) {
    const parsed = parseGitConfigArgs(verbArgs);
    const { subcommand, positionals: configPositionals, fileTargets } = parsed;
    const isEdit = parsed.editFlag || subcommand === 'edit';
    const sectionOp = parsed.sectionOpFlag || subcommand === 'remove-section' || subcommand === 'rename-section';
    const sectionNames = subcommand === 'remove-section' || subcommand === 'rename-section'
        ? configPositionals.slice(1, 3)
        : configPositionals.slice(0, 2);
    const touchesProtectedSection = sectionOp
        && sectionNames.some((name) => (
            /^(?:core(?:\.|$)|include(?:\.|$)|includeif(?:\.|$)|hook(?:\.|$)|protocol(?:\.|$))/i.test(String(name || ''))
        ));
    const inGit = insideGitDirectory(cwd);
    const gitBase = inGit ? String(cwd).replace(/\\/g, '/') : '';
    const writesHooksDir = [
        ...fileTargets,
        ...redirectTargets(source, { escape: isPosix }),
    ].some((target) => {
        const cleanTarget = unescapeNonPosix(target, isPosix);
        return namesHooksPath(cleanTarget)
            || (inGit && !/[\r\n\t]|^\s|\s$/.test(cleanTarget) && !/^[/~\\$]/.test(cleanTarget)
                && namesHooksPath(posixPath.join(gitBase, cleanTarget.replace(/\\/g, '/'))));
    });
    // A key the shell still expands can be any key its literal part allows: core.$X, or "$K".
    const key = withoutWrittenOut(String(configPositionals[GIT_CONFIG_SUBCOMMANDS.has(subcommand) ? 1 : 0] ?? '')).toLowerCase();
    const expandsTo = (names) => /[$`]/.test(key) && names.some((name) => matchesName(key, name));
    const touches = isEdit || touchesProtectedSection || writesHooksDir || commandMayTouchHooks(tokens, source, cwd, isPosix)
        || expandsTo(HOOK_CONFIG_KEYS);
    // Unsetting a dangerous override (hook.*, include.path, protocol.ext.allow)
    // is the remediation aimhooman itself prescribes; setting them, editing
    // config directly, removing/renaming protected sections, writing into
    // .git/hooks, or altering core.hooksPath disarms the managed hooks.
    const isUnset = parsed.leadingUnsetFlag || subcommand === 'unset';
    const unsettingNonHooksPath = isUnset && !isEdit && !touchesProtectedSection && !writesHooksDir
        && !/\bhookspath\b/i.test(pathText(tokens, source)) && !expandsTo(['core.hookspath']);
    return { touches, tampers: touches && !unsettingNonHooksPath };
}

export function gitConfigMayMutate(args) {
    const parsed = parseGitConfigArgs(args);
    if (parsed.mutatingFlag) return true;
    if (parsed.leadingReadOnlyFlag) return false;
    if (GIT_CONFIG_MUTATING_SUBCOMMANDS.has(parsed.subcommand)) return true;
    if (GIT_CONFIG_READONLY_SUBCOMMANDS.has(parsed.subcommand)) return false;
    return parsed.positionals.length > 1;
}

// A verb missing from these two lists is captured as 'unknown' before the ref-mutation
// branch below is ever reached, so membership here is what lets a verb be
// modelled at all. Ref-moving verbs need the ref list too, never one of these alone.
const SAFE_NON_COMMIT_GIT = new Set([
    'add', 'am', 'annotate', 'apply', 'archive', 'bisect', 'blame', 'branch', 'bundle', 'cat-file',
    'check-attr', 'check-ignore', 'check-mailmap', 'check-ref-format', 'checkout', 'checkout-index',
    'cherry', 'cherry-pick', 'clean', 'clone', 'column', 'commit-graph', 'config', 'count-objects',
    'credential', 'describe',
    'diff', 'diff-files', 'diff-index', 'diff-tree', 'difftool', 'fast-export', 'fetch', 'fmt-merge-msg',
    'for-each-ref',
    'format-patch', 'fsck', 'gc', 'get-tar-commit-id', 'grep', 'hash-object', 'help', 'index-pack', 'init',
    'interpret-trailers',
    'log', 'ls-files', 'ls-remote', 'ls-tree', 'maintenance', 'merge', 'merge-base', 'merge-file',
    'merge-tree',
    'mktag', 'mktree', 'multi-pack-index', 'mv',
    'name-rev', 'notes', 'pack-objects', 'pack-refs', 'patch-id', 'prune', 'prune-packed', 'pull', 'push',
    'range-diff', 'read-tree',
    'rebase',
    'reflog', 'remote', 'repack', 'replace', 'rerere', 'reset', 'restore', 'rev-list', 'rev-parse',
    'revert',
    'rm', 'shortlog', 'show', 'show-branch', 'show-index', 'show-ref', 'sparse-checkout', 'stash', 'status',
    'stripspace', 'submodule', 'switch', 'symbolic-ref', 'tag', 'unpack-objects', 'update-index',
    'update-ref', 'update-server-info', 'var', 'verify-commit', 'verify-pack', 'verify-tag', 'version',
    'whatchanged', 'worktree', 'write-tree',
]);

// Those one Git ships and another lacks. Where it lacks one an alias of that name would run, so
// these are known only when the installed Git has them.
const OPTIONAL_GIT = new Set([
    'backfill', 'bugreport', 'diagnose', 'diff-pairs', 'hook', 'last-modified', 'mergetool', 'refs', 'repo',
    'request-pull', 'subtree',
]);

export function knownGit(verb) {
    return SAFE_NON_COMMIT_GIT.has(verb) || (OPTIONAL_GIT.has(verb) && gitShips(verb) === true);
}

// Other names Git has for its own commands.
const GIT_SYNONYMS = new Map([['fsck-objects', 'fsck'], ['init-db', 'init'], ['stage', 'add']]);
export const gitVerb = (name) => GIT_SYNONYMS.get(name) ?? name;

// Git's own global options. Those in the first set take their value as the
// next word; -C, -c, --config-env, --git-dir and --work-tree are read above.
const GIT_GLOBAL_VALUE_OPTIONS = new Set(['--namespace', '--shallow-file', '--attr-source', '--super-prefix']);
const GIT_GLOBAL_OPTIONS = new Set([
    ...GIT_GLOBAL_VALUE_OPTIONS,
    '-p', '--paginate', '-P', '--no-pager', '--bare', '--no-replace-objects', '--no-lazy-fetch',
    '--no-optional-locks', '--no-advice', '--literal-pathspecs', '--no-literal-pathspecs', '--glob-pathspecs',
    '--noglob-pathspecs', '--icase-pathspecs', '--exec-path', '--html-path', '--man-path',
    '--info-path', '--list-cmds', '-v', '--version', '-h', '--help',
]);

function quoteShellWord(word) {
    return `'${String(word).replace(/'/g, "'\\''")}'`;
}

const KNOWN_GIT_VERBS = new Set([
    ...GIT_SYNONYMS.keys(), ...SAFE_NON_COMMIT_GIT, ...GIT_REF_MUTATION_COMMANDS, ...GIT_POLICY_TRANSITION_COMMANDS,
]);

// Git's dashed programs (libexec/git-core/git-commit) run the same command as
// `git commit`, so they are read in that form.
function dashedGitInvocation(tokens) {
    const path = String(tokens[0] || '').replace(/\\/g, '/');
    const match = /^git-([a-z][a-z0-9-]*?)(?:\.exe)?$/.exec(path.split('/').at(-1).toLowerCase());
    // git-lfs, git-cliff and other tools named git-<name> are not Git.
    if (!match || !(/\/git-core\//i.test(path) || KNOWN_GIT_VERBS.has(match[1]))) return null;
    return ['git', match[1], ...tokens.slice(1)];
}

// Git runs the program git-<name> from PATH before it looks for an alias of that name, so
// git lfs is git-lfs where that is installed: a program like any other. What Git ships itself
// is none, though its own programs can be on the PATH too.
export function gitExtension(tokens) {
    if (shellExecutable(tokens[0]) !== 'git') return null;
    let at = 1;
    while (tokens[at] === '-C' || tokens[at] === '--no-pager') at += tokens[at] === '-C' ? 2 : 1;
    const name = tokens[at] ?? '';
    if (!/^[a-z0-9][\w.-]*$/i.test(name) || KNOWN_GIT_VERBS.has(name) || !extensionOnPath(name)
        || gitShips(name) !== false) return null;
    return [`git-${name}`, ...tokens.slice(at + 1)];
}

// One walk along PATH for each name: a line can name the same subcommand thousands of times.
let extensionsOnPath = { path: null, found: new Map() };
function extensionOnPath(name) {
    const path = process.env.PATH;
    if (extensionsOnPath.path !== path) extensionsOnPath = { path, found: new Map() };
    if (!extensionsOnPath.found.has(name)) extensionsOnPath.found.set(name, pathCommandReachable(`git-${name}`, path));
    return extensionsOnPath.found.get(name);
}

// A word the shell still expands can become an option. An unquoted $X or a
// backtick splits into words wherever it stands, and the quotes are gone by
// now; a brace expansion yields one only where it starts the word or follows
// a dash ({--no-verify,}). @{u}, HEAD@{1} and {x} in a message cannot. A glob
// becomes the names of matching files, and --no-ver*, -* or * can match one
// named --no-verify; after --name= it only matches more of the same option.
function mayExpandToOption(word) {
    return /[$`]/.test(word) || globOrBraceMayBeOption(word);
}
function globOrBraceMayBeOption(word) {
    const glob = word.startsWith('--') ? word.split('=', 1)[0] : word;
    return (/^[-{]/.test(word) && /[{}]/.test(word))
        || (/^[-*?[]/.test(glob) && /[*?[]/.test(glob));
}

// push, merge and pull take --no-verify; pull hands it to merge. A push skips
// pre-push with it, and git accepts it shortened to any unique prefix there
// (--no-veri), while -n is --dry-run. merge and pull also have
// --no-verify-signatures, so only the full spelling counts for them. A word
// the shell still expands may become any of these: uncertain when the word
// itself shows that, as two dashes after the expansion do through word splitting
// (main$IFS--no-verify), expanded when it only holds a value, which strict alone
// refuses because git push origin "$BRANCH" is everyday work.
// Where a word does more to a name than expand it: ${!X}, zsh's ${(L)X}, and ${X%_}, ${X/a/b},
// ${X:1:3} or ${X,,}. ${X}, ${#X} and a default as in ${X:-main} leave the value as it is.
const REWRITTEN_NAME = /\$\{(?:!([A-Za-z_]\w*)|\([^)]*\)([A-Za-z_]\w*)|([A-Za-z_]\w*)(?:\[[^\]]*\])?(?![}\w]|:?[-=+?]))/g;

export function hookSkipOptions(verb, args) {
    if (!['push', 'merge', 'pull'].includes(verb)) return { noVerify: false, uncertain: false, expanded: false, guessed: false };
    let noVerify = false;
    let uncertain = false;
    let expanded = false;
    for (let i = 0; i < args.length; i += 1) {
        const arg = args[i];
        if (arg === '--') break;
        // A message or a push option is a value, never one of the flags.
        if (HOOK_SKIP_VALUE_OPTIONS.has(arg)) {
            i += 1;
            continue;
        }
        if (arg === '--verify') noVerify = false;
        else if (arg === '--no-verify'
            || (verb === 'push' && arg.length >= '--no-veri'.length && '--no-verify'.startsWith(arg))) {
            noVerify = true;
        }
        // The name of an option that expands is any option: -$X, --no-$X. Its value is not.
        uncertain ||= /[$`].*--/.test(arg) || globOrBraceMayBeOption(arg) || (arg.startsWith('-') && /[$`]/.test(withoutWrittenOut(arg.split('=', 1)[0])));
        expanded ||= /[$`]/.test(arg);
    }
    // merge and pull skip only hooks that strict alone requires, so there an
    // expansion counts as --no-verify, not as a ref update nothing can verify.
    // guessed tells that one from the option written out.
    if (verb !== 'push' && (uncertain || expanded)) return { noVerify: true, uncertain: false, expanded: false, guessed: !noVerify };
    return { noVerify, uncertain, expanded, guessed: false };
}

const HOOK_SKIP_VALUE_OPTIONS = new Set([
    '-m', '-F', '--file', '-o', '--push-option', '--repo', '--receive-pack', '--exec',
    '-s', '--strategy', '-X', '--strategy-option', '--into-name',
]);

// A command word the shell still expands can turn into Git and its arguments:
// git${IFS}push, $G push, /usr/bin/gi? push, {git,push}, and =git in zsh. [
// and [[ are the test commands and a lone { opens a brace group, so neither
// counts. A literal last path segment names the program whatever the
// directories before it expand to: "$VENV/bin/python" runs python.
function commandWordExpands(word) {
    if (/^[A-Za-z_][A-Za-z0-9_]*\[[^\]$`]*\]\+?=/.test(word)) return false;
    const slash = word.lastIndexOf('/');
    if (slash >= 0 && !/[$`*?[\]{}()=\\]/.test(word.slice(slash + 1))) return false;
    return /^=|[$`*?]/.test(word) || inOrder(word, [/\[/, /\]/]) || inOrder(word, [/\{/, /,|\.\./, /\}/]);
}

const WRAPPED_SHELLS = new Set(['ash', 'bash', 'dash', 'ksh', 'mksh', 'sh', 'zsh']);
const WINDOWS_SHELLS = new Set(['cmd', 'powershell', 'pwsh']);

export function skipsGitHooks(candidate) {
    return candidate.noVerify || candidate.bypassHooks || candidate.hooksPathOverride;
}

// Subcommands that make or move commits and refs, or skip the hooks.
const EXPANDED_GIT_VERBS = new Set([
    'am', 'cherry-pick', 'commit', 'merge', 'notes', 'pull', 'push', 'rebase', 'replace',
    'reset', 'revert', 'symbolic-ref', 'update-ref',
]);

// shellWords cuts an unquoted $( ) or backtick substitution at its blanks, so
// the command word of $(which git) push reaches the checks as $(which, then
// git). A substitution runs as one word however many blanks it holds, and the
// word is put back together before it is read.
function wholeCommandWord(tokens) {
    let word = tokens[0] ?? '';
    let at = 1;
    const depth = { parens: 0, braces: 0, ticks: 0 };
    let open = opensSubstitution(word, depth);
    while (at < tokens.length && open) {
        const more = ` ${tokens[at++]}`;
        word += more;
        open = opensSubstitution(more, depth);
    }
    return at > 1 ? [word, ...tokens.slice(at)] : tokens;
}

// Whether text holds a $(, a ${ or a backtick that nothing in it closes yet. depth carries
// what the words before it left open, so a word put together from many is read once.
function opensSubstitution(text, depth) {
    for (let i = 0; i < text.length; i += 1) {
        if (text[i] === '`') depth.ticks += 1;
        else if (text[i] === '$' && text[i + 1] === '(') { depth.parens += 1; i += 1; }
        else if (text[i] === '$' && text[i + 1] === '{') { depth.braces += 1; i += 1; }
        else if (depth.parens > 0 && text[i] === '(') depth.parens += 1;
        else if (depth.parens > 0 && text[i] === ')') depth.parens -= 1;
        else if (depth.braces > 0 && text[i] === '}') depth.braces -= 1;
    }
    return depth.parens > 0 || depth.braces > 0 || depth.ticks % 2 === 1;
}

// The commands among those a line's words would run, if read as Git, that change
// the hooks, the guard's state or its policy, or skip the hooks. They are refused
// wherever they appear, whatever program the words turn out to start.
function guardTamperNotes(ran, withAdmin = false) {
    return ran.commands.filter((candidate) => (
        candidate.verb === 'aimhooman-hooks' || candidate.verb === 'aimhooman-state'
        || (withAdmin && candidate.verb === 'aimhooman')
        || (skipsGitHooks(candidate) && candidate.verb !== 'unknown' && !candidate.dynamic)
    ));
}

// What an expanded command word can be, and what its arguments spell. A
// positional parameter carries a whole command ($1 $2 after set -- git ..., "$@"
// in a function); a glob or a brace expansion picks a name the line does not
// show; so can a word that names git, a variable the line sets from anything but
// a plain value, or a word on its own (mayRunGit). A plain value, or a whole
// variable named for Git, shows what runs, so the command is read as if written
// out. Otherwise the arguments are read as Git's, and refused only when they skip
// or repoint the hooks for a subcommand that moves refs: another program's own -c
// or -m proves nothing. So ${PYTHON:-python3} -m pip install, $CC -c main.c and
// "$DOCKER" push pass. A variable an earlier command exported in a persistent
// shell can still hold Git with arguments that look harmless; the Git hooks and
// CI remain the backstop there.
// Whatever the word is, arguments that remove or repoint the hooks (config
// core.hooksPath ...) or change the guard's state are tamper and come back in
// notes, as does an aimhooman command a substitution names. payload is the text
// of a -c option, which a shell the line does not name runs.
function expandedWordRuns(rawTokens, assigned, cwd, reads) {
    // One expanded word repeated down a line gets its arguments read once; the last few are kept.
    const read = (text) => {
        const key = `${cwd}\0${text}`;
        if (!reads.has(key)) {
            if (reads.size >= 32) reads.clear();
            reads.set(key, parseGit(text, cwd));
        }
        return reads.get(key);
    };
    const tokens = wholeCommandWord(rawTokens);
    const word = tokens[0];
    const args = tokens.slice(1);
    const notes = [];
    const payload = nestedShellPayload(['sh', ...args]);
    const result = (mayRunGit) => ({ mayRunGit, notes, payload });
    const asGit = () => {
        const ran = read(['git', ...args].map(quoteShellWord).join(' '));
        notes.push(...guardTamperNotes(ran));
        return ran;
    };
    const anyProgram = () => {
        asGit();
        return result(true);
    };
    // $(npm bin)/eslint: once whole, a literal last segment names the program, unless
    // the program is Git or aimhooman, whose words are the ones this reads.
    if (!commandWordExpands(word) && !/^(?:git(?:\.exe)?|aimhooman(?:\.[a-z]+)?)$/i.test(word.slice(word.lastIndexOf('/') + 1))) {
        return { mayRunGit: false, notes, payload: null };
    }
    if (/(?:^|[^a-z])aimhooman(?![a-z])/i.test(word)) {
        const admin = aimhoomanInvocation(['aimhooman', ...args]);
        if (admin) notes.push({ verb: 'aimhooman', ...admin });
    }
    // The word can be what launches the aimhooman among its arguments: $(which node) $(which aimhooman)
    // uninstall. One whose value is in force here is read below as that value: X=echo.
    const launched = writtenOut.has(/^\$\{?([A-Za-z_]\w*)\}?$/.exec(word)?.[1]) ? -1 : args.findIndex(namesAimhooman);
    if (launched >= 0 && !DIRECTORY_OPTION.test(args[launched - 1] ?? '')) {
        const admin = aimhoomanInvocation(args.slice(launched), { adjacent: true });
        if (admin) notes.push({ verb: 'aimhooman', ...admin });
    }
    if (/\$(?:[@*0-9]|\{[#!]?[@*0-9])/.test(word)) return anyProgram();
    // Inside ${...}, a ? or a comma belongs to the expansion: ${PYTHON:?}.
    const plain = word.replace(/\$\{[^{}]*\}/g, '$');
    if (/[*?]/.test(plain) || inOrder(plain, [/\[/, /\]/]) || inOrder(plain, [/\{/, /,|\.\./, /\}/])) return anyProgram();
    if (/(?:^|[^a-z])git(?![a-z])/i.test(word)) {
        // $GIT status reads like git status; anything glued to it can hide more.
        if (!args.length || !/^\$(?:[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*\})$/.test(word)) return anyProgram();
        const ran = asGit();
        return result(Boolean(ran.unreadable) || ran.commands.some(isGuardedCandidate));
    }
    for (const [, name] of word.matchAll(/\$\{?[#!]?([A-Za-z_][A-Za-z0-9_]*)/g)) {
        const value = assigned().valueOf(name);
        if (value === undefined) continue;
        if (!value || (word !== `$${name}` && word !== `\${${name}}`)) return anyProgram();
        const ran = read([...value.trim().split(/\s+/), ...args].map(quoteShellWord).join(' '));
        notes.push(...guardTamperNotes(ran));
        return result(Boolean(ran.unreadable) || ran.commands.some(isGuardedCandidate));
    }
    // On its own it can hold a whole command, unless a literal start makes it a
    // path to one program, as in ./$SCRIPT.
    if (!args.length) return result(/^[$`]/.test(word));
    const ran = asGit();
    // Without an option, or a word that can become one, nothing skips a hook.
    if (!args.some((token) => token.startsWith('-') || mayExpandToOption(token))) return result(false);
    if (args.some((token, index) => (
        (args[index - 1] === '-c' && /^core\.hookspath=/i.test(token)) || /^--config-env=core\.hookspath=/i.test(token)
    ))) return result(true);
    return result(ran.commands.some((candidate) => (
        candidate.verb !== 'unknown' && isProtectedMutation(candidate)
        && (candidate.noVerify || candidate.bypassHooks || candidate.hooksPathOverride)
    )));
}

// How many words stand in front of the command of a unit: (set -- a, { set -- a, then set -- a,
// time set -- a, f() { set -- a, case $1 in x) set -- a.
function openersBefore(words) {
    const opener = (at) => {
        const word = words[at].replace(/^\(+(?=[^()])/, '');
        if (word === 'time') return words[at + 1] === '-p' ? 2 : 1;
        if (word === 'function' || words[at + 1] === '()') return 2;
        if (word === 'case') return words[at + 2] === 'in' || words[at + 2] === '{' ? 3 : 0;
        // A bracket, f() and the pattern of a branch: x).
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
    // A builtin does the same behind command, builtin or an assignment: X=1 set -- a.
    const builtin = bare.findIndex((word, at) => word !== 'command' && word !== 'builtin' && !isAssignment(word) && !(at && word === '-p'));
    return builtin > 0 && /^(?:mapfile|printf|read|readarray|set)$/.test(bare[builtin]) ? bare.slice(builtin) : bare;
}

// What a line gives the words in it that expand, and what the line around it does: whether a value
// is the path of the hooks or the config (paths), names them at all (hooks) or is the state.
// read keeps what the line holds whatever code is asked about: it is cut into words once.
function valuesOn(cmd, unitCmd, substitutions, posix, outside, code = null, read = {}) {
    const texts = (read.texts ??= shellUnits(unitCmd, { escape: posix }).map((unit) => unit.text.trim()));
    const allWords = (read.words ??= texts.map((text) => shellWords(text, Infinity, { escape: posix })).map((words) => (posix ? behindOpeners(words) : words)));
    // The line is read once for each name it gives a path in .git: past a few dozen of them the
    // values count as they stand.
    const judged = (read.judged ??= new Map());
    const judgedWhereUsed = (name, value) => {
        const tail = gitTail(value);
        const key = `${name} ${tail}`;
        if (tail && !judged.has(key)) judged.set(key, judged.size < 32 && spelledThroughout(cmd, name, tail));
        return Boolean(tail) && judged.get(key);
    };
    // A value is also the words it is cut into, where the line expands it so: a name by its own
    // expansions, what a positional parameter, an array or a read holds by any.
    const cut = (list, name = null) => (posix && list.length && (cutWhere().all || (name === null ? cutWhere().any : cutWhere().names.has(name) || cutWhere().positional)) ? list.flatMap((value) => {
        const words = wordsOf(value);
        return words.length > 1 ? [value, ...words] : [value];
    }) : list);
    // A value an expansion trims or rewrites can be left as the path it holds: G=x.git/hooks and
    // "${G#x}". One that names that path as it stands is judged as it stands.
    const held = (value, name = null) => {
        // As the path it is: x.git/./hooks and x.git//hooks hold .git/hooks.
        const found = posix && heldPath(posixPath.normalize(String(value).replace(/\\/g, '/')));
        const trims = found && (cutWhere().all || cutWhere().trims || (name === null ? cutWhere().trimmed.size > 0 : cutWhere().trimmed.has(name)));
        if (!trims || namesGitInternals(value, true) || namesAimhoomanState(value)) return [];
        return [found];
    };
    const functions = (read.functions ??= new Set(posix && /\(\s*\)|\bfunction\s/.test(cmd)
        ? [...cmd.matchAll(/(?:^|[\s;&|(){}])(?:function[^\S\n]+([A-Za-z_][\w-]*)|([A-Za-z_][\w-]*)[^\S\n]*\([^\S\n]*\))/g)].map(([, named, plain]) => named ?? plain)
        : []));
    const left = (read.left ??= new Map());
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
    // What the second reading writes out for no word: the parameters set gives, the elements of an
    // array, the words of a loop, the text of a read or of a printf -v.
    const carried = [];
    const homes = new Set(outside?.homes);
    const mayHoldHome = (read.mayHoldHome ??= /~|HOME\b|[\\/](?:Users|home|root)\b/i.test(cmd) || cmd.includes(homedir()));
    const values = allWords.flatMap((unitWords) => {
        // The word that holds the code being read is that code, and no value. Nor is the code a
        // program runs in a process of its own: sh -c 'A=1; ls' gives no name on this line a value.
        const words = unitWords.filter((word, at, all) => (
            !(code && word.includes(code)) && !(/\s/.test(word) && /^(?:-\w*[ce]|--call|--command|--eval|exec)$/.test(all[at - 1] ?? ''))
        ));
        // A plain NAME=value and a for list are taken by name below, the other forms here.
        const form = posix ? /^[({]*[A-Za-z_]\w*(?:\[[^\]]*\]\+?=\(?|\+=\(?|=\()([^]*)$/ : /^[({]*[A-Za-z_]\w*(?:\[[^\]]*\])?\+?=\(?([^]*)$/;
        const set = words.map((word) => form.exec(word.replace(/(?<![)}])[)}]+$/, ''))?.[1]).filter(Boolean);
        // A name that stands for its path wherever the line expands it is judged there, and one
        // whose value the second reading writes out wherever the line expands it, in that reading.
        const byName = [...(posix ? namedValues(words) : [])];
        const named = byName.flatMap(([name, value]) => [
            ...(judgedWhereUsed(name, value) ? [] : writtenWhereUsed(name) ? [value] : cut([value], name)), ...held(value, name),
        ]);
        // Every element of NAME=(a b c) is a value, not the first alone.
        const elements = (posix && arrayElements(words)?.[1]) || [];
        const given = words[0] === 'set' ? [...set, ...elements, ...words] : [...set, ...elements];
        // What a function of the line is called with reaches its parameters. A path the call spells
        // is judged in the body, where it is spelled behind them: one a trim leaves is held here.
        const handed = functions.has(words[0]) ? words.slice(1) : [];
        // So do sh -c 'rm -rf $1/.a*' x ~ and echo ~ | while read d.
        const hands = mayHoldHome && (NAME_PRINTERS.has(shellExecutable(words[0])) || words.some((word) => /^-\w*c$/.test(word)));
        for (const value of mayHoldHome ? [...given, ...handed, ...(hands ? words : []),
            ...byName.filter(([name]) => !writtenWhereUsed(name)).map(([, value]) => value)] : []) homes.add(homePlace(value));
        if (posix) {
            carried.push(...given, ...(printfVariable(words) === null ? [] : words.slice(2)),
                ...byName.filter(([name]) => valueOf(name) === null).map(([, value]) => value));
        }
        return [...cut(given), ...[...given, ...handed].flatMap((value) => held(value)), ...named];
    });
    // read D <<< .git/hooks gives D its text, and D=$(cat <<EOF) that of the heredoc, which
    // stays the lines it is: the message of a commit is text.
    const taken = (read.taken ??= (posix ? texts : []).map(takeHereStrings)
        .filter(({ rest }) => /^(?:read|mapfile|readarray)$/.test(behindOpeners(shellWords(rest)).find((word) => !isAssignment(word))))
        .flatMap((given) => given.texts.flatMap((text) => text.split('\n'))));
    carried.push(...taken);
    read.given ??= [
        ...cut(taken), ...taken.flatMap((value) => held(value)),
        ...(posix ? substitutions.map(({ inner }) => takeHereStrings(readableLine(inner ?? '', posix))) : [])
            .flatMap((given) => given.texts.flatMap((text) => text.split('\n'))),
    ];
    values.push(...read.given);
    for (const value of mayHoldHome ? taken : []) for (const word of wordsOf(value)) homes.add(homePlace(word));
    homes.delete(null);
    // From any place in a .git the hooks are a .. away: set -- .git/x; rm -rf $1/../hooks.
    read.goesUp ??= cmd.includes('/..') && cmd.split(/[\s;&|]+/).some((word) => /^[^$`]*[$`].*\/\.\.(?![\w.-])/.test(word));
    const paths = outside?.paths || values.some((value) => namesGitInternals(value, true) || (read.goesUp && belowGit(value)));
    return {
        paths,
        homes,
        hooks: paths || outside?.hooks || commandMayTouchHooks(['', ...values], ''),
        state: outside?.state || values.some(namesAimhoomanState),
        namesHooksPath: outside?.namesHooksPath || /\bhookspath\b/i.test(cmd),
        // Whether what is carried so names a config key of the hooks, aimhooman, or what loosens it.
        carriesHooks: outside?.carriesHooks || commandMayTouchHooks(['', ...carried], ''),
        carriesAimhooman: outside?.carriesAimhooman || (/aimhooman/i.test(cmd) && carried.some((value) => wordsOf(value).some(namesAimhooman))),
        // A blank in it, or an IFS of the line's, makes one carried value several words where it is cut.
        carriesBlank: outside?.carriesBlank || carried.some((value) => /\s/.test(value)) || separatorsGiven(cmd) !== '' || /\bprintf\b[^;&|\n]*\s-v/.test(cmd),
        carriesLoosening: outside?.carriesLoosening || (/aimhooman/i.test(cmd) && carried.some((value) => wordsOf(value).some((word) => LOOSENING_WORD.test(word)))),
        // Git takes this name from the environment: the line need not expand it.
        workTree: outside?.workTree || /(?<![\w$])GIT_WORK_TREE=[^\s;&|]*\.git(?![\w.-])/i.test(cmd),
        valueOf,
    };
}

// Where a line expands a name and does nothing to its value. zsh reads on after $NAME:h and $NAME[1],
// and takes a = ~ or ^ in front of the name for how the value is cut or matched: $=NAME, ${~NAME}.
const PLAIN_EXPANSION = /\$(?:[=~^]*([A-Za-z_]\w*)(?!\w|:[A-Za-z]|\[)|\{[=~^]*([A-Za-z_]\w*)\})/g;

// The line with each name it gives one plain value written out as that value wherever it expands
// the name: after G=.git and H=hooks, rm -rf $G/$H is rm -rf .git/hooks. A name given the value of
// such names holds what they hold, so P=$G/$H is written out in the next round. In single quotes
// too: a shell that is handed the text expands it there. Null where the values make the line
// longer than it is read a second time for.
// left gives what a word that trims or rewrites a value can leave of it, where that is not the value.
export function valuesWrittenIn(line, left = (value) => value) {
    const { text, over } = valuesWritten(line, (value, rewritten) => (rewritten ? left(value) : value));
    return over ? null : text;
}

// How much longer a line may get with its values written out. A value that holds values grows
// with each round: A=aaaa; B=$A$A$A; C=$B$B$B.
const MAX_WRITTEN_GROWTH = 64 * 1024;

// That text, the names it wrote out, and whether it stopped for the length.
const GIVEN_TO_A_NAME = /(?:^|[\s;&|(){}])[A-Za-z_]\w*\+?=[^\s;&|()<>"']*$/;
// $HOME in front of a value is a place the guard knows: D=$HOME is D=~, and D="$HOME/x" is D="~/x".
const HOME_GIVEN = /((?:^|[\s;&|(){}'"])[A-Za-z_]\w*\+?="?)\$(?:HOME(?!\w)|\{HOME\})(?=[/"'\s;&|()]|$)/g;
// Where a line expands a name, with the quotes around it: plainly, behind one of zsh's flags, or
// in a form that rewrites the value. ${#NAME} and ${!NAME} are no value of the name.
const WRITTEN_EXPANSION = /("?)\$(?:([=~^]*)([A-Za-z_]\w*)(?!\w|:[A-Za-z]|\[)|\{(\([^(){}]*\))?([=~^]*)([A-Za-z_]\w*)((?:[^\w{}"][^{}"]*)?)\})("?)/g;
function valuesWritten(line, as = (value) => value) {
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
            // zsh cuts the value at its blanks behind a = or a flag that splits, in the word's own quotes too.
            const cuts = (bareFlags ?? bracedFlags).includes('=') || /[szf0=]/.test(flag ?? '');
            // What a flag or an operation leaves of the value is not on the line. It is read as
            // the value the line shows, and the name does not count as written out.
            if (flag || operation || (cuts && Boolean(open) !== Boolean(close))) inexact.add(name);
            else names.add(name);
            // Given to another name it is cut nowhere: B=$A holds all of A.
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

// The characters a line has IFS cut words at where the IFS a shell starts with cuts none: '' when
// the line leaves IFS alone, gives it blanks or puts a copy of it back, null when what it gives
// is not on the line. IFS=, read -r a b gives it to read alone.
const IFS_GIVEN = /(?<![\w$])IFS=((?:[^\s;&|()<>'"`$\\]|'[^']*'|"[^"`]*"|\$'(?:[^'\\]|\\.)*'|\$\{?\w+\}?|\\.)*)/gs;
const GIVEN_TO_ONE_COMMAND = /[^\S\n]+(?![A-Za-z_]\w*\+?=)[^\s;&|()<>#]/y;
function separatorsGiven(line) {
    if (!line.includes('IFS=')) return '';
    // In code handed to a shell in '...', the quotes around the characters are written '\''. Read
    // as they stand, those take in the rest of the code and seem to hold what is not on the line.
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
        // The characters it spells: in quotes, behind a backslash, in $'...', beside a copy of the IFS it had.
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

// A value as an assignment writes it: bare, or in quotes that hold no expansion.
const ASSIGNED_VALUE = String.raw`(?:[^\s;&|()<>'"\`$\\]|'[^'\n]*'|"[^"$\`\\\n]*")*`;
const ASSIGNMENT_UNIT = new RegExp(String.raw`\s*(?:export[^\S\n]+)?((?:[A-Za-z_]\w*=${ASSIGNED_VALUE}[^\S\n]*)+)(?:;|\n|&&)`, 'y');
const ASSIGNED_NAME = new RegExp(String.raw`([A-Za-z_]\w*)=${ASSIGNED_VALUE}`, 'g');

// A builtin that sets or unsets what it is told by name. Handed the name through an expansion, or
// making a nameref, it can reach any name: X=Y; unset $X, declare $X=hooks, declare -n R=Y.
const NAME_SETTERS = /\b(?:declare|export|getopts|let|local|mapfile|printf|read|readarray|readonly|typeset|unset)\b/;
function setsAnyName(line) {
    for (const piece of line.split(/[;&|\n]/)) {
        const at = piece.search(NAME_SETTERS);
        if (at < 0) continue;
        // What stands behind a redirection is its input or its file, no name it sets.
        const rest = piece.slice(at).split(/[<>]/, 1)[0];
        if (rest.startsWith('printf') ? /\s-v[^\S\n]*["']?[$`]/.test(rest) : /\s["']?[$`]|^(?:declare|local|typeset)\b.*\s-[A-Za-z]*n/.test(rest)) return true;
    }
    return false;
}

// Those of the names in among that a line sets before anything else runs, once each: NAME=value
// words that stand alone in the units the line starts with. Such a value is in force wherever the
// line expands the name. One given to a command (E=x true), set later, behind a test, in a ( )
// or a pipe, or spelled again anywhere but where it expands, is not: any word that spells a name
// can set it (read E, printf -v \E x, declare "E"=x, E[0]=x, an eval). None is on a line that
// can set a name it does not show.
function namesSetFirst(line, among) {
    const names = new Set();
    ASSIGNMENT_UNIT.lastIndex = 0;
    for (let unit = ASSIGNMENT_UNIT.exec(line); unit; unit = ASSIGNMENT_UNIT.exec(line)) {
        for (const [, name] of unit[1].matchAll(ASSIGNED_NAME)) if (among.has(name)) names.add(name);
    }
    if (!names.size) return names;
    if (setsAnyName(line)) return new Set();
    for (const name of names) {
        // An option letter spells no name (rm -f), but for the one glued to printf's -v.
        const spelled = new RegExp(String.raw`(?<![\w$-]|\$\{[#!=~^]*|\$[=~^]+)${name}(?!\w)|-v${name}(?!\w)`, 'g');
        if ([...line.matchAll(spelled)].length > 1) names.delete(name);
    }
    return names;
}

// A word with each expansion the second reading writes out as a mark that no name matches. A
// path is asked about in lower case, so the names in it are looked up in that spelling too.
function withoutWrittenOut(word, lowered = false) {
    if (!writtenOut.size) return word;
    return word.replace(PLAIN_EXPANSION, (all, bare, braced) => (
        writtenOut.has(bare ?? braced) || (lowered && writtenOut.has(`\0${bare ?? braced}`)) ? '\0' : all
    ));
}

// What a line sets, in one pass each: a plain NAME=value keeps its value, and
// anything else that can set a name or take its value away (read, for, unset, printf -vNAME,
// ${NAME:=...}, a value with an expansion, two different values) leaves null, an unknown.
function namesSetIn(text) {
    const names = new Map();
    // In code handed to a shell in '...', the quotes around a value are written '\''.
    const line = text.replaceAll("'\\''", "'");
    // A value can hold one short substitution, which shows the program it asks for, and which
    // can set names of its own: X=$(G=.git; rm -rf $G/hooks).
    // The first word of a line a shell is handed stands behind its quote: sh -c 'G=.git; ...'.
    const given = [...line.matchAll(VALUE_GIVEN)];
    for (let at = 0; at < given.length; at += 1) {
        const inner = given[at][2].slice(1);
        if (/^\$?[(`]/.test(given[at][2]) && inner.includes('=')) given.push(...inner.matchAll(VALUE_GIVEN));
    }
    for (const [, name, shownValue] of given) {
        // A blank it holds behind a backslash is a blank of the value.
        const raw = /^(?:[^\s"'$`\\*?[\]{};&|()<>#]|\\ )+$/.test(shownValue) ? `"${shownValue.replaceAll('\\ ', ' ')}"` : shownValue;
        // --no-'verify' and 'a''b' are their pieces put together.
        const pieces = /^(?:[^\s"'$`\\]|'[^']*'|"[^"$`\\]*")+$/.test(raw) ? raw.replace(/'([^']*)'|"([^"]*)"/g, (all, single, double) => single ?? double) : raw;
        const value = pieces === raw ? raw.replace(/^\$?(["'])([^"'$`\\*?[\]{}]*)\1$/, '$2') : pieces;
        // A path that expands before its last name still shows the program: "$D/bin/aimhooman",
        // and so does "$(which aimhooman)".
        const shown = /^[^"'$`\\*?[\]{}]*$/.test(value) ? value : (namesAimhooman(value.replace(/["']/g, '')) ? 'aimhooman' : null);
        names.set(name, shown !== null && (!names.has(name) || names.get(name) === shown) ? shown : null);
    }
    // ${NAME:=x}, zsh's ${NAME::=x}, printf -v NAME with the name in quotes or bare, NAME[0]=x, NAME=(x y), set -A NAME.
    // A name with a [ behind it is taken for an element whatever follows: nothing is read up to a ].
    for (const [, assigned, viaOption, element, array] of line.matchAll(
        /\$\{([A-Za-z_][A-Za-z0-9_]*):{0,2}=|-v[^\S\n]*["']?([A-Za-z_][A-Za-z0-9_]*)|(?<![\w$])([A-Za-z_][A-Za-z0-9_]*)(?:\[|\+?=\()|\bset[^\S\n]+-A[^\S\n]+([A-Za-z_][A-Za-z0-9_]*)/g,
    )) {
        names.set(assigned ?? viaOption ?? element ?? array, null);
    }
    for (const [, words] of line.matchAll(/\b(?:for|getopts|mapfile|read|readarray|select|unset)\b([^;&|\n]*)/g)) {
        // A name these words expand is read there, not set: for p in $P.
        for (const [name] of words.matchAll(/(?<![\w${])[A-Za-z_][A-Za-z0-9_]*/g)) names.set(name, null);
    }
    return names;
}

// NAME=value on a line. A value all in quotes may hold blanks: it ends at its quote, and holds
// nothing that ends a command, so no part of the line after it is taken for it.
const QUOTED_WHOLE = String.raw`\$?(?:"[^"'$\`\\*?[\]{}\n;&|()<>#]*"|'[^"'$\`\\*?[\]{}\n;&|()<>#]*')(?![^\s;&|()<>])`;
const VALUE_GIVEN = new RegExp(String.raw`(?:^|[\s;&|(){}'"])([A-Za-z_][A-Za-z0-9_]*)\+?=(${QUOTED_WHOLE}|(?:\$\([^()\`\n]{0,200}\)|\`[^\`\n]{0,200}\`|\\ |[^\s;&|()<>])*)`, 'g');

// The variable printf -v NAME or -vNAME assigns, or null.
function printfVariable(tokens) {
    if (shellExecutable(tokens[0]) !== 'printf') return null;
    if (tokens[1] === '-v') return tokens[2] ?? '';
    return tokens[1]?.startsWith('-v') ? tokens[1].slice(2) : null;
}

function isGitExecutable(value) {
    const executable = String(value || '').replace(/\\/g, '/').split('/').at(-1).toLowerCase();
    return executable === 'git' || executable === 'git.exe';
}

function canResolveGitAlias(value) {
    return /^(?:git|git\.exe)$/i.test(String(value || ''));
}

// A key the shell still has to expand ($'...', $VAR, {a..b}, or a PowerShell
// backtick escape) can turn into any key once the command runs, including the
// ones below, so it is treated as one of them.
function dynamicConfigKey(value) {
    const key = String(value).split('=', 1)[0];
    return shellPathHasExpansion(key) || key.includes('`');
}

function hookAffectingConfig(value) {
    const key = String(value).split('=', 1)[0];
    if (/^(?:core|sequence)\.editor$/i.test(key) && plainEditor(String(value).slice(key.length + 1))) return false;
    return dynamicConfigKey(value)
        || runsUnseenCommand(key)
        || /^(?:core\.(?:editor|hookspath)|sequence\.editor|include\.path|includeif\..+\.path|remote\..+\.receivepack)$/i.test(key);
}

// A narrower question than hookAffectingConfig: not "can this change how a hook
// behaves" but "does this take the managed hooks away". core.editor and
// sequence.editor leave pre-commit, commit-msg and reference-transaction
// running; these do not.
function hooksPathOverrideConfig(value) {
    const key = String(value).split('=', 1)[0];
    return dynamicConfigKey(value)
        || runsUnseenCommand(key)
        || /^(?:core\.hookspath|include\.path|includeif\..+\.path)$/i.test(key);
}

function unseenConfigKey(value) {
    const key = String(value).split('=', 1)[0];
    return runsUnseenCommand(key) ? key : null;
}

// Keys that hand Git a command whatever the subcommand. A config hook
// (hook.<name>.command for hook.<name>.event) runs before the managed hook of
// the same event and can rewrite it. protocol.allow and protocol.ext.allow open
// the ext transport, whose URL is a command line.
function runsUnseenCommand(key) {
    return /^(?:hook\..+\.(?:command|event)|protocol\.(?:ext\.)?allow)$/i.test(String(key));
}

function aliasAffectingConfig(value) {
    const key = String(value).split('=', 1)[0];
    return /^alias\./i.test(key);
}

const COMMIT_LONG_OPTIONS = new Map([
    ['ahead-behind', {}],
    ['all', { futureIndex: true }],
    ['allow-empty', {}],
    ['allow-empty-message', {}],
    ['amend', {}],
    ['author', { value: 'required' }],
    ['branch', {}],
    ['cleanup', { value: 'required' }],
    ['date', { value: 'required' }],
    ['dry-run', { dryRun: true }],
    ['edit', { editor: 'open' }],
    ['file', { value: 'required', messageSource: true }],
    ['fixup', { value: 'required', fixup: true }],
    ['gpg-sign', { value: 'optional' }],
    ['include', { futureIndex: true }],
    ['interactive', { futureIndex: true }],
    ['long', { dryRun: true }],
    ['message', { value: 'required', messageSource: true }],
    ['no-ahead-behind', {}],
    ['no-all', {}],
    ['no-amend', {}],
    ['no-author', { value: 'required' }],
    ['no-branch', {}],
    ['no-cleanup', { value: 'required' }],
    ['no-date', { value: 'required' }],
    ['no-dry-run', { dryRun: false }],
    ['no-edit', { editor: 'skip', messageSource: true }],
    ['no-file', { value: 'required' }],
    ['no-fixup', { value: 'required' }],
    ['no-gpg-sign', {}],
    ['no-interactive', {}],
    ['no-long', { dryRun: false }],
    ['no-message', { value: 'required' }],
    ['no-null', {}],
    ['no-only', {}],
    ['no-patch', {}],
    ['no-pathspec-file-nul', {}],
    ['no-pathspec-from-file', { value: 'required' }],
    ['no-porcelain', { dryRun: false }],
    ['no-post-rewrite', {}],
    ['no-quiet', {}],
    ['no-reedit-message', { value: 'required' }],
    ['no-reset-author', {}],
    ['no-reuse-message', { value: 'required' }],
    ['no-short', { dryRun: false }],
    ['no-signoff', {}],
    ['no-squash', { value: 'required' }],
    ['no-status', {}],
    ['no-template', { value: 'required' }],
    ['no-untracked-files', { value: 'optional' }],
    ['no-verbose', {}],
    ['no-verify', { noVerify: true }],
    ['null', {}],
    ['only', { futureIndex: true }],
    ['patch', { futureIndex: true }],
    ['pathspec-file-nul', {}],
    ['pathspec-from-file', { value: 'required', futureIndex: true }],
    ['porcelain', { dryRun: true }],
    ['post-rewrite', {}],
    ['quiet', {}],
    ['reedit-message', { value: 'required', editor: 'open', messageSource: true }],
    ['reset-author', {}],
    ['reuse-message', { value: 'required', messageSource: true }],
    ['short', { dryRun: true }],
    ['signoff', {}],
    ['squash', { value: 'required' }],
    ['status', {}],
    ['template', { value: 'required' }],
    ['trailer', { value: 'required' }],
    ['untracked-files', { value: 'optional' }],
    ['verbose', {}],
    ['verify', { noVerify: false }],
]);

const COMMIT_SHORT_OPTIONS = new Map([
    ['C', { value: 'required', messageSource: true }],
    ['F', { value: 'required', messageSource: true }],
    ['S', { value: 'optional' }],
    ['a', { futureIndex: true }],
    ['c', { value: 'required', editor: 'open', messageSource: true }],
    ['e', { editor: 'open' }],
    ['i', { futureIndex: true }],
    ['m', { value: 'required', messageSource: true }],
    ['n', { noVerify: true }],
    ['o', { futureIndex: true }],
    ['p', { futureIndex: true }],
    ['q', {}],
    ['s', {}],
    ['t', { value: 'required' }],
    ['u', { value: 'optional' }],
    ['v', {}],
    ['z', {}],
]);

// A command substitution, not the arithmetic of $(( )), which only makes a number.
const COMMAND_SUBSTITUTION = /\$\((?!\()|`/;

export function inspectCommitOptions(args) {
    let noVerify = false;
    let futureIndex = false;
    // futureIndex from an option alone (-a, -i, --pathspec-from-file), and the
    // pathspec words, which also make the commit read the working tree.
    let optionIndex = false;
    // --dry-run, and --short and --porcelain, which imply it: nothing is committed.
    let dryRun = false;
    const paths = [];
    let messageSource = false;
    let editorOverride = null;
    let uncertain = false;
    // A word a command substitution makes: what it runs is never seen.
    let substituted = false;
    for (let i = 0; i < args.length; i++) {
        const arg = args[i];
        if (arg === '--') {
            return {
                noVerify,
                futureIndex: futureIndex || i + 1 < args.length,
                optionIndex,
                dryRun,
                paths: [...paths, ...args.slice(i + 1)],
                editorRisk: editorOverride ?? !messageSource,
                uncertain,
                substituted,
            };
        }
        // An option word the shell still expands (--{no-verify,}, --$X) can
        // become --no-verify as well.
        if (arg.startsWith('-') && mayExpandToOption(arg)) {
            uncertain = true;
            substituted ||= COMMAND_SUBSTITUTION.test(arg);
        }
        if (arg.startsWith('--')) {
            const separator = arg.indexOf('=');
            const spelling = arg.slice(2, separator < 0 ? undefined : separator);
            const option = resolveLongCommitOption(spelling);
            if (!option) continue;
            const optionValue = separator < 0 ? args[i + 1] : arg.slice(separator + 1);
            if (Object.hasOwn(option, 'noVerify')) noVerify = option.noVerify;
            futureIndex ||= Boolean(option.futureIndex);
            optionIndex ||= Boolean(option.futureIndex);
            if (Object.hasOwn(option, 'dryRun')) dryRun = option.dryRun;
            messageSource ||= Boolean(option.messageSource);
            if (option.fixup && !/^(?:amend|reword):/.test(optionValue || '')) {
                messageSource = true;
            }
            if (option.editor) editorOverride = option.editor === 'open';
            if (option.value === 'required' && separator < 0) i += 1;
            continue;
        }
        if (arg.startsWith('-') && arg !== '-') {
            for (let offset = 1; offset < arg.length; offset++) {
                const option = COMMIT_SHORT_OPTIONS.get(arg[offset]);
                if (!option) continue;
                if (Object.hasOwn(option, 'noVerify')) noVerify = option.noVerify;
                futureIndex ||= Boolean(option.futureIndex);
                optionIndex ||= Boolean(option.futureIndex);
                messageSource ||= Boolean(option.messageSource);
                if (option.editor) editorOverride = option.editor === 'open';
                if (option.value) {
                    if (offset === arg.length - 1 && option.value === 'required') i += 1;
                    break;
                }
            }
            continue;
        }
        // A word the shell still expands ($'...', $VAR, {a,b}, a backtick) can
        // become an option such as --no-verify; read as a pathspec it hid one.
        uncertain ||= mayExpandToOption(arg);
        substituted ||= COMMAND_SUBSTITUTION.test(arg);
        futureIndex = true;
        paths.push(arg);
    }
    return { noVerify, futureIndex, optionIndex, dryRun, paths, editorRisk: editorOverride ?? !messageSource, uncertain, substituted };
}

function resolveLongCommitOption(spelling) {
    if (COMMIT_LONG_OPTIONS.has(spelling)) return COMMIT_LONG_OPTIONS.get(spelling);
    const matches = [...COMMIT_LONG_OPTIONS.keys()].filter((name) => name.startsWith(spelling));
    return matches.length === 1 ? COMMIT_LONG_OPTIONS.get(matches[0]) : null;
}

function scanPosixShellOptions(tokens) {
    const executable = tokens?.length ? shellExecutable(tokens[0]) : '';
    let sawDashC = false;
    let sawDashS = false;
    let startupUncertain = false;
    let i = 1;
    for (; i < tokens.length; i += 1) {
        const option = tokens[i];
        if (option === '--' || option === '-' || option === '+') {
            i += 1;
            break;
        }
        if (option.startsWith('--')) {
            if (!/^--[A-Za-z0-9_-]+(?:=.*)?$/.test(option)) break;
            if (option === '--init-file' || option === '--rcfile') {
                startupUncertain = true;
                i += 1;
            } else if (option.startsWith('--init-file=') || option.startsWith('--rcfile=')
                || option === '--login' || option === '--interactive') {
                startupUncertain = true;
            }
            continue;
        }
        if (!/^[-+][A-Za-z0-9]+$/.test(option)) break;
        let takesValues = 0;
        for (let j = 1; j < option.length; j += 1) {
            const ch = option[j];
            if (option[0] === '-' && ch === 'c') sawDashC = true;
            if (option[0] === '-' && ch === 's') sawDashS = true;
            if (option[0] === '-' && (ch === 'i' || ch === 'l')) startupUncertain = true;
            if (ch === 'o' || ch === 'O') {
                if (ch === 'o' && executable === 'zsh' && j < option.length - 1) break;
                takesValues += 1;
            }
        }
        i += takesValues;
    }
    return {
        sawDashC,
        sawDashS,
        startupUncertain,
        operand: i < tokens.length ? tokens[i] : null,
        end: Math.min(i, tokens.length),
    };
}

export function nestedShellPayload(tokens) {
    if (!tokens.length) return null;
    const executable = shellExecutable(tokens[0]);
    if (WRAPPED_SHELLS.has(executable)) {
        const scanned = scanPosixShellOptions(tokens);
        return scanned.sawDashC && typeof scanned.operand === 'string' ? scanned.operand : null;
    }
    if (!['fish', 'csh', 'tcsh', 'nu', 'elvish'].includes(executable)) return null;
    for (let i = 1; i < tokens.length; i++) {
        const option = tokens[i];
        if (option === '--') break;
        if ((option === '-c' || option === '--command') && typeof tokens[i + 1] === 'string') return tokens[i + 1];
        if (option.startsWith('--command=')) return option.slice('--command='.length);
        if (/^-[^-]*c/.test(option) && typeof tokens[i + 1] === 'string') return tokens[i + 1];
        if (option === '-C' && executable === 'fish') {
            i += 1;
            continue;
        }
        if (!option.startsWith('-')) break;
    }
    return null;
}

// Options whose value Git runs through a shell, as [short letter, long name,
// shortest prefix Git accepts, value must be attached]. difftool keeps unknown
// options for diff and so takes no abbreviation. A fetch from a local path
// starts its --upload-pack itself, as archive does its --exec, and grep -O
// opens the matching files with the command it is given.
const GIT_RUN_OPTIONS = {
    __proto__: null,
    rebase: [['x', '--exec', 4]],
    difftool: [['x', '--extcmd', 8]],
    fetch: [['', '--upload-pack', 3]],
    pull: [['', '--upload-pack', 3]],
    'ls-remote': [['', '--upload-pack', 3], ['', '--exec', 5]],
    clone: [['u', '--upload-pack', 3]],
    archive: [['', '--exec', 3]],
    grep: [['O', '--open-files-in-pager', 4, true]],
};

// Values of an option written -xVALUE, -x VALUE, bundled as -ix VALUE,
// --name=VALUE or --name VALUE.
function optionValues(args, [short, long, shortest, attachedOnly = false]) {
    const values = [];
    for (let i = 0; i < args.length; i += 1) {
        const arg = args[i];
        if (arg === '--') break;
        let value;
        if (arg.startsWith('--')) {
            const at = arg.indexOf('=');
            const name = at < 0 ? arg : arg.slice(0, at);
            if (name.length < shortest || !long.startsWith(name)) continue;
            value = at >= 0 ? arg.slice(at + 1) : attachedOnly ? undefined : args[(i += 1)];
        } else if (short && /^-[^-]/.test(arg) && arg.includes(short)) {
            value = arg.slice(arg.indexOf(short) + 1) || (attachedOnly ? undefined : args[(i += 1)]);
        } else continue;
        if (value !== undefined) values.push(value);
    }
    return values;
}

// The option that names a file or a directory Git writes to, where it is not the --output of
// every command that prints a diff.
const GIT_WRITE_OPTIONS = {
    __proto__: null,
    archive: ['o', '--output', 8],
    bugreport: ['o', '--output-directory', 3],
    'checkout-index': ['', '--prefix', 3],
    diagnose: ['o', '--output-directory', 3],
    'fast-export': ['', '--export-marks', 14],
    'format-patch': ['o', '--output-directory', 18],
    'read-tree': ['', '--index-output', 4],
};

// The paths Git writes to because the command line names them.
export function gitWrites(verb, args) {
    const paths = [['', '--output', 8], GIT_WRITE_OPTIONS[verb]].flatMap((option) => (option ? optionValues(args, option) : []));
    const operands = args.filter((arg) => !arg.startsWith('-'));
    if (verb === 'merge-file') paths.push(...operands);
    if (verb === 'bundle' && operands[0] === 'create') paths.push(...operands.slice(1, 2));
    // Outside a work tree, so also inside .git, a patch changes what lies below this directory.
    if (verb === 'apply') paths.push('.');
    return paths;
}

// Where the subcommand stands in the words after git, past Git's own options.
export function gitSubcommandAt(args) {
    let at = 0;
    while (args[at]?.startsWith('-')) {
        at += GIT_GLOBAL_VALUE_OPTIONS.has(args[at]) || ['-C', '-c', '--config-env', '--git-dir', '--work-tree'].includes(args[at]) ? 2 : 1;
    }
    return at;
}

// The shell text Git itself runs for this command line, or null: the options
// above, the rest of `submodule foreach` and `bisect run` (Git hands the first
// word to the shell and the others to it as arguments), what `git config`
// stores under a command-valued key, and the command of an ext:: URL.
export function gitRunPayload(verb, args) {
    const runs = URL_VERBS.has(verb)
        ? args.filter((arg) => arg.startsWith('ext::')).flatMap(extCommands)
        : [];
    for (const spec of GIT_RUN_OPTIONS[verb] ?? []) {
        for (const value of optionValues(args, spec)) runs.push(value);
    }
    if (verb === 'clone') {
        for (const value of optionValues(args, ['c', '--config', 3]).flatMap(configCommands)) runs.push(value);
    }
    if (verb === 'config') {
        const positionals = parseGitConfigArgs(args).positionals;
        const at = positionals.findIndex(commandConfigKey);
        if (at >= 0 && positionals[at + 1] !== undefined) runs.push(helperCommand(positionals[at + 1]));
    }
    let words = [];
    if (verb === 'bisect' && args[0] === 'run') words = args.slice(1);
    else if (verb === 'submodule') {
        const at = args.findIndex((arg) => !arg.startsWith('-'));
        if (args[at] === 'foreach') words = args.slice(at + 1);
        while (words[0]?.startsWith('-')) words = words.slice(1);
    }
    if (words.length) runs.push([words[0], ...words.slice(1).map(quoteShellWord)].join(' '));
    return runs.length ? runs.join('\n') : null;
}

// Config keys whose value Git runs as a command: pagers and editors, external
// diff, textconv and diff filters, ssh, proxy and askpass programs, filter,
// merge and credential helpers, signing programs, diff and merge tools,
// trailer commands, upload-pack and receive-pack, sendemail, browser and man
// commands, the IMAP tunnel and submodule update commands.
const COMMAND_CONFIG_KEYS = [
    /^core\.(?:pager|editor|sshcommand|askpass|gitproxy|fsmonitor|alternaterefscommand)$/,
    /^(?:sequence\.editor|diff\.external|interactive\.difffilter|imap\.tunnel|instaweb\.httpd)$/,
    /^(?:uploadpack\.packobjectshook|gpg\.ssh\.defaultkeycommand)$/,
    /^pager\..+$/,
    /^diff\..+\.(?:command|textconv)$/,
    /^(?:diff|merge)tool\..+\.(?:cmd|path)$/,
    /^merge\..+\.driver$/,
    /^filter\..+\.(?:clean|smudge|process)$/,
    /^credential(?:\..+)?\.helper$/,
    /^gpg(?:\..+)?\.program$/,
    /^trailer\..+\.(?:cmd|command)$/,
    /^remote\..+\.(?:uploadpack|receivepack)$/,
    /^sendemail\.(?:sendmail|to|cc|header)cmd$/,
    /^(?:browser|man)\..+\.(?:cmd|path)$/,
    /^submodule\..+\.update$/,
    /^tar\..+\.command$/,
];

function commandConfigKey(key) {
    const name = String(key).toLowerCase();
    return COMMAND_CONFIG_KEYS.some((pattern) => pattern.test(name));
}

// Verbs that take a remote URL, where ext:: names a command.
const URL_VERBS = new Set(['archive', 'clone', 'config', 'fetch', 'ls-remote', 'pull', 'push', 'remote', 'request-pull', 'submodule', 'subtree']);

// A helper value that starts with ! is a shell snippet (credential.helper,
// submodule.<name>.update); without it the rest is read the same way.
function helperCommand(value) {
    return String(value).replace(/^\s*!/, '');
}

// Whatever follows ext:: is a command Git runs to reach the remote.
function extCommands(text) {
    const at = String(text).indexOf('ext::');
    return at < 0 ? [] : [String(text).slice(at + 'ext::'.length)];
}

// The commands a key=value setting hands Git to run.
function configCommands(setting) {
    const text = String(setting);
    const at = text.indexOf('=');
    const value = at >= 0 && commandConfigKey(text.slice(0, at)) ? [helperCommand(text.slice(at + 1))] : [];
    return [...value, ...extCommands(text)];
}

// Variables whose value Git runs as a command, and config passed through the
// environment. <unset> and <declared> stand for values the line never shows.
const COMMAND_ENVIRONMENT = new Set([
    'EDITOR', 'GIT_ASKPASS', 'GIT_EDITOR', 'GIT_EXTERNAL_DIFF', 'GIT_PAGER', 'GIT_PROXY_COMMAND',
    'GIT_SEQUENCE_EDITOR', 'GIT_SSH', 'GIT_SSH_COMMAND', 'PAGER', 'SSH_ASKPASS', 'VISUAL',
]);

function environmentCommands(assignments) {
    return assignments.flatMap((assignment) => {
        const at = assignment.indexOf('=');
        const name = assignment.slice(0, at).toUpperCase();
        const value = assignment.slice(at + 1);
        if (/^<(?:unset|declared)>$/.test(value)) return [];
        if (COMMAND_ENVIRONMENT.has(name)) return [value];
        if (/^GIT_CONFIG_VALUE_\d+$/.test(name)) return value === '/dev/null' ? [] : [value, ...extCommands(value)];
        if (name === 'GIT_CONFIG_PARAMETERS') return shellWords(value).flatMap(configCommands);
        return [];
    });
}

function nestedShellStartupTargetUncertain(tokens) {
    const executable = shellExecutable(tokens[0]);
    if (['csh', 'elvish', 'fish', 'nu', 'tcsh'].includes(executable)) return true;
    return scanPosixShellOptions(tokens).startupUncertain;
}

function nestedShellArgumentCommitInvocation(tokens, payload, initialCwd) {
    if (!/(?:^|[^A-Za-z0-9_])eval(?:[^A-Za-z0-9_]|$)|\$(?:[@*]|[1-9][0-9]*)/.test(payload)) {
        return null;
    }
    const payloadIndex = tokens.indexOf(payload);
    if (payloadIndex < 0 || payloadIndex === tokens.length - 1) return null;
    return literalCommitDetails(tokens.slice(payloadIndex + 1).join(' '), initialCwd);
}

// Shell nesting, pipelines, background jobs, and command substitution change
// cwd/execution scope in ways a non-executing parser cannot prove. A commit in
// such a command is denied by the agent guard and can be retried as a direct
// Git command, while ordinary `a && b`/`a || b` chains remain supported.
function hasUncertainShellSyntax(command, {
    payload = false,
    safePipes = SAFE_PIPE_EXECUTABLES,
    controlFlow = true,
    programFilters = false,
    onlyCode = false,
} = {}) {
    const marks = quoting(command);
    for (let i = 0; i < command.length; i++) {
        const char = command[i];
        if (substitutesInQuotes(command, i, marks)) return true;
        if (marks[i]) continue;
        // `{`/`}` are ambiguous: brace expansion (`{a,b}`, `{owner}`, `x.{js,ts}`)
        // is argument-level and cannot hide a commit or feed code into a pipe
        // sink, while a brace group (`{ list; }`) is control flow and can. Brace
        // expansion touches the surrounding word (no separator before the `{`, no
        // space/`;` after it); a brace-group `{` stands as its own token. PowerShell
        // `{ }` script blocks are handled separately via the non-POSIX executor
        // path, so this POSIX distinction never loosens that.
        if (char === '{' || char === '}') {
            if (isBraceGroupToken(command, i)) return true;
            continue;
        }
        // && and || only chain commands; neither is a pipe or a background job.
        if ((char === '|' || char === '&') && command[i + 1] === char) {
            i += 1;
            continue;
        }
        if (payload && char === '>' && command[i + 1] !== '(') continue;
        if (payload && isNoclobber(command, i, marks)) continue;
        // What reads a here-string is asked where the words of its command are known.
        if (payload && command.startsWith('<<<', i)) {
            i += 2;
            continue;
        }
        if (payload && char === '&' && (command[i - 1] === '>' || command[i + 1] === '>')) continue;
        // What reads the file after a < is asked where the words of its command are known too.
        if (onlyCode && (char === '&' || (char === '<' && !/[(&<]/.test(command[i + 1] ?? '')))) continue;
        // The program a pipe feeds, cut at the next shell metacharacter (| head; ls
        // feeds head) and read from a short window, which a longer name is not.
        if (payload && char === '|') {
            // The sink's own words end where the next command starts: what that one quotes is not
            // theirs. A redirect among them is the shell's, so its & or | ends nothing and the
            // program never gets it.
            let own = i + 1;
            const ends = (at) => command[at] === ';' || command[at] === '\n'
                || (command[at] === '|' && !isNoclobber(command, at, marks))
                || (command[at] === '&' && !/[<>]/.test(command[at - 1] ?? '') && command[at + 1] !== '>');
            while (own < command.length && (marks[own] || !ends(own))) own += 1;
            const [first = '', ...after] = shellWords(withoutRedirections(command.slice(i + 1, own))).map(String);
            const sink = shellExecutable(first.split(')')[0]);
            if (safePipes.has(sink)
                || (programFilters && (PIPE_INTO_READ_LOOP.has(sink) || textFilterIsData(sink, after)))) continue;
        }
        if (char === '`' || char === '(' || char === ')' || char === '<' || char === '>') return true;
        if (char === '|' || char === '&') return true;
    }
    return controlFlow && hasShellControlWord(command);
}

// The .git directory as a path, or Git asked where it is.
const GIT_DIRECTORY = /(?:^|[^\w.-])\.git(?![\w.-])|--(?:absolute-)?git-(?:common-)?(?:dir|path)\b/i;
// A path a search is told to leave out: find -not -path './.git/*', grep --exclude-dir=.git.
const SKIPPED_PATHS = /\s(?:(?:-not|\\?!)\s+-i?(?:name|path|wholename)\s+\S+|--(?:exclude|ignore)(?:-dir)?(?:=|\s+)\S+|(?:-g|--i?glob)(?:=|\s*)['"]?!\S+)/g;

// Whether a command of the line opens with a word such as if, for or while.
function hasShellControlWord(command) {
    return shellUnits(command).some((unit) => SHELL_CONTROL_WORDS.has(shellWords(unit.text.trim())[0]));
}

// Whether a pipe feeds xargs a Git command: the words Git is run on come from a
// stream this scan does not see, and with no Git listing in front they stay unread.
function pipesIntoGitViaXargs(command) {
    const units = shellUnits(command);
    return units.some((unit, at) => {
        if (at === 0 || units[at - 1].operator !== '|') return false;
        const [program, ...words] = shellWords(unit.text.trim()).filter((word) => !isAssignment(word));
        if (shellExecutable(program ?? '') !== 'xargs') return false;
        const [run] = wrappedCommands('xargs', words);
        return Boolean(run) && isGitExecutable(run[0]);
    });
}

// A pipe into a loop or a group feeds the read in it: ls | while read f; do ...
// The commands in the loop are read one by one, and a dynamic word among them is
// refused on its own, so the pipe hides nothing.
const PIPE_INTO_READ_LOOP = new Set(['while', 'until', 'for', 'if', 'case', 'select', 'read', '!']);

// Whether a pipe into awk or sed only filters the text: the program is on the
// command line, where it is read, and it neither starts a program nor takes its
// code from a file. awk '{print $2}' and sed 's/a/b/' are everyday; awk
// '{system($0)}', sed 's/x/y/e' and awk -f - run what they are fed.
function textFilterIsData(program, words) {
    const text = words.join(' ');
    if (/(?:^|\s)(?:-f|--file)(?:[=\s]|$)/.test(text)) return false;
    if (program === 'xargs') return xargsRunsData(words);
    if (AWK_PROGRAMS.has(program)) {
        // The options that take code from a file, cut short or not. awk is gawk on many systems.
        const takesCode = (word) => {
            const [name] = word.split('=', 1);
            return name.startsWith('--')
                ? name.length > 2 && ['--file', '--include', '--load', '--exec'].some((option) => option.startsWith(name))
                : /^-[^Fv]*[filE]/.test(word);
        };
        if (words.some(takesCode) || /\b(?:system|getline|popen|ENVIRON)\b|@(?:include|load)\b/.test(text)) return false;
        // -F and -v give awk a separator or a value, which is text. Behind any other option the
        // program is not known by its place, and a bar in any word counts.
        let at = 0;
        while (/^(?:-[Fv]|--field-separator|--assign)$/.test(words[at]) || /^(?:-[Fv].|--(?:field-separator|assign)=)/.test(words[at])) {
            at += /^(?:-[Fv]|--field-separator|--assign)$/.test(words[at]) ? 2 : 1;
        }
        if (words[at] === '--') at += 1;
        const code = words[at];
        return code === undefined || code.startsWith('-') ? !/(?:^|[^|])\|(?!\|)/.test(text) : !awkPipes(code);
    }
    if (program === 'sed' || program === 'gsed') {
        const inspected = inspectSedInvocation(['sed', ...words]);
        return !inspected.sawFile && !inspected.sawInPlace && !inspected.sawExec && inspected.targets.length === 0;
    }
    return false;
}

// The words behind which awk expects a value, so that a / there opens a regex.
const AWK_VALUE_FOLLOWS = new Set(['case', 'do', 'else', 'exit', 'print', 'printf', 'return']);

// Whether an awk program holds a pipe of its own: a | that is no ||, outside a string, a regex
// and a comment. A / opens a regex where awk expects a value and divides behind one: a name, a
// number, a string, a regex, a ) or ] that closes one, ++ and --. The ) of an if, while or for
// closes none. Text that awks read differently, or that ends inside a string or a regex,
// counts as holding one.
function awkPipes(program) {
    // The token read last: a word, a character, or '""', '//' and '()' for a string, a regex and
    // the ) that ends a condition, which no word or character is.
    let last = '';
    let lastEnd = -1;
    const conditions = [];
    for (let at = 0; at < program.length; at += 1) {
        const char = program[at];
        // A blank of any awk: one that takes a form feed for a character does not run the program.
        if (/[ \t\r\v\f]/.test(char)) continue;
        if (char === '\\' && program[at + 1] === '\n') {
            at += 1;
            continue;
        }
        if (char === '#') {
            // A comment runs to the end of its line, a backslash there or not.
            at = program.indexOf('\n', at);
            if (at < 0) return false;
            last = '\n';
            continue;
        }
        if (char === '"') {
            let end = at + 1;
            while (end < program.length && program[end] !== '"' && program[end] !== '\n') end += program[end] === '\\' ? 2 : 1;
            if (program[end] !== '"') return true;
            at = end;
            last = '""';
            continue;
        }
        const value = last === '""' || last === '//' || last === ')' || last === ']' || last === '++' || last === '--' || last === '.'
            || (/^\w+$/.test(last) && !AWK_VALUE_FOLLOWS.has(last));
        if (char === '/' && !value) {
            // To the next / of the line. One inside a bracket expression ends the regex for some awks and not for others.
            let end = at + 1;
            let bracket = -1;
            for (; end < program.length && program[end] !== '/' && program[end] !== '\n'; end += 1) {
                if (program[end] === '\\') end += 1;
                else if (program[end] === '[' && bracket < 0) bracket = end + (program[end + 1] === '^' ? 1 : 0);
                else if (program[end] === ']' && end > bracket + 1 && !/[:.=]/.test(program[end - 1])) bracket = -1;
            }
            if (program[end] !== '/' || bracket >= 0) return true;
            at = end;
            last = '//';
            continue;
        }
        if (char === '|') {
            if (program[at + 1] !== '|') return true;
            at += 1;
            last = '||';
            continue;
        }
        if (char === '(') conditions.push(last === 'if' || last === 'while' || last === 'for');
        const joins = lastEnd === at - 1;
        if (char === ')') last = conditions.pop() ? '()' : ')';
        else if (/\w/.test(char) && joins && /^\w+$/.test(last)) last += char;
        else if ((char === '+' || char === '-') && joins && last === char) last += char;
        else last = char;
        lastEnd = at;
    }
    return false;
}

// Programs xargs can run on the words it is fed with nothing to fear: they read,
// print or measure the names they get and write no file. sort -o, uniq IN OUT and
// xxd -r IN OUT do, and a Git log or show takes --output=FILE, so none of those is
// here: the words come from a stream this scan does not see.
const XARGS_DATA_PROGRAMS = new Set([
    'basename', 'cat', 'dirname', 'echo', 'egrep', 'fgrep', 'grep', 'head', 'ls', 'readlink',
    'realpath', 'rg', 'stat', 'tail', 'wc',
]);

// Whether xargs with these words runs a command that cannot do harm to the hooks or the
// policy with any words appended: one of the programs above, or Git deleting
// branches, tags or stashes, as in git branch --merged | xargs git branch -d. A
// delete is a ref move the final guard sees, and these verbs have no option that
// writes a file or runs a command. xargs alone runs echo.
function xargsRunsData(words) {
    const clean = [];
    for (const word of words) {
        const head = word.split(/[;&|)]/)[0];
        if (head) clean.push(head);
        if (head !== word) break;
    }
    const [command] = wrappedCommands('xargs', clean);
    if (!command) return true;
    const program = shellExecutable(command[0]);
    if (XARGS_DATA_PROGRAMS.has(program)) return true;
    if (!isGitExecutable(command[0])) return false;
    const [verb, ...args] = command.slice(1);
    if (args.some((word) => /[$`]/.test(word))) return false;
    const flags = args.filter((word) => word.startsWith('-'));
    if (verb === 'branch') {
        return flags.some((flag) => ['-d', '-D', '--delete'].includes(flag))
            && flags.every((flag) => ['-d', '-D', '--delete', '-f', '--force', '-q', '--quiet', '-r', '--remotes'].includes(flag));
    }
    if (verb === 'tag') return flags.length === 1 && ['-d', '--delete'].includes(flags[0]);
    return verb === 'stash' && args[0] === 'drop' && flags.every((flag) => ['-q', '--quiet'].includes(flag));
}

// BRACE_GROUP_LEAD chars may appear immediately before a brace-group token.
// `:` is included so `cmd: { ... }` is handled, though it is not POSIX shell.
const BRACE_GROUP_LEAD = new Set(['', ' ', '\t', '\n', ';', '&', '|', '(', ')']);
// BRACE_GROUP_OPEN_TRAIL chars may follow a `{` that opens a brace group: the
// reserved word `{` must be followed by whitespace, `;`, or end of string.
const BRACE_GROUP_OPEN_TRAIL = new Set([' ', '\t', '\n', ';', '']);
// BRACE_GROUP_CLOSE_LEAD chars precede a `}` that closes a brace group: the
// closer must follow `;` or whitespace (the end of the group body).
const BRACE_GROUP_CLOSE_LEAD = new Set([' ', '\t', '\n', ';', '']);

// isBraceGroupToken reports whether `{`/`}` at position i in command is a
// POSIX brace-group token (reserved-word `{` or its closer `}`) rather than a
// brace-expansion character. Brace expansion `{a,b}` / `{owner}` / `x.{js,ts}`
// is argument-level and cannot feed code into a pipe sink or run a subcommand,
// so it must not make a command "opaque". A brace group `{ list; }` is
// control flow and can, so it stays opaque. PowerShell script blocks are
// handled by the non-POSIX executor path, not here.
function isBraceGroupToken(command, i) {
    const char = command[i];
    const prev = command[i - 1] ?? '';
    const next = command[i + 1] ?? '';
    if (char === '{') {
        if (!BRACE_GROUP_LEAD.has(prev)) return false;
        if (!BRACE_GROUP_OPEN_TRAIL.has(next)) return false;
        return true;
    }
    // `}` closer: must follow `;` or whitespace.
    return BRACE_GROUP_CLOSE_LEAD.has(prev);
}

// hasUnquotedPipe reports whether command contains a pipe `|` that is not
// `||`, outside of any quote. Used to decide whether the opaque-pipeline deny
// message should mention a pipe at all — the original message always named
// `| bash` even for commands with no pipe.
export function hasUnquotedPipe(command) {
    const marks = quoting(command);
    for (let i = 0; i < command.length; i += 1) {
        if (marks[i] || command[i] !== '|' || isNoclobber(command, i, marks)) continue;
        if (command[i + 1] !== '|') return true;
        i += 1;
    }
    return false;
}

export function shellUnits(s, { escape = true } = {}) {
    const out = [];
    const marks = quoting(s, escape);
    let from = 0;
    const push = (end, operator) => {
        const text = s.slice(from, end);
        if (text.trim()) out.push({ text, operator, start: from });
    };
    for (let i = 0; i < s.length; i++) {
        const c = s[i];
        if (marks[i] || (c !== ';' && c !== '\n' && c !== '|' && c !== '&')) continue;
        if (c === '&' && (s[i - 1] === '>' || s[i - 1] === '<' || s[i + 1] === '>')) continue;
        if (escape && isNoclobber(s, i, marks)) continue;
        const operator = (c === '|' || c === '&') && s[i + 1] === c ? c + c : c;
        push(i, operator);
        i += operator.length - 1;
        from = i + 1;
    }
    push(s.length, null);
    return out;
}

// SAFE_PIPE_EXECUTABLES are commands permitted in a "benign read-only pipeline":
// they take only data arguments, never run a sub-command, never execute code,
// never write files, and cannot bypass Git hooks. Anything not listed is treated
// as potentially able to hide or feed a commit (fail-closed). Deliberately
// excluded: shells and interpreters, awk/sed/ed/vim, sqlite3/psql/dc/bc/octave
// and other stdin-as-program readers, tee (writes files), env/xargs/find
// (run sub-commands), and curl/wget (fetch arbitrary content to a pipe). Git is
// handled separately: a read-only Git subcommand is an allowed pipe SOURCE (see
// GIT_READONLY_PIPE_SUBCOMMANDS), but Git is never a safe pipe SINK, because a
// mutating subcommand (apply, am, hash-object --stdin, fast-import) reads its
// program or patch from stdin.
const SAFE_PIPE_EXECUTABLES = new Set([
    'cat', 'tac', 'head', 'tail', 'tr', 'cut', 'paste', 'fold', 'fmt', 'expand',
    'unexpand', 'rev', 'nl', 'pr', 'column', 'sort', 'uniq', 'comm', 'tsort',
    'shuf', 'wc', 'grep', 'egrep', 'fgrep', 'rg', 'ag', 'ack', 'xxd', 'od',
    'hexdump', 'base64', 'base32', 'md5sum', 'sha1sum', 'sha224sum', 'sha256sum',
    'sha384sum', 'sha512sum', 'cksum', 'b2sum', 'sum', 'file', 'ls', 'exa', 'eza',
    'lsd', 'tree', 'du', 'df', 'stat', 'date', 'whoami', 'id', 'uname',
    'hostname', 'uptime', 'printenv', 'pwd', 'basename', 'dirname', 'realpath',
    'seq', 'yes', 'echo', 'printf', 'test', 'true', 'false', 'jq', 'yq', 'bat',
    'gh', '[', 'less', 'more',
]);

// The pipe sinks above, and tee and read, which keep what they are fed and run nothing: a
// line that pipes into one hides no command.
const PIPE_SINKS_THAT_ONLY_STORE = new Set([...SAFE_PIPE_EXECUTABLES, 'read', 'tee']);

// SAFE_BUILD_PIPE_EXECUTABLES are build, test, lint and language-toolchain
// commands permitted as a benign pipe SOURCE. They take data/flag arguments,
// report to stdout/stderr, and cannot bypass Git hooks or hide a `git commit`
// invocation from the parser — `npm test | tail`, `cargo build 2>&1 | grep`,
// `jest | head`, `eslint . | head` are how a developer runs a project every
// day. A package script could in principle shell out to git, but that is a
// prefix/indirection risk handled by the same guard that covers `a && b`, not a
// pipe that feeds code into a sink, so it does not make the pipeline opaque.
// Deliberately excluded: shells and interpreters reachable with a program on
// stdin (sh, bash, zsh, python -c, node -e, perl), and anything that runs an
// arbitrary sub-command (xargs, find -exec, env, make with a generated recipe
// is kept because its recipe is repository content, not pipe input).
const SAFE_BUILD_PIPE_EXECUTABLES = new Set([
    // package managers & task runners
    'npm', 'npx', 'yarn', 'pnpm', 'pnpx', 'bun', 'bunx', 'deno', 'cargo',
    'rustc', 'go', 'make', 'cmake', 'ninja', 'bazel', 'buck', 'pants', 'mill',
    'sbt', 'mvn', 'mvnw', 'gradle', 'gradlew', 'rake', 'bundle', 'gem',
    'pip', 'pip3', 'pipx', 'poetry', 'pdm', 'uv', 'rye', 'conda', 'mamba',
    // test runners / formatters / linters / type-checkers
    'jest', 'vitest', 'mocha', 'karma', 'ava', 'tape', 'tap', 'pytest',
    'py.test', 'tox', 'nox', 'go-test', 'rspec', 'minitest', 'test', 'ctest',
    'xcodebuild', 'swift', 'swiftc', 'dotnet', 'msbuild', 'tsc', 'tsdx',
    'eslint', 'biome', 'biome-check', 'standard', 'ts-standard', 'prettier',
    'stylelint', 'ruff', 'flake8', 'pylint', 'mypy', 'black', 'isort', 'rubocop',
    'golangci-lint', 'staticcheck', 'revive', 'clippy', 'shellcheck',
    'hadolint', 'actionlint', 'markdownlint', 'remark', 'knip',
    // language runtimes used as direct tools (safeBuildPipeSource leaves out inline code)
    'node', 'python', 'python3', 'ruby', 'php', 'java', 'javac',
]);

// GIT_READONLY_PIPE_SUBCOMMANDS are Git subcommands safe as the SOURCE of a
// benign pipeline: they only report (stdout), do not move refs or mutate the
// index/worktree, do not read a program or patch from stdin, and cannot bypass
// hooks. `git log | head`, `git status | grep`, `git diff | cat` are how a
// developer reads a repository every day, and treating them as opaque commit
// hiding blocked the normal workflow. Anything that can write, move a ref, or
// consume stdin as input (add, commit, apply, am, hash-object, reset, checkout,
// push, fetch, merge, rebase, cherry-pick, read-tree, update-index, update-ref,
// clean, init, clone, bundle, archive, ...) is excluded and stays fail-closed.
// Dual-mode subcommands (branch, tag, remote, config, stash, notes) are kept:
// piped use is almost always the read form, their listing forms cannot hide or
// feed a commit, and a real ref/index mutation is still caught by the managed
// reference-transaction and pre-commit hooks at commit time.
const GIT_READONLY_PIPE_SUBCOMMANDS = new Set([
    'annotate', 'blame', 'branch', 'cat-file', 'check-attr', 'check-ignore',
    'check-mailmap', 'check-ref-format', 'cherry', 'config', 'count-objects',
    'describe', 'diff', 'diff-files', 'diff-index', 'diff-tree', 'for-each-ref',
    'fsck', 'grep', 'help', 'log', 'ls-files', 'ls-remote', 'ls-tree', 'merge-base',
    'name-rev', 'notes', 'reflog', 'remote', 'rev-list', 'rev-parse', 'shortlog',
    'show', 'show-branch', 'show-ref', 'stash', 'status', 'var',
    'verify-commit', 'verify-pack', 'verify-tag', 'version', 'whatchanged',
]);

const PLAIN_PAGERS = new Set(['', ':', 'cat', 'less', 'more', 'true']);

function plainPager(value) {
    const trimmed = String(value ?? '').trim();
    if (!trimmed) return true;
    const [program, ...flags] = trimmed.split(/\s+/);
    return PLAIN_PAGERS.has(program) && flags.every((flag) => /^-{1,2}[A-Za-z][A-Za-z0-9-]*$/.test(flag));
}

function unsafeGitPipeConfig(setting, fromEnv = false) {
    const text = String(setting ?? '');
    const eq = text.indexOf('=');
    const key = eq >= 0 ? text.slice(0, eq) : text;
    if (hookAffectingConfig(text) || unseenConfigKey(text) || extCommands(text).length > 0) return true;
    if (commandConfigKey(key)) {
        if (fromEnv) return true;
        if (/^(?:core\.pager|pager\..+)$/i.test(key) && eq >= 0 && plainPager(text.slice(eq + 1))) return false;
        return true;
    }
    return false;
}

// Whether the code of another shell names Git, aimhooman or iex, which runs text, in more than a
// Git command that only reads.
function runsUnreadGit(text) {
    const names = /\bgit\b|aimhooman|\b(?:iex|invoke-expression)\b/i;
    return shellUnits(text, { escape: false }).some((unit) => {
        const plain = unit.text.replace(/["'`^]/g, '').trim();
        return names.test(plain) && (gitPipeSourceSubcommand(plain) === null || names.test(plain.replace(/^git\s/i, '')));
    });
}

// gitPipeSourceSubcommand returns the Git subcommand of a pipe segment that is a
// read-only Git source (e.g. `git -C repo log --oneline`), or null when the
// segment is not a Git command or the subcommand is not read-only. It reuses the
// same global-option skipping the verb parser does, so `-C path`, `-c k=v`,
// `--git-dir`, `--work-tree`, `--namespace` and `--no-pager`/`-p` style flags do
// not hide a mutating subcommand or a command-executing setting.
function gitPipeSourceSubcommand(segment) {
    const words = shellWords(segment.trim());
    const assignments = [];
    let i = 0;
    while (i < words.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(words[i])) {
        assignments.push(words[i]);
        i += 1;
    }
    if (assignmentRiskNames(assignments).length > 0) return null;
    for (const assignment of assignments) {
        const eq = assignment.indexOf('=');
        const key = assignment.slice(0, eq).toUpperCase();
        const value = assignment.slice(eq + 1);
        if (COMMAND_ENVIRONMENT.has(key)) {
            if ((key === 'GIT_PAGER' || key === 'PAGER') && plainPager(value)) continue;
            return null;
        }
    }
    if (i >= words.length || !isGitExecutable(words[i])) return null;
    i += 1;
    while (i < words.length && words[i].startsWith('-') && words[i] !== '--') {
        const option = words[i];
        if (option === '-c' && words[i + 1]) {
            if (unsafeGitPipeConfig(words[i + 1])) return null;
            i += 2;
        } else if (option.startsWith('-c') && option.length > 2) {
            if (unsafeGitPipeConfig(option.slice(2))) return null;
            i += 1;
        } else if (option === '--config-env' && words[i + 1]) {
            if (unsafeGitPipeConfig(words[i + 1], true)) return null;
            i += 2;
        } else if (option.startsWith('--config-env=')) {
            if (unsafeGitPipeConfig(option.slice('--config-env='.length), true)) return null;
            i += 1;
        } else if (['-C', '--git-dir', '--work-tree'].includes(option) && words[i + 1]) {
            i += 2;
        } else if (
            option.startsWith('-C')
            || option.startsWith('--git-dir=')
            || option.startsWith('--work-tree=')
        ) {
            i += 1;
        } else if (option.startsWith('--exec-path=')) {
            return null;
        } else if (GIT_GLOBAL_VALUE_OPTIONS.has(option) && words[i + 1]) {
            i += 2;
        } else if (GIT_GLOBAL_OPTIONS.has(option.split('=', 1)[0])) {
            i += 1;
        } else {
            return null;
        }
    }
    if (i < words.length && words[i] === '--') i += 1;
    const subcommand = words[i];
    if (!subcommand) return null;
    const subArgs = words.slice(i + 1);
    if (gitRunPayload(subcommand, subArgs) !== null) return null;
    if (subcommand === 'config') return gitConfigMayMutate(subArgs) ? null : subcommand;
    if (['branch', 'remote', 'stash', 'notes', 'tag', 'worktree'].includes(subcommand)) {
        return gitReadOnlyRefCommand(subcommand, subArgs) ? subcommand : null;
    }
    return GIT_READONLY_PIPE_SUBCOMMANDS.has(subcommand) ? subcommand : null;
}

// containsOpaquePipeLexeme is a quote-aware scan for shell constructs that can
// hide or feed a commit or subcommand: command substitution, subshells, brace
// expansion/groups and script-feed redirects. A separator (;, a newline, && or ||)
// is not one: splitLogicalUnits cuts the line there and each unit is judged. Output
// redirects (>, >>) and fd-dups such as 2>&1 are intentionally NOT opaque: they
// cannot feed code into a pipe sink. A bare & (background) is opaque unless it
// is part of an fd-dup (>& / <&) or &&.
function containsOpaquePipeLexeme(command) {
    const marks = quoting(command);
    for (let i = 0; i < command.length; i += 1) {
        const char = command[i];
        const prev = command[i - 1];
        const next = command[i + 1];
        if (substitutesInQuotes(command, i, marks)) return true;
        if (marks[i]) continue;
        // Brace expansion (`{a,b}`, `{owner}`) is not opaque: it only expands to
        // arguments for the same command and cannot feed code into a pipe sink.
        // Brace groups (`{ list; }`) are opaque. See isBraceGroupToken.
        if (char === '{' || char === '}') {
            if (isBraceGroupToken(command, i)) return true;
            continue;
        }
        if (char === '`' || char === '(' || char === ')') return true;
        if (char === '$' && (next === '(' || next === '{')) return true;
        if (command.startsWith('<<<', i)) {
            i += 2;
            continue;
        }
        if (char === '<') return true;
        if (char === '&' && next !== '&' && prev !== '&' && prev !== '>' && prev !== '<') return true;
    }
    return false;
}

// splitPipeSegments splits a command on an unquoted pipe (|) that is not part
// of ||. Unlike shellUnits it does not break on &, so 2>&1 stays within a
// segment.
function splitPipeSegments(command) {
    const segments = [];
    const marks = quoting(command);
    let from = 0;
    for (let i = 0; i < command.length; i += 1) {
        if (marks[i] || command[i] !== '|' || command[i + 1] === '|' || isNoclobber(command, i, marks)) continue;
        segments.push(command.slice(from, i));
        from = i + 1;
    }
    segments.push(command.slice(from));
    return segments;
}

// pipelineSegmentWords returns the tokens of a pipe segment starting from the
// command name (skipping leading benign environment assignments), [] when only
// benign assignments are present, or null when a risky runtime/Git assignment
// prefixes the segment.
function pipelineSegmentWords(segment) {
    const words = shellWords(segment.trim());
    const assignments = [];
    while (words.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(words[0])) assignments.push(words.shift());
    if (assignmentRiskNames(assignments).length > 0) return null;
    return withHereStrings(words, segment);
}

// The words of a command with the text its here-strings hand it, where the command line
// would hold that text: bash <<< 'ls' is bash -c ls. As they are when the text is data, and
// null when nothing tells what reads it.
export function withHereStrings(words, source) {
    const { texts } = takeHereStrings(source);
    return texts.length && words.length && !takesInputAsData(words) ? wordsWithInput(words, texts.join('\n')) : words;
}

// A build tool or a language runtime is a benign pipe source when it runs a
// project command or a script file, never when its command line carries code
// (python -c, uv run python -c, npx sh -c).
function safeBuildPipeSource(words, executable) {
    return SAFE_BUILD_PIPE_EXECUTABLES.has(executable)
        && !words.some((word) => WRAPPED_SHELLS.has(shellExecutable(word)))
        && !optionCode(words);
}

// splitLogicalUnits splits a command line on unquoted command separators that
// do not move data into a pipe sink: &&, ||, and ;. A pipeline between two
// separators stays one unit (its internal | is handled by splitPipeSegments).
function splitLogicalUnits(command) {
    const units = [];
    const marks = quoting(command);
    let from = 0;
    for (let i = 0; i < command.length; i += 1) {
        const char = command[i];
        const list = (char === '&' || char === '|') && command[i + 1] === char;
        if (marks[i] || !(list || char === ';' || char === '\n')) continue;
        units.push(command.slice(from, i));
        if (list) i += 1;
        from = i + 1;
    }
    units.push(command.slice(from));
    return units;
}

// benignReadOnlyUnit reports whether a single shell unit (no &&/||/;) is a
// read-only pipeline or a single read-only command. It is the same fail-closed
// contract as benignReadOnlyPipeline, applied to one piece of a compound line:
// the unit cannot hide or feed a commit when every pipe segment is a known safe
// filter, a read-only Git source, or a build/test toolchain command as source.
function benignReadOnlyUnit(unit) {
    const text = unit.trim();
    if (!text) return true; // an empty piece (e.g. trailing ;) is harmless
    if (containsOpaquePipeLexeme(text)) return false;
    const segments = splitPipeSegments(text);
    if (segments.length < 2) {
        // A single command (no pipe). Benign when it is a known safe command, a
        // build/test toolchain command, a read-only Git command, or a directory
        // change.
        const words = pipelineSegmentWords(text);
        if (!words) return false;
        if (!words.length) return true;
        const executable = shellExecutable(words[0]);
        if (SAFE_PIPE_EXECUTABLES.has(executable)) return true;
        if (safeBuildPipeSource(words, executable)) return true;
        if (executable === 'cd' || executable === 'pushd' || executable === 'popd') return true;
        return gitPipeSourceSubcommand(text) !== null;
    }
    return segments.every((segment, index) => {
        const words = pipelineSegmentWords(segment);
        if (!words) return false;
        const executable = words.length ? shellExecutable(words[0]) : null;
        if (executable !== null && SAFE_PIPE_EXECUTABLES.has(executable)) return true;
        if (index === 0) {
            // Source-only segments: a read-only Git command, or a build/test
            // toolchain command. Build tools and interpreters must never be a
            // later (sink) segment, where stdin could feed a program or patch.
            if (safeBuildPipeSource(words, executable)) return true;
            if (gitPipeSourceSubcommand(segment) !== null) return true;
        }
        return false;
    });
}

// benignReadOnlyPipeline reports whether a command line is composed entirely of
// read-only units (joined by &&, ||, or ;) where every piece is a known
// non-code-executing, non-mutating command or a read-only Git source, with no
// opaque shell syntax. Such a line cannot hide or feed a commit, so it is not a
// "potential commit" for the unmodelled-prefix guard. This is how a developer
// reads a repository every day: `cd repo && git log | head`, `git status | grep`,
// `git diff | cat`. Fail-closed: any opaque lexeme, unlisted executable, missing
// executable, mutating Git subcommand, or a non-read-only command returns false.
// A read-only Git command may appear only as the source (first segment) of a
// pipeline, never as a later sink where stdin could drive a mutation.
function benignReadOnlyPipeline(command) {
    if (!command.includes('|') && !/[;&\n]/.test(command)) return false;
    if (containsOpaquePipeLexeme(command)) return false;
    const units = splitLogicalUnits(command);
    return units.every(benignReadOnlyUnit);
}

function pipedShellCommitInvocations(source, initialCwd) {
    const units = shellUnits(source);
    const commits = [];
    const dirState = {
        cwd: initialCwd,
        directoryStack: [],
        targetUncertain: false,
        pathDialectUncertain: false,
    };
    let subshellDepth = 0;
    let previousOperator = null;
    const persistentEnvironmentRisk = new Set();
    const uncertainSyntax = hasUncertainShellSyntax(source);
    const commands = units.map((unit) => {
        const precedingOperator = previousOperator;
        previousOperator = unit.operator;
        const subshellState = shellSubshellState(unit.text);
        const unitInSubshell = subshellDepth > 0 || subshellState.opens > 0;
        const directoryExecutionUncertain = unitInSubshell
            || uncertainSyntax
            || precedingOperator === '&&'
            || precedingOperator === '||';
        subshellDepth = Math.max(0, subshellDepth + subshellState.delta);
        const words = shellWords(unit.text.trim());
        updatePersistentEnvironment(words, persistentEnvironmentRisk);
        const parsedCommand = unwrapCommand(words, dirState.cwd);
        const environmentRisk = unique([
            ...persistentEnvironmentRisk,
            ...assignmentRiskNames(parsedCommand.assignments),
        ]);
        const commandCwd = parsedCommand.cwd;
        const commandTargetUncertain = dirState.targetUncertain || parsedCommand.targetUncertain;
        const commandPathDialectUncertain = dirState.pathDialectUncertain
            || parsedCommand.pathDialectUncertain;
        const tokens = parsedCommand.tokens;
        if (!applyDirectoryChange(
            dirState,
            tokens,
            parsedCommand,
            unit.operator,
            directoryExecutionUncertain,
            unitInSubshell,
            unit.text,
        ) && CURRENT_SHELL_MUTATORS.has(shellExecutable(tokens[0]))) {
            dirState.targetUncertain = true;
        }
        return {
            ...parsedCommand,
            cwd: commandCwd,
            environmentRisk,
            targetEnvironmentRisk: hasCrossTargetEnvironmentRisk(
                environmentRisk,
                parsedCommand.tokens[0],
            ),
            targetUncertain: commandTargetUncertain,
            pathDialectUncertain: commandPathDialectUncertain,
        };
    });
    for (let start = 0; start < units.length;) {
        let end = start;
        while (units[end]?.operator === '|') end += 1;
        if (end > start && pipelineCommandConsumesCode(commands[end]?.tokens)) {
            const pipelineEnvironmentRisk = unique(commands
                .slice(start, end + 1)
                .flatMap((entry) => entry.environmentRisk));
            const pipelineTargetEnvironmentRisk = commands
                .slice(start, end + 1)
                .some((entry) => entry.targetEnvironmentRisk);
            for (let index = start; index < end; index++) {
                const payload = literalProducerPayload(commands[index].tokens);
                if (payload === null) continue;
                const details = literalCommitDetails(payload, commands[index].cwd);
                if (details) {
                    details.targetUncertain ||= commands[index].targetUncertain
                        || pipelineEnvironmentRisk.length > 0;
                    details.pathDialectUncertain ||= commands[index].pathDialectUncertain;
                    details.environmentRisk = pipelineEnvironmentRisk;
                    details.targetEnvironmentRisk = pipelineTargetEnvironmentRisk;
                    commits.push(details);
                }
            }
        }
        start = end + 1;
    }
    return commits;
}

// The commits in functions that are called after their body: the call may run them elsewhere.
function calledFunctionCommits(command, initialCwd) {
    const commits = [];
    // Where each name last starts a command, found in one pass, so a function
    // is known to be called after its body without rescanning the rest.
    const lastCall = new Map();
    for (const call of command.matchAll(/(?:^|[;&\n}])[^\S\n]*([A-Za-z_][A-Za-z0-9_]*)(?=\s|[;&)]|$)/g)) {
        lastCall.set(call[1], call.index + call[0].length - call[1].length);
    }
    let targetChange;
    let marks;
    const definition = new RegExp(SHELL_FUNCTION, 'g');
    for (let match; (match = definition.exec(command));) {
        // One in the text of a quote or a heredoc is a function of another script.
        if ((marks ??= quoting(command))[definition.lastIndex - 1]) continue;
        // The body ends at the first }. With none left, no later body can end.
        const close = command.indexOf('}', definition.lastIndex);
        if (close < 0) break;
        const body = command.slice(definition.lastIndex, close);
        definition.lastIndex = close + 1;
        if ((lastCall.get(match[1] ?? match[2]) ?? -1) < close) continue;
        const parsed = parseGit(body, initialCwd);
        for (const candidate of parsed.commands.filter((entry) => entry.verb === 'commit')) {
            targetChange ??= commandMayChangeShellTarget(command);
            commits.push({
                cwd: candidate.cwd,
                bypassHooks: candidate.bypassHooks || false,
                environmentRisk: candidate.environmentRisk || [],
                targetEnvironmentRisk: candidate.targetEnvironmentRisk || false,
                explicitTargetOption: candidate.explicitTargetOption || false,
                targetUncertain: candidate.targetUncertain || targetChange,
                pathDialectUncertain: candidate.pathDialectUncertain || false,
            });
        }
    }
    return commits;
}

// Whether the patterns occur in this order in text. Each search starts where
// the last one ended; one regex with [^;&\n]* between them was cubic.
function inOrder(text, patterns) {
    let rest = text;
    for (const pattern of patterns) {
        const found = pattern.exec(rest);
        if (!found) return false;
        rest = rest.slice(found.index + found[0].length);
    }
    return true;
}

function commandMayChangeShellTarget(command) {
    return /(?:^|[;&\n{}])[^\S\n]*(?:(?:builtin|command)\s+)?(?:(?:alias|autoload|cd|enable|eval|hash|popd|pushd|rehash|setopt|source|unalias|unfunction)\b|\.(?=\s|$))/m
        .test(String(command || ''));
}

function shellSubshellState(value) {
    const text = String(value || '');
    const marks = quoting(text);
    let depth = 0;
    let braces = 0;
    let opens = 0;
    for (let i = 0; i < text.length; i += 1) {
        if (marks[i]) continue;
        if (text[i] === '(') {
            depth += 1;
            opens += 1;
        } else if (text[i] === ')') {
            depth -= 1;
        } else if ((text[i] === '{' || text[i] === '}') && isBraceGroupToken(text, i)) {
            braces += text[i] === '{' ? 1 : -1;
        }
    }
    return { delta: depth, opens, braces };
}

function literalProducerPayload(tokens) {
    const executable = shellExecutable(tokens[0]);
    if (executable !== 'echo' && executable !== 'printf') return null;
    return tokens.slice(1).join(' ');
}

function shellReadsStandardInput(tokens) {
    const executable = shellExecutable(tokens[0]);
    if (!WRAPPED_SHELLS.has(executable)) return false;
    const scanned = scanPosixShellOptions(tokens);
    return !scanned.sawDashC && (scanned.sawDashS || scanned.operand === null);
}

function pipelineCommandConsumesCode(tokens) {
    // A trailing | has no command after it; the shell refuses the whole line.
    if (!tokens?.length) return false;
    if (shellReadsStandardInput(tokens)) return true;
    const nested = nestedShellPayload(tokens);
    if (nested === null) return false;
    const units = shellUnits(nested);
    if (units.length === 1) return shellReadsStandardInput(shellWords(units[0].text.trim()));
    const last = shellWords(units.at(-1).text.trim());
    if (!shellReadsStandardInput(last)) return false;
    const first = shellExecutable(shellWords(units[0].text.trim())[0]);
    return STDIN_RELAYS.has(first);
}

const STDIN_RELAYS = new Set(['awk', 'cat', 'grep', 'head', 'sed', 'tail', 'tee', 'tr']);

// The name of the program a command word runs. A backslash left in it separates directories, on
// whichever system the line is read.
export function shellExecutable(value) {
    return basename(String(value || '').replace(/^[({]+/, '').replace(/(?<![)}])[)}]+$/, '').replaceAll('\\', '/'))
        .toLowerCase()
        .replace(/\.exe$/, '');
}

// Tilde-user and directory-stack forms need shell state that Node cannot infer.
// Git Bash also maps /tmp and /c/... through its MSYS mount table and expands
// all tilde targets from shell state that may differ from Node. Reject those
// guarded targets rather than inspect the wrong repository and policy.
export function shellPathIsAmbiguous(path, platform = process.platform) {
    const value = String(path || '');
    // Quote provenance is intentionally not retained by the tokenizer. A
    // leading tilde may therefore be shell-expanded or literal, and resolving
    // it here would risk choosing the wrong repository on every platform.
    if (value.startsWith('~')) return true;
    // POSIX leaves exactly two leading slashes implementation-defined, while
    // node:path normalizes them to one on POSIX hosts.
    if (platform !== 'win32' && /^\/\/(?:[^/]|$)/.test(value)) return true;
    if (platform !== 'win32') return false;
    // `C:repo` is drive-relative, not absolute. Its meaning depends on the
    // process's hidden per-drive cwd, which may differ between Node and MSYS.
    if (/^[A-Za-z]:(?![\\/])/.test(value)) return true;
    // A valid UNC target needs both server and share components. Incomplete
    // forms can be normalized differently by Node, MSYS, and native Git.
    const uncValue = value.replace(/\\/g, '/');
    if (/^\/\//.test(uncValue) && !/^\/\/[^/]+\/[^/]+(?:\/|$)/.test(uncValue)) return true;
    return /^(?:\/(?!\/)|\/{3,})/.test(value);
}

function shellPathHasExpansion(path) {
    return /[$`*?\[\]{}]/.test(String(path || ''));
}

function cdpathMayRedirect(path) {
    const value = String(path || '');
    return Boolean(process.env.CDPATH)
        && value.length > 0
        && !isAbsolute(value)
        && !/^\.\.?(?:[\\/]|$)/.test(value)
        && !value.startsWith('~');
}

function resolveShellPath(cwd, path) {
    if (!path || path === '~') return homedir();
    if (path.startsWith('~/')) return resolve(homedir(), path.slice(2));
    return resolve(cwd, path);
}

function unwrapCommand(input, initialCwd) {
    if (prefixChainTooLong(input)) {
        return {
            tokens: [],
            assignments: [],
            cwd: initialCwd,
            uncertain: true,
            pathDialectUncertain: false,
            targetUncertain: true,
            explicitTargetOption: false,
            inProgram: false,
        };
    }
    const toks = [...input];
    const assignments = [];
    let cwd = initialCwd;
    let uncertain = false;
    let pathDialectUncertain = false;
    let targetUncertain = false;
    let explicitTargetOption = false;
    // Whether a program, not the shell, runs the command: a cd in it leaves the shell where it is.
    let inProgram = false;
    const stripAssignments = () => {
        while (isAssignment(toks[0])) assignments.push(toks.shift());
    };
    const stripPrecommands = () => {
        for (; ;) {
            if (toks[0] === '-' || toks[0] === 'nocorrect' || toks[0] === 'noglob') {
                toks.shift();
            } else if (toks[0] === 'coproc') {
                toks.shift();
                targetUncertain = true;
            } else if (toks[0] === 'builtin') {
                toks.shift();
                if (toks[0] === '--') toks.shift();
            } else if (toks[0] === 'repeat' && toks.length > 1) {
                toks.splice(0, 2);
                targetUncertain = true;
            } else {
                break;
            }
            uncertain = true;
            stripAssignments();
        }
    };
    stripAssignments();
    stripPrecommands();
    while (toks[0] === 'command' || shellExecutable(toks[0]) === 'env' || toks[0] === 'exec') {
        const wrapperToken = toks.shift();
        const wrapper = shellExecutable(wrapperToken);
        // For zsh command cd is the program of that name too.
        inProgram = true;
        if (wrapper === 'env' && wrapperToken !== 'env') {
            // Pathed/env.exe wrappers are executable indirection, not a shell
            // builtin identity the parser can authenticate.
            uncertain = true;
            targetUncertain = true;
        }
        if (wrapper === 'command') {
            while (toks[0]?.startsWith('-')) {
                if (toks[0] === '--') {
                    toks.shift();
                    break;
                }
                if (toks[0] === '-v' || toks[0] === '-V') {
                    toks.length = 0;
                    break;
                }
                uncertain = true;
                toks.shift();
            }
        } else if (wrapper === 'exec') {
            if (toks[0] === '--') toks.shift();
            while (toks[0]?.startsWith('-')) {
                uncertain = true;
                if (toks[0] === '--') {
                    toks.shift();
                    break;
                }
                if ((toks[0] === '-a' || (!toks[0].startsWith('--') && toks[0].endsWith('a'))) && toks[1]) {
                    toks.splice(0, 2);
                } else toks.shift();
            }
        } else {
            let envSplits = 0;
            while (toks.length) {
                if (toks[0] === '--') {
                    toks.shift();
                    break;
                }
                if (toks[0] === '-u' || toks[0] === '--unset') {
                    if (toks[1]) assignments.push(`${toks[1]}=<unset>`);
                    toks.splice(0, Math.min(2, toks.length));
                } else if (toks[0].startsWith('-u') && toks[0].length > 2) {
                    assignments.push(`${toks[0].slice(2)}=<unset>`);
                    toks.shift();
                } else if (toks[0].startsWith('--unset=')) {
                    assignments.push(`${toks[0].slice('--unset='.length)}=<unset>`);
                    toks.shift();
                } else if (toks[0] === '-C' || toks[0] === '--chdir') {
                    explicitTargetOption = true;
                    if (!toks[1]) {
                        uncertain = true;
                        toks.shift();
                    } else {
                        targetUncertain ||= shellPathHasExpansion(toks[1]);
                        pathDialectUncertain ||= shellPathIsAmbiguous(toks[1]);
                        cwd = resolveShellPath(cwd, toks[1]);
                        toks.splice(0, 2);
                    }
                } else if (toks[0].startsWith('--chdir=')) {
                    explicitTargetOption = true;
                    const target = toks[0].slice('--chdir='.length);
                    targetUncertain ||= shellPathHasExpansion(target);
                    pathDialectUncertain ||= shellPathIsAmbiguous(target);
                    cwd = resolveShellPath(cwd, target);
                    toks.shift();
                } else if (toks[0].startsWith('-C') && toks[0].length > 2) {
                    explicitTargetOption = true;
                    const target = toks[0].slice(2);
                    targetUncertain ||= shellPathHasExpansion(target);
                    pathDialectUncertain ||= shellPathIsAmbiguous(target);
                    cwd = resolveShellPath(cwd, target);
                    toks.shift();
                } else if (toks[0] === '-P' || toks[0] === '-a' || toks[0] === '--argv0') {
                    uncertain = true;
                    toks.splice(0, Math.min(2, toks.length));
                } else if (toks[0] === '-S' || toks[0] === '--split-string') {
                    const payload = toks[1];
                    toks.splice(0, Math.min(2, toks.length), ...shellWords(payload || ''));
                    uncertain = true;
                    envSplits += 1;
                    if (envSplits >= 8) break;
                } else if (toks[0].startsWith('--split-string=')) {
                    const payload = toks.shift().slice('--split-string='.length);
                    toks.unshift(...shellWords(payload));
                    uncertain = true;
                    envSplits += 1;
                    if (envSplits >= 8) break;
                } else if (/^-S.+/.test(toks[0])) {
                    const payload = toks.shift().slice(2);
                    toks.unshift(...shellWords(payload));
                    uncertain = true;
                    envSplits += 1;
                    if (envSplits >= 8) break;
                } else if (['-i', '--ignore-environment'].includes(toks[0])) {
                    uncertain = true;
                    toks.shift();
                } else if (['-0', '--null', '-v', '--debug'].includes(toks[0])) {
                    toks.shift();
                } else if (toks[0].startsWith('-') && !toks[0].startsWith('--') && toks[0].length > 2) {
                    const flag = toks[0];
                    let consumed = false;
                    let splitLimit = false;
                    for (let j = 1; j < flag.length; j += 1) {
                        const ch = flag[j];
                        if (ch === 'i') {
                            uncertain = true;
                            continue;
                        }
                        if (ch === '0' || ch === 'v') continue;
                        if (ch === 'u') {
                            const val = j < flag.length - 1 ? flag.slice(j + 1) : toks[1];
                            if (val) assignments.push(`${val}=<unset>`);
                            toks.splice(0, j < flag.length - 1 ? 1 : Math.min(2, toks.length));
                            consumed = true;
                            break;
                        }
                        if (ch === 'C') {
                            explicitTargetOption = true;
                            const target = j < flag.length - 1 ? flag.slice(j + 1) : toks[1];
                            if (!target) {
                                uncertain = true;
                                toks.shift();
                            } else {
                                targetUncertain ||= shellPathHasExpansion(target);
                                pathDialectUncertain ||= shellPathIsAmbiguous(target);
                                cwd = resolveShellPath(cwd, target);
                                toks.splice(0, j < flag.length - 1 ? 1 : Math.min(2, toks.length));
                            }
                            consumed = true;
                            break;
                        }
                        if (ch === 'P' || ch === 'a') {
                            uncertain = true;
                            toks.splice(0, j < flag.length - 1 ? 1 : Math.min(2, toks.length));
                            consumed = true;
                            break;
                        }
                        if (ch === 'S') {
                            const payload = j < flag.length - 1 ? flag.slice(j + 1) : toks[1];
                            toks.splice(0, j < flag.length - 1 ? 1 : Math.min(2, toks.length), ...shellWords(payload || ''));
                            uncertain = true;
                            consumed = true;
                            envSplits += 1;
                            if (envSplits >= 8) splitLimit = true;
                            break;
                        }
                        uncertain = true;
                    }
                    if (!consumed) toks.shift();
                    if (splitLimit) break;
                } else if (toks[0].startsWith('-')) {
                    uncertain = true;
                    toks.shift();
                }
                else if (isAssignment(toks[0])) assignments.push(toks.shift());
                else break;
            }
        }
        stripAssignments();
        stripPrecommands();
    }
    return {
        tokens: toks,
        assignments,
        cwd,
        uncertain,
        pathDialectUncertain,
        targetUncertain,
        explicitTargetOption,
        inProgram,
    };
}

function possibleGitCommit(words) {
    const fragments = words.flatMap((word) => word.split(/\s+/).filter(Boolean));
    const git = fragments.findIndex((word) => isGitExecutable(word.replace(/^\(+/, '')));
    return git >= 0 && fragments.slice(git + 1).includes('commit');
}

const INDIRECT_EXECUTORS = new Set([
    'busybox', 'call', 'chrt', 'cmd', 'doas', 'eval', 'find', 'ionice', 'nice',
    'nohup', 'parallel', 'powershell', 'pwsh', 'setsid', 'start', 'start-process',
    'stdbuf', 'sudo', 'time', 'timeout', 'watch', 'wsl', 'xargs',
    'iex', 'invoke-expression',
    // Local process wrappers whose visible command may invoke Git. Remote and
    // container drivers (ssh, docker, podman) are intentionally excluded: they
    // run Git in a repository where this local guard has no jurisdiction. The
    // cwd/namespace-changing subset below fails closed before policy lookup.
    'su', 'pkexec', 'runuser', 'gosu', 'su-exec',
    'strace', 'ltrace', 'valgrind', 'perf', 'gdb', 'taskset', 'numactl', 'prlimit',
    'firejail', 'bwrap', 'chroot', 'unshare', 'nsenter', 'setpriv',
    'torsocks', 'tsocks', 'proxychains', 'proxychains4',
    'systemd-run', 'faketime', 'script',
]);

// Programs that print, search or describe text: a git among their words is
// data, as in echo git push --no-verify or grep -r 'git commit' src.
const NON_EXECUTING_COMMANDS = new Set([
    ...READ_ONLY_SHELL_COMMANDS,
    'ack', 'ag', 'apropos', 'cat', 'cmp', 'column', 'cut', 'diff', 'egrep', 'fgrep', 'fold',
    'grep', 'head', 'help', 'info', 'jq', 'less', 'man', 'more', 'nl', 'rg', 'sort', 'tail',
    'tee', 'tr', 'type', 'uniq', 'wc', 'whatis', 'whereis', 'which', 'yq',
]);

// Programs that run their command on another machine or in a container, a
// repository this guard does not answer for.
const REMOTE_COMMAND_DRIVERS = new Set([
    'colima', 'docker', 'kubectl', 'lima', 'limactl', 'mosh', 'multipass', 'nerdctl', 'podman',
    'ssh', 'vagrant',
]);

// Programs whose arguments are data, never a path they write: the readers that
// change nothing in the files they name, the programs that act on another
// machine or a container, gh, and a few that print, signal or open what they are
// given. Git is not here: its words can be an option that skips a hook.
const DATA_ARGUMENT_PROGRAMS = new Set([
    ...FILE_READERS,
    ...REMOTE_COMMAND_DRIVERS,
    'basename', 'date', 'dirname', 'gh', 'hostname', 'id', 'kill', 'killall', 'open', 'pgrep',
    'pkill', 'printenv', 'readlink', 'realpath', 'seq', 'sleep', 'type', 'uname', 'uptime',
    'which', 'whereis', 'whoami',
]);

// Whether a command does nothing to the files its words name. A container can have them mounted.
function onlyReads([program, ...words]) {
    const executable = shellExecutable(program);
    if (executable === 'find') return !words.some((word) => /^-(?:delete|exec|execdir|ok|okdir|fprint.*|fls)$/.test(word));
    if (executable === 'sort') return !words.some((word) => /^(?:-[^-]*o|--o)/.test(word));
    // xxd IN OUT writes its second file.
    if (executable === 'xxd') return words.filter((word) => !word.startsWith('-')).length < 2;
    // awk writes a file with > in its program, and with most of its options.
    if (AWK_PROGRAMS.has(executable) && words.some((word) => /^-(?:[^-Fv]|-.)|>/.test(word))) return false;
    if (AWK_PROGRAMS.has(executable) || /^g?sed$/.test(executable)) return textFilterIsData(executable, words);
    return DATA_ARGUMENT_PROGRAMS.has(executable) && !REMOTE_COMMAND_DRIVERS.has(executable);
}

// These wrappers can evaluate command text, change cwd, or enter another
// filesystem namespace before Git starts. Their target cannot be authenticated
// from the caller's repository, even when a literal `git commit` is visible.
const UNCERTAIN_TARGET_INDIRECT_EXECUTORS = new Set([
    'busybox', 'bwrap', 'call', 'chroot', 'cmd', 'find', 'firejail',
    'gdb', 'iex', 'invoke-expression', 'nsenter', 'parallel', 'powershell',
    'pwsh', 'runuser', 'script', 'start', 'start-process', 'su', 'sudo',
    'systemd-run', 'unshare', 'watch', 'wsl', 'xargs',
]);

// Passthrough prefixes exec the inner command verbatim: the same argv, the same
// cwd, the same target. `time`, `timeout`, `nice`, `ionice` and friends only
// measure or schedule — they cannot inject a flag, rewrite the command line, or
// hide a --no-verify the way eval/sudo/bash -c can. An indirect commit seen
// through one of these is therefore treated as direct, so `time git commit` is
// judged like `git commit` instead of being refused as opaque indirection. The
// carve-out only applies when nothing else is risky (no environment override,
// no uncertain target); otherwise the wrapper falls back to the closed path.
// Prefixes that run the next command with the same argv: the options of
// theirs that take a separate value, and how many operands come before it.
const PASSTHROUGH_PREFIXES = new Map([
    ['time', { values: ['-f', '--format', '-o', '--output'], operands: 0 }],
    ['timeout', { values: ['-s', '--signal', '-k', '--kill-after'], operands: 1 }],
    ['nice', { values: ['-n', '--adjustment'], operands: 0 }],
    ['ionice', { values: ['-c', '--class', '-n', '--classdata', '-p', '--pid', '-P', '--pgid', '-u', '--uid'], operands: 0 }],
    ['chrt', { values: [], operands: 1 }],
    ['taskset', { values: [], operands: 1 }],
    ['numactl', { values: ['-N', '-m', '-C', '-p', '-i'], operands: 0 }],
    ['stdbuf', { values: ['-i', '-o', '-e'], operands: 0 }],
    ['setsid', { values: [], operands: 0 }],
    ['nohup', { values: [], operands: 0 }],
    ['prlimit', { values: ['-p', '--pid'], operands: 0 }],
    ['faketime', { values: ['-m', '-f'], operands: 1 }],
    // sudo and doas run the same argv as another user, whose Git config and
    // hooks need not be this repository's, so the target counts as uncertain.
    ['sudo', {
        values: [
            '-u', '--user', '-g', '--group', '-h', '--host', '-p', '--prompt', '-C', '--close-from',
            '-D', '--chdir', '-r', '--role', '-t', '--type', '-T', '--command-timeout',
            '-U', '--other-user', '-R', '--chroot',
        ],
        operands: 0,
        otherUser: true,
    }],
    ['doas', { values: ['-u', '-C'], operands: 0, otherUser: true }],
]);
const PASSTHROUGH_PREFIX_EXECUTORS = new Set(PASSTHROUGH_PREFIXES.keys());
const MAX_PREFIXED_WORDS = 4096;
const PREFIX_WORDS = new Set([
    ...PASSTHROUGH_PREFIX_EXECUTORS, '-', 'builtin', 'command', 'coproc', 'env', 'exec', 'nocorrect', 'noglob', 'repeat',
]);

function prefixChainTooLong(words) {
    return words.length > MAX_PREFIXED_WORDS
        && (isAssignment(words[0]) || PREFIX_WORDS.has(words[0]) || PREFIX_WORDS.has(shellExecutable(words[0])));
}

// The command behind every prefix. time, timeout, nice and the like run the command after them
// with the same argv, so that command is unwrapped again, env and all.
function unwrapPrefixes(words, initialCwd) {
    let unwrapped = unwrapCommand(words, initialCwd);
    for (let after = passthroughTarget(unwrapped.tokens); after; after = passthroughTarget(unwrapped.tokens)) {
        const otherUser = PASSTHROUGH_PREFIXES.get(shellExecutable(unwrapped.tokens[0])).otherUser === true;
        const inner = unwrapCommand(after, unwrapped.cwd);
        unwrapped = {
            ...inner,
            assignments: [...unwrapped.assignments, ...inner.assignments],
            uncertain: unwrapped.uncertain || inner.uncertain,
            pathDialectUncertain: unwrapped.pathDialectUncertain || inner.pathDialectUncertain,
            targetUncertain: unwrapped.targetUncertain || inner.targetUncertain || otherUser,
            explicitTargetOption: unwrapped.explicitTargetOption || inner.explicitTargetOption,
            inProgram: true,
        };
    }
    return unwrapped;
}

// The command a passthrough prefix runs: what follows the prefix's own
// options, the values they take and its operands (timeout's duration).
function passthroughTarget(tokens) {
    const prefix = PASSTHROUGH_PREFIXES.get(shellExecutable(tokens[0]));
    if (!prefix) return null;
    const shortValues = new Set(prefix.values.filter((flag) => flag.length === 2 && flag.startsWith('-')));
    let i = 1;
    while (i < tokens.length && tokens[i].startsWith('-') && tokens[i] !== '-') {
        const token = tokens[i];
        if (token === '--') {
            i += 1;
            break;
        }
        if (prefix.values.includes(token)) {
            i += 2;
            continue;
        }
        if (!token.startsWith('--') && token.length > 2) {
            let takesNext = false;
            for (let j = 1; j < token.length; j += 1) {
                if (shortValues.has(`-${token[j]}`)) {
                    takesNext = j === token.length - 1;
                    break;
                }
            }
            i += takesNext ? 2 : 1;
            continue;
        }
        i += 1;
    }
    i += prefix.operands;
    return i < tokens.length ? tokens.slice(i) : null;
}

function indirectCommitInvocation(words, initialCwd) {
    if (!words.length) return false;
    const executable = shellExecutable(words[0]);
    const dynamicExecutable = /[$`]/.test(words[0]);
    if (!dynamicExecutable && !INDIRECT_EXECUTORS.has(executable)) return null;
    const targetUncertain = UNCERTAIN_TARGET_INDIRECT_EXECUTORS.has(executable)
        || dynamicExecutable;
    const winPayload = WINDOWS_SHELLS.has(executable) ? windowsShellPayload(executable, words.slice(1)) : null;
    const details = indirectCommitDetails(words, initialCwd, targetUncertain)
        || literalCommitDetails(words.slice(1).join(' '), initialCwd)
        || (winPayload ? literalCommitDetails(winPayload, initialCwd) : null);
    if (details && targetUncertain) details.targetUncertain = true;
    return details;
}

// The options that carry code, per program. A name without a dash is a
// subcommand: everything after it is code.
const INTERPRETER_EVAL_OPTIONS = new Map([
    ['node', ['-e', '--eval', '-p', '--print', '-pe']],
    ['nodejs', ['-e', '--eval', '-p', '--print', '-pe']],
    ['bun', ['-e', '--eval', '-p', '--print']],
    ['deno', ['eval']],
    ['python', ['-c']],
    ['perl', ['-e', '-E']],
    ['ruby', ['-e']],
    ['php', ['-r', '-B', '-R', '-E', '--run', '--process-begin', '--process-code', '--process-end']],
    ['lua', ['-e']],
    ['luajit', ['-e']],
    ['rscript', ['-e']],
    ['r', ['-e']],
    ['expect', ['-c']],
    ['julia', ['-e']],
    ['groovy', ['-e']],
    ['elixir', ['-e']],
    ['erl', ['-eval']],
    ['swipl', ['-g', '-t']],
    ['guile', ['-c']],
    ['sbcl', ['--eval']],
    ['rake', ['-e', '--execute']],
    ['swift', ['-e']],
    ['osascript', ['-e']],
    // GNU make reads --eval as makefile text, whose recipes run in a shell.
    ['make', ['--eval', '-E']],
    ['gmake', ['--eval', '-E']],
]);

// The runtimes whose options end at the first operand, the script: what follows
// is the script's own. The letters are the short options that take a value.
const SCRIPT_RUNTIMES = new Map([
    ['node', 'Cr'],
    ['nodejs', 'Cr'],
    ['bun', 'Fcdlru'],
    ['deno', 'Lc'],
    ['python', 'WXm'],
    ['perl', 'CDFIMVimx'],
    ['ruby', 'CEFIirx'],
    ['php', 'cdz'],
]);

const AWK_PROGRAMS = new Set(['awk', 'gawk', 'mawk', 'nawk']);

// optionCode reads the code an interpreter takes from its command line, with the
// words after it, or null. Any word can be the interpreter, so a runner in front
// of it (npx node -e, uv run python -c) needs no list.
function optionCode(words) {
    for (let start = 0; start < words.length; start += 1) {
        const program = shellExecutable(words[start]).replace(/^python[\d.]+$/, 'python');
        if (AWK_PROGRAMS.has(program)) return awkProgram(words.slice(start));
        if (!INTERPRETER_EVAL_OPTIONS.has(program)) continue;
        const { code, end } = interpreterOptions(program, words, start + 1);
        // A bare word or number is no program: node --no-warnings script.js -p 3000.
        if (/[^\w.-]/.test(code)) return { code, rest: words.slice(end) };
        start = end - 1;
    }
    return null;
}

// The code among an interpreter's options, which start at from, and where they end.
function interpreterOptions(program, words, from) {
    const options = INTERPRETER_EVAL_OPTIONS.get(program);
    const letters = SCRIPT_RUNTIMES.get(program);
    const codes = [];
    let skipped;
    let end = from;
    for (; end < words.length; end += 1) {
        const word = words[end];
        const next = words[end + 1] ?? '';
        if (options.includes(word)) {
            codes.push(word.startsWith('-') ? next : words.slice(end + 1).join('\n'));
            end = word.startsWith('-') ? end + 1 : words.length;
        } else if (word === '--') {
            break;
        } else if (!word.startsWith('-') || word === '-') {
            if (letters !== undefined && !(word === 'run' && (program === 'bun' || program === 'deno'))) break;
        } else if (word.startsWith('--')) {
            const option = options.find((name) => word.startsWith(`${name}=`));
            if (option) codes.push(word.slice(option.length + 1));
            // An option this table does not know may take the next word as its value, unless
            // that word is the one that holds the code: deno run --allow-run eval.
            else if (letters !== undefined && !word.includes('=') && !next.startsWith('-') && !options.includes(next)) {
                skipped = next || undefined;
                end += 1;
            }
        } else {
            // Bundled short options, as in perl -lne or ruby -W0e: the first
            // letter that takes a value takes the rest of the word or the next one.
            const at = letters === undefined
                ? (options.includes(word.slice(0, 2)) ? 1 : -1)
                : [...word].findIndex((letter) => options.includes(`-${letter}`) || letters.includes(letter));
            if (at < 0 || /\W/.test(word.slice(1, at))) continue;
            // python -m hands every word that follows to the module.
            if (program === 'python' && word[at] === 'm') {
                end = words.length;
                break;
            }
            const code = options.includes(`-${word[at]}`);
            if (code) codes.push(word.slice(at + 1) || next);
            if (at === word.length - 1 && (code || !next.startsWith('-'))) end += 1;
        }
    }
    // Code in any other place: node --import "data:...", python -m timeit "...",
    // make 'X:=$(shell ...)'. A call with a quoted argument gives it away.
    const call = codes.length ? undefined : words.slice(from, end).find((word) => /\w\(\[?['"`]|\$\(shell\s/.test(word));
    return { code: call ?? codes.join('\n'), end, skipped };
}

// The program of an awk command: every -e or --source script, or else the first
// operand after the options that take a value.
function awkProgram(words) {
    const scripts = [];
    let sawProgramFile = false;
    let positionalProgram = null;
    for (let index = 1; index < words.length; index++) {
        const arg = words[index];
        if (arg === '--') {
            if (!scripts.length && !sawProgramFile && words[index + 1]) {
                positionalProgram = words[index + 1];
            }
            break;
        }
        if (!arg.startsWith('-') || arg === '-') {
            if (!scripts.length && !sawProgramFile && positionalProgram === null) {
                positionalProgram = arg;
            }
            break;
        }
        if (arg.startsWith('--')) {
            const eq = arg.indexOf('=');
            const flag = eq >= 0 ? arg.slice(0, eq) : arg;
            const val = eq >= 0 ? arg.slice(eq + 1) : null;
            if (flag.length >= 4 && '--source'.startsWith(flag)) {
                if (val !== null) scripts.push(val);
                else if (typeof words[index + 1] === 'string') scripts.push(words[++index]);
                continue;
            }
            if ((flag.length >= 4 && '--file'.startsWith(flag))
                || (flag.length >= 4 && '--exec'.startsWith(flag))) {
                sawProgramFile = true;
                if (val === null && typeof words[index + 1] === 'string') index += 1;
                continue;
            }
            if (val === null && (
                (flag.length >= 4 && '--field-separator'.startsWith(flag))
                || (flag.length >= 4 && '--assign'.startsWith(flag))
                || (flag.length >= 5 && '--include'.startsWith(flag))
                || (flag.length >= 4 && '--load'.startsWith(flag))
            )) {
                if (typeof words[index + 1] === 'string') index += 1;
            }
            continue;
        }
        const chars = arg.slice(1);
        for (let j = 0; j < chars.length; j += 1) {
            const ch = chars[j];
            if (ch === 'e') {
                if (j < chars.length - 1) scripts.push(chars.slice(j + 1));
                else if (typeof words[index + 1] === 'string') scripts.push(words[++index]);
                break;
            }
            if (ch === 'f' || ch === 'E') {
                sawProgramFile = true;
                if (j === chars.length - 1 && typeof words[index + 1] === 'string') index += 1;
                break;
            }
            if ('Fvil'.includes(ch)) {
                if (j === chars.length - 1 && typeof words[index + 1] === 'string') index += 1;
                break;
            }
        }
    }
    if (scripts.length) return { code: scripts.join('\n'), rest: [] };
    if (positionalProgram !== null) return { code: positionalProgram, rest: [] };
    return null;
}

// Programs whose -e/-c/-r argument is a pattern or script text, NOT executed
// code. Used to keep the generic eval-flag fallback from false-positiving on
// commands like `grep -e "system git commit"`.
const NON_EXECUTING_EVAL_PROGRAMS = new Set([
    'grep', 'egrep', 'fgrep', 'rg', 'sed', 'ack', 'git', 'find', 'cat', 'echo', 'printf',
]);

// The code an interpreter runs from its command line, with the words after it,
// or null. Without guess, only that of an interpreter the tables know.
export function interpreterCode(words, guess = true) {
    const executable = shellExecutable(words[0] ?? '');
    if (NON_EXECUTING_EVAL_PROGRAMS.has(executable)) return null;
    const found = NON_EXECUTING_COMMANDS.has(executable) || REMOTE_COMMAND_DRIVERS.has(executable) ? null : optionCode(words);
    if (found || !guess) return found;
    // An interpreter the table does not know, such as janet or osascript: an
    // option that usually carries code, with code that starts a process.
    const at = words.findIndex((word, index) => index > 0
        && /\b(?:argv|child_process|exec|popen|spawn|subprocess|system)\b/.test(word)
        && (/^(?:-[cepr]|--(?:eval|exec|print))$/.test(words[index - 1]) || /^(?:-[cepr]|--(?:eval|exec|print)=)/.test(word)));
    return at < 0 ? null : { code: words[at], rest: words.slice(at + 1) };
}

function interpretedCommitInvocation(words, initialCwd) {
    const found = interpreterCode(words);
    if (!found) return null;
    return literalCommitDetails(found.code, initialCwd)
        || interpretedArgumentCommitInvocation(found.code, found.rest, initialCwd);
}

// Code that can start a process: a system, exec, spawn or popen call, alone or as the end of
// a longer name (shell_exec, proc_open, posix_spawn), Python's subprocess, Node's child_process,
// Perl's qx and pipe open, awk's getline, PHP's passthru, a Command that is called or asked for
// one of its own (Deno's Command(...), Rust's Command::new), the Process of Swift and others,
// Ruby's Open3, Elixir's System.cmd, AppleScript's do shell script and the do script of its
// Terminal, and the backtick and %x of Ruby and Perl.
// print('git push') starts nothing, and neither does the word Command in a text.
const CODE_RUNS_COMMANDS = /(?<![A-Za-z0-9])(?:child_process|exec\w*|getline|open|passthru|popen|qx|spawn\w*|subprocess|system\d?)\b|\bCommand(?:::|\()|\b(?:Deno\.run|Open3|Process\w*|System\.cmd|os:cmd|do (?:shell )?script|doShellScript|doScript)\b|`|%x/;

// Programs that run a script as node does, and take it from their input where none is named.
const SCRIPT_RUNNERS = new Set(['babel-node', 'ts-node', 'tsx']);

// The command that a runner such as npx, uv run or caffeinate starts, where a shell or an
// interpreter is that command: npx node -, uv run python -. brew install node runs none.
function runnersCommand(program, args) {
    const at = args.findIndex((word) => isCodeReader(shellExecutable(word)) || SCRIPT_RUNNERS.has(shellExecutable(word)));
    if (at < 0) return [];
    const direct = /^(?:arch|bunx|caffeinate|npx|pnpx|setsid|unbuffer|uvx)$/.test(program)
        && args.slice(0, at).every((word, index) => word.startsWith('-') || args[index - 1]?.startsWith('-'));
    return direct || /^(?:dlx|exec|run)$/.test(args[at - 1] ?? '') ? args.slice(at) : [];
}

// Whether the program a command runs is what it is fed: a shell or an interpreter that is given
// neither a script nor code, an awk or sed that takes its program from the input or runs each line
// of it, xargs or parallel whose command is the words they are fed. What code on the line does with
// its input is not followed.
function runsItsInput(tokens) {
    const program = shellExecutable(tokens[0] ?? '');
    const words = tokens.slice(1);
    if (program === 'xargs') {
        const at = words.findIndex((word) => word.startsWith('-I'));
        const mark = at < 0 ? '{}' : words[at].slice(2) || words[at + 1] || '{}';
        const command = wrappedCommands(program, words)[0] ?? [];
        if (command[0]?.startsWith(mark)) return true;
        if (!WRAPPED_SHELLS.has(shellExecutable(command[0] ?? ''))) return false;
        // xargs sh -c, sh -c '{}' and sh -c '"$@"' _.
        const line = (nestedShellPayload(command) ?? '').trimStart().replace(/^["']/, '');
        return /^-\w*c$/.test(command.at(-1)) || line.startsWith(mark) || /^\$(?:[@*0-9]|\{[@*0-9])/.test(line);
    }
    if (program === 'parallel') {
        const command = words.filter((word, at) => !word.startsWith('-') && !/^\d+%?$/.test(word) && !/^-(?:-?jobs|j|P)$/.test(words[at - 1] ?? ''));
        return !command.length || command[0].startsWith('{');
    }
    // node --version reads nothing. bash -v and python -v are other options than the -v of node.
    const says = WRAPPED_SHELLS.has(program) ? /^--(?:help|version)$/ : program.startsWith('python') ? /^(?:-h|-VV?|--help|--version)$/ : /^(?:-[hvV]|--help|--version)$/;
    if (words.some((word) => says.test(word))) return false;
    if (readsStdinAsCode(tokens)) return true;
    const bare = words.every((word) => word.startsWith('-'));
    if (SCRIPT_RUNNERS.has(program)) return bare;
    // Shells whose options no table here knows, a shell sudo or su opens, and uv run -.
    if (/^(?:csh|elvish|fish|nu|powershell|pwsh|tcsh)$/.test(program)) return bare && !words.some((word) => /^-\w*c|^--?command/i.test(word));
    if (program === 'sudo' || program === 'doas') return words.some((word) => /^(?:-\w*[is]|--login|--shell)$/.test(word));
    if (program === 'su') return !words.some((word) => /^-\w*c|^--command/.test(word));
    if (program === 'uv') return words[0] === 'run' && words.at(-1) === '-' && words.slice(1).every((word) => word.startsWith('-'));
    const awk = AWK_PROGRAMS.has(program);
    if (!awk && program !== 'sed' && program !== 'gsed') return false;
    if (words.some((word, at) => (/^(?:-f|--file)$/.test(word) && INPUT_NAME.test(words[at + 1] ?? '')) || /^(?:-f|--file=)(?:-|\/dev\/stdin)$/.test(word))) return true;
    // awk '{print | "sh"}', awk '{system($0)}', sed e.
    return awk ? /\|\s*"(?:[\w./]*\/)?(?:ba|da|k|z)?sh\b|\bsystem\s*\(\s*\$\d/.test(awkProgram(tokens)?.code ?? '') : inspectSedInvocation(['sed', ...words]).sawExec;
}

// A text with the commands in it that a program other than a shell hands to one, in the form a
// shell reads: the rest of a line that starts with ! (ed, ex, dc, ftp) or ~! (mail), and what
// m4's syscmd( ) and esyscmd( ) hold, in m4's quotes or in none.
function commandEscapes(text) {
    return text
        .replace(/^[^\S\n]*~?![^\S\n]*/gm, '')
        .replace(/\be?syscmd\(`?([^()]*?)'?\)/g, ' $1 ');
}

// The word before a whole shell line: su -c, npx --call, nix-shell --run, yarn exec.
const SHELL_LINE_OPTION = /^(?:-\w*c|--call|--cmd|--command|--run|exec)$/;

// Programs whose code is shell commands outright, such as a make recipe.
const SHELL_CODE_PROGRAMS = new Set(['gmake', 'make']);

// Subcommands of yarn and pnpm that are not a package.json script.
const PACKAGE_MANAGER_COMMANDS = new Set([
    'add', 'audit', 'bin', 'cache', 'config', 'create', 'dlx', 'exec', 'global', 'help', 'i',
    'import', 'info', 'init', 'install', 'licenses', 'link', 'list', 'login', 'logout', 'ls',
    'outdated', 'owner', 'pack', 'prune', 'publish', 'rebuild', 'remove', 'rm', 'root', 'store',
    'unlink', 'up', 'update', 'upgrade', 'version', 'why', 'workspace', 'workspaces',
]);

// Programs that run what they are given as code: the shells, the interpreters
// with a code option, and the tools whose program or recipe is a file or a
// command line, as make, awk and sed.
const OTHER_CODE_READERS = new Set([
    'fish', 'csh', 'tcsh', 'nu', 'elvish', 'pwsh', 'powershell', 'deno', 'bun', 'tclsh', 'osascript',
    'awk', 'gawk', 'mawk', 'nawk', 'sed',
]);

function isCodeReader(program) {
    return WRAPPED_SHELLS.has(program) || OTHER_CODE_READERS.has(program)
        || /^python(?:\d+(?:\.\d+)*)?$/.test(program) || INTERPRETER_EVAL_OPTIONS.has(program);
}

// Where a shell or an interpreter takes its code from: the operand that names its script, with
// the words before and after it and the option that would hold the code instead. null when an
// option holds the code already, and for a language with no such option.
function scriptOperand(words) {
    const program = shellExecutable(words[0]).replace(/^python[\d.]+$/, 'python');
    if (WRAPPED_SHELLS.has(program)) {
        const { sawDashC, sawDashS, end } = scanPosixShellOptions(words);
        if (sawDashC) return null;
        return {
            operand: sawDashS ? undefined : words[end],
            before: words.slice(0, end).filter((word) => !/^--?$/.test(word)),
            option: '-c',
            after: [program, ...words.slice(sawDashS ? end : end + 1)],
        };
    }
    const option = INTERPRETER_EVAL_OPTIONS.get(program)?.[0];
    if (!option) return null;
    const { code, end, skipped } = interpreterOptions(program, words, 1);
    if (code) return null;
    let operand = words[end];
    if (!SCRIPT_RUNTIMES.has(program)) operand = words.slice(1).find((word) => word === '-' || !word.startsWith('-'));
    // python -m runs a module, and make a makefile, unless -f - says otherwise.
    if (program === 'python' && words.slice(1, end).some((word) => /^-[A-Za-z]*m$/.test(word))) operand = 'module';
    if (SHELL_CODE_PROGRAMS.has(program)) operand = words.some((word) => /^(?:-|-f-|--(?:make)?file=-)$/.test(word)) ? '-' : 'makefile';
    return { operand, skipped, before: words.slice(0, end), option, after: words.slice(end + 1) };
}

// Whether that operand is the input: none, or -.
const INPUT_NAME = /^(?:-|\/dev\/(?:stdin|fd\/0)|\/proc\/self\/fd\/0)$/;

// The two that run a file in this shell. The guard opens it, as it does a script fed to a shell.
const SOURCES_A_FILE = new Set(['source', '.']);

function readsInput(operand) {
    return operand === undefined || INPUT_NAME.test(operand);
}

// A shell or interpreter started with no code on its command line and no script
// file reads the code from its input: sh, bash -s, python3 -, node -.
function readsStdinAsCode(tokens) {
    if (['xargs', 'parallel'].includes(shellExecutable(tokens[0]))) return !takesInputAsData(tokens);
    if (!isCodeReader(shellExecutable(tokens[0]))) return false;
    // node --check x.js names a script, though --check might take a value.
    const script = scriptOperand(tokens);
    return script !== null && readsInput(script.operand ?? script.skipped);
}

// Whether xargs or parallel is told to take its words from a file: -a, --arg-file, ::::.
function readsWordsFromFile(tokens) {
    const program = shellExecutable(tokens[0]);
    if (!/^(?:g?xargs|parallel)$/.test(program)) return false;
    for (let at = 1; at < tokens.length; at += 1) {
        const word = tokens[at];
        if (/^(?:-[0prtx]*a|--arg-file(?:=|$))/.test(word) || (program === 'parallel' && /^::::/.test(word))) return true;
        // The command xargs runs starts at its first word that is no option.
        if (program !== 'parallel' && !word.startsWith('-')) return false;
        if (/^-[0prtx]*[EILPdns]$/.test(word)) at += 1;
    }
    return false;
}

// Programs that print, store or send what they are fed, and run none of it.
function takesInputAsData(tokens) {
    const program = shellExecutable(tokens[0]);
    return PIPE_SINKS_THAT_ONLY_STORE.has(program) || DATA_ARGUMENT_PROGRAMS.has(program) || textFilterIsData(program, tokens.slice(1));
}

// A command that is fed a text, as the command that holds it in its words: bash -s a <<<X runs
// bash -c X bash a, python3 - a <<<X runs python3 -c X a, and xargs rm <<<X runs rm X. What
// another program does with a text it may do with an argument or a command line. null when that
// cannot be told.
function wordsWithInput(tokens, text) {
    const program = shellExecutable(tokens[0]);
    if (/[$`]/.test(tokens[0])) return null;
    if (program === 'xargs' || program === 'parallel') return [...tokens, ...shellWords(text), '-c', text];
    const at = tokens.findIndex((word) => isCodeReader(shellExecutable(word)));
    if (at < 0) return [...tokens, '-c', text];
    const script = scriptOperand(tokens.slice(at));
    if (script === null) return null;
    // An operand the shell expands may name the input.
    return readsInput(script.operand) || /[$`]/.test(script.operand)
        ? [...tokens.slice(0, at), ...script.before, script.option, text, ...script.after]
        : [...tokens, '-c', text];
}

// A printf format as printf writes it: \\ is one backslash, so \\\n ends a line that goes on,
// \n and \t are a line break and a tab, and \147 or \x67 is the letter g.
function printfEscapes(format) {
    let out = '';
    for (let at = 0; at < format.length; at += 1) {
        const decoded = format[at] === '\\' ? ansiCCode(format, at + 1) : null;
        out += decoded ? decoded.char : format[at];
        at += decoded?.length ?? 0;
    }
    return out;
}

// The text an echo or printf unit prints, or null. The echo of zsh and sh -e turns \n and \t
// into a newline and a tab, as printf does; a recipe line of a makefile needs the tab. The
// words of a POSIX shell come without the redirects of the unit.
function printedText(tokens, isPosix) {
    const program = shellExecutable(tokens[0]);
    if (program !== 'echo' && program !== 'printf') return null;
    const end = isPosix ? -1 : tokens.findIndex((word, index) => index > 0 && /^[0-9&]*>/.test(word));
    const words = tokens.slice(1, end < 0 ? undefined : end);
    if (program === 'printf' && words.length > 1 && /%s/.test(words[0])) {
        // What %s takes is written as it is; the format around it is not.
        const format = words[0].split(/(%%|%s)/).map((part) => (part === '%%' || part === '%s' ? part : printfEscapes(part)));
        const values = words.slice(1);
        let at = 0;
        let out = '';
        while (at < values.length) {
            let replaced = false;
            out += format.map((part) => {
                if (part === '%%') return '%';
                if (part !== '%s') return part;
                replaced = true;
                return at < values.length ? values[at++] : '';
            }).join('');
            if (!replaced) break;
        }
        return out;
    }
    return program === 'printf'
        ? printfEscapes(words.join('\n')).replace(/%%/g, '%')
        : words.join(' ').replace(/\\n/g, '\n').replace(/\\t/g, '\t');
}

// A path as one place on disk, for telling a file the line writes from the file
// it runs: relative to where the unit runs, and no ./ or // in it.
function placeOf(cwd, path) {
    return resolve(cwd, posixPath.normalize(String(path).replace(/\\/g, '/')));
}

// The script a unit writes to a file, by a redirect or as tee: the file is not on
// disk yet for the guard to read, but the text that echo prints, or that the unit is
// fed, is in the line. Returns the places written and the text.
function writtenScript(tokens, source, cwd, fedText, isPosix = true) {
    const targets = redirectTargets(source, { escape: isPosix });
    if (shellExecutable(tokens[0]) === 'tee') targets.push(...tokens.slice(1).filter((word) => !word.startsWith('-')));
    const text = printedText(tokens, isPosix) ?? fedText;
    const places = targets.filter((target) => target && !target.startsWith('/dev/')).map((target) => placeOf(cwd, target));
    return text !== null && places.length ? { paths: places, text } : null;
}

// What a script that was written earlier in the same line will hold.
function inlineScriptTexts(script, writtenFiles, cwd) {
    if (!writtenFiles.size) return [];
    const paths = script.kind === 'files' ? script.paths : script.kind === 'package' ? ['package.json'] : [];
    return paths.map((path) => writtenFiles.get(placeOf(cwd, path))).filter(Boolean);
}

// The shell text a makefile holds. Each line is a shell of its own, with the lines a backslash
// joins to it, so a quote one leaves open, as NOTE = don't does, is closed where that line ends
// and hides nothing in the next. make drops a @, - or + in front of a recipe before it runs it,
// and the tab of each line that is joined to it.
export function makefileText(text) {
    return text.split(/(?<!(?<!\\)(?:\\\\)*\\)\n/).map((line) => {
        const recipe = stripShellComments(line.replaceAll('\\\n\t', '\\\n')).replace(/^(\t[ \t]*|[^\t;][^;]*;[ \t]*)(?:[@+-][ \t]*)+/, '$1');
        const mark = quoting(`${recipe} `).at(-1);
        return recipe + (mark === SINGLE ? "'" : mark === DOUBLE ? '"' : '');
    }).join('\n');
}

// The file a command runs shell text from, for the guard to read: the
// makefiles of make, the package.json script npm, yarn, pnpm or bun runs, a
// script handed to a shell or to source, or an executable run by its path.
// An agent can write such a file with an editor tool this guard never sees.
function executedScript(tokens) {
    const program = shellExecutable(tokens[0]);
    const args = tokens.slice(1);
    if (program === 'make' || program === 'gmake') {
        const paths = [];
        let makeDir = null;
        for (let i = 0; i < args.length; i += 1) {
            const arg = args[i];
            if (arg === '--') break;
            if (['-f', '--file', '--makefile'].includes(arg) && args[i + 1]) {
                paths.push(args[++i]);
            } else if (/^--(?:file|makefile)=/.test(arg)) {
                paths.push(arg.slice(arg.indexOf('=') + 1));
            } else if (['-C', '--directory'].includes(arg) && args[i + 1]) {
                makeDir = args[++i];
            } else if (arg.startsWith('--directory=')) {
                makeDir = arg.slice('--directory='.length);
            } else if (arg.startsWith('-') && !arg.startsWith('--') && arg.length > 2) {
                const chars = arg.slice(1);
                for (let j = 0; j < chars.length; j += 1) {
                    const ch = chars[j];
                    if (ch === 'f') {
                        if (j < chars.length - 1) paths.push(chars.slice(j + 1));
                        else if (args[i + 1]) paths.push(args[++i]);
                        break;
                    }
                    if (ch === 'C') {
                        if (j < chars.length - 1) makeDir = chars.slice(j + 1);
                        else if (args[i + 1]) makeDir = args[++i];
                        break;
                    }
                    if ('IoW'.includes(ch)) {
                        if (j === chars.length - 1 && args[i + 1]) i += 1;
                        break;
                    }
                }
            }
        }
        return {
            kind: 'files',
            paths: paths.length ? paths : ['GNUmakefile', 'makefile', 'Makefile'],
            label: program,
            ...(makeDir ? { packageDir: makeDir } : {}),
        };
    }
    if (['bun', 'npm', 'pnpm', 'yarn'].includes(program)) {
        const valueFlags = program === 'npm'
            ? new Set(['-C', '--prefix', '-w', '--workspace', '--loglevel', '--registry', '--userconfig', '--cache', '--omit', '--include', '--location', '--tag'])
            : program === 'pnpm'
                ? new Set(['-C', '--dir', '-F', '--filter', '--filter-prod', '--workspace-concurrency', '--reporter', '--loglevel'])
                : program === 'yarn'
                    ? new Set(['--cwd', '--mode', '--modules-folder', '--cache-folder', '--network-timeout', '--network-concurrency', '--registry'])
                    : new Set(['-c', '--config', '--cwd', '-F', '--filter', '-r', '--preload', '--require', '--import', '--loader', '--elide-lines', '--env-file']);
        const dirFlags = program === 'npm'
            ? new Set(['-C', '--prefix'])
            : program === 'pnpm'
                ? new Set(['-C', '--dir'])
                : new Set(['--cwd']);
        const words = [];
        let packageDir = null;
        for (let i = 0; i < args.length; i += 1) {
            const arg = args[i];
            if (arg === '--') break;
            if (arg.startsWith('-')) {
                const eq = arg.indexOf('=');
                if (eq >= 0) {
                    const flag = arg.slice(0, eq);
                    if (dirFlags.has(flag)) packageDir = arg.slice(eq + 1);
                } else if (valueFlags.has(arg)) {
                    const val = args[++i];
                    if (dirFlags.has(arg) && val) packageDir = val;
                }
                continue;
            }
            words.push(arg);
        }
        let cursor = words;
        if (program === 'yarn' && cursor[0] === 'workspace' && cursor.length > 2) {
            cursor = cursor.slice(2);
        } else if (program === 'pnpm' && cursor[0] === 'with' && cursor.length > 2) {
            cursor = cursor.slice(2);
        } else if (program === 'pnpm' && ['recursive', 'multi', 'm'].includes(cursor[0]) && cursor.length > 1) {
            cursor = cursor.slice(1);
        }
        let name = null;
        if (['run', 'run-script', 'rum', 'urn'].includes(cursor[0])) name = cursor[1] ?? null;
        else if (program !== 'bun' && ['test', 'start', 'stop', 'restart', 't', 'tst'].includes(cursor[0])) {
            name = ['t', 'tst'].includes(cursor[0]) ? 'test' : cursor[0];
        } else if ((program === 'yarn' || program === 'pnpm') && cursor[0] && !PACKAGE_MANAGER_COMMANDS.has(cursor[0])) {
            name = cursor[0];
        }
        return name ? { kind: 'package', name, label: `${program} ${name}`, ...(packageDir ? { packageDir } : {}) } : null;
    }
    if (WRAPPED_SHELLS.has(program)) {
        const scanned = scanPosixShellOptions(tokens);
        return !scanned.sawDashC && !scanned.sawDashS && scanned.operand && scanned.operand !== '-' && scanned.operand !== '+'
            ? { kind: 'files', paths: [scanned.operand], label: `${program} ${scanned.operand}` }
            : null;
    }
    if (program === 'source' || program === '.') {
        for (let i = 0; i < args.length; i += 1) {
            if (args[i] === '--') return args[i + 1] ? { kind: 'files', paths: [args[i + 1]], label: `${program} ${args[i + 1]}` } : null;
            if (!args[i].startsWith('-') || args[i] === '-') {
                return args[i] === '-' ? null : { kind: 'files', paths: [args[i]], label: `${program} ${args[i]}` };
            }
        }
        return null;
    }
    return String(tokens[0] ?? '').includes('/') ? { kind: 'files', paths: [tokens[0]], shebang: true, label: tokens[0] } : null;
}

// xargs options that take the next word as their value.
const XARGS_VALUE_OPTIONS = new Set([
    '-a', '-d', '-E', '-I', '-J', '-L', '-n', '-P', '-R', '-S', '-s', '--arg-file', '--delimiter',
    '--max-args', '--max-chars', '--max-lines', '--max-procs', '--process-slot-var',
]);

// The commands find and xargs run, as words: what follows each -exec, -execdir,
// -ok or -okdir up to its ; or +, and what follows the options of xargs. Read as
// a command line of their own, they show a script run by its path (xargs
// ./r.sh) as well as Git and aimhooman.
function wrappedCommands(program, args) {
    const commands = [];
    if (program === 'find') {
        for (let at = 0; at < args.length; at += 1) {
            if (!['-exec', '-execdir', '-ok', '-okdir'].includes(args[at])) continue;
            let end = at + 1;
            while (end < args.length && args[end] !== ';' && args[end] !== '+') end += 1;
            commands.push(args.slice(at + 1, end));
            at = end;
        }
    } else if (program === 'xargs') {
        let at = 0;
        while (at < args.length && args[at].startsWith('-') && args[at] !== '--') {
            const arg = args[at];
            if (XARGS_VALUE_OPTIONS.has(arg)) {
                at += 2;
                continue;
            }
            if (!arg.startsWith('--') && arg.length > 2) {
                let takesNext = false;
                for (let j = 1; j < arg.length; j += 1) {
                    if (XARGS_VALUE_OPTIONS.has(`-${arg[j]}`)) {
                        takesNext = j === arg.length - 1;
                        break;
                    }
                }
                at += takesNext ? 2 : 1;
                continue;
            }
            at += 1;
        }
        if (args[at] === '--') at += 1;
        if (at < args.length) commands.push(args.slice(at));
    }
    return commands.filter((command) => command.length);
}

function decodePowerShellEncodedCommand(value) {
    const cleaned = String(value || '').replace(/\s+/g, '');
    if (!cleaned || cleaned.length % 4 !== 0 || !/^[A-Za-z0-9+/]+=*$/.test(cleaned)) return null;
    const bytes = Buffer.from(cleaned, 'base64');
    if (bytes.length < 2 || bytes.length % 2 !== 0) return null;
    return bytes.toString('utf16le').replace(/^\uFEFF/, '');
}

const POWERSHELL_BOOL_FLAGS = new Set([
    'noprofile', 'nop', 'nologo', 'nol', 'noninteractive', 'noni', 'noexit', 'noe',
    'sta', 'mta', 'login', 'l', 'interactive', 'i', 'version', 'v', 'help', 'h', '?',
]);
const POWERSHELL_VALUE_FLAGS = new Set([
    'executionpolicy', 'ep', 'windowstyle', 'w', 'inputformat', 'if', 'outputformat', 'of',
    'workingdirectory', 'wd', 'configurationname', 'settingsfile', 'custompipename',
]);

// Command text run by Windows cmd (/c, /k) or PowerShell (-c, -Command,
// -EncodedCommand, or a positional command). Returned verbatim when passed as
// one string, or joined when split across unquoted words (cmd /c rd /s /q .git).
export function windowsShellPayload(program, args) {
    if (program === 'cmd') {
        const at = args.findIndex((arg) => /^\/[ck]$/i.test(arg));
        if (at >= 0) {
            if (at + 1 >= args.length) return null;
            if (at + 2 === args.length) return args[at + 1];
            return args.slice(at + 1).map((word) => (/\s/.test(word) ? `"${word}"` : word)).join(' ');
        }
        const attachedIndex = args.findIndex((arg) => /^\/[ck](?!\/).+/i.test(arg));
        if (attachedIndex >= 0) {
            const head = args[attachedIndex].slice(2).trimStart();
            const rest = args.slice(attachedIndex + 1).map((word) => (/\s/.test(word) ? `"${word}"` : word));
            return [head, ...rest].filter(Boolean).join(' ') || null;
        }
        return null;
    }
    if (program === 'powershell' || program === 'pwsh') {
        for (let at = 0; at < args.length; at += 1) {
            const match = /^[-/](?:c|co|com|comm|comma|comman|command)(?::(.*))?$/i.exec(args[at]);
            if (match) {
                if (match[1] !== undefined) {
                    const rest = args.slice(at + 1).map((word) => (/\s/.test(word) ? `"${word}"` : word));
                    return [match[1], ...rest].filter(Boolean).join(' ') || null;
                }
                if (at + 1 >= args.length) return null;
                if (at + 2 === args.length) return args[at + 1];
                return args.slice(at + 1).map((word) => (/\s/.test(word) ? `"${word}"` : word)).join(' ');
            }
            const encMatch = /^[-/](?:e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)(?::(.*))?$/i.exec(args[at]);
            if (encMatch) {
                const b64 = encMatch[1] !== undefined ? encMatch[1] : args[at + 1];
                const decoded = decodePowerShellEncodedCommand(b64);
                if (decoded) return decoded;
            }
        }
        for (let at = 0; at < args.length; at += 1) {
            const arg = args[at];
            if (/^[-/](?:f|fi|fil|file)(?::|$)/i.test(arg)) return null;
            if (/^[-/]/.test(arg)) {
                const colon = arg.indexOf(':');
                const flag = (colon >= 0 ? arg.slice(1, colon) : arg.slice(1)).toLowerCase();
                if (POWERSHELL_BOOL_FLAGS.has(flag)) continue;
                if (POWERSHELL_VALUE_FLAGS.has(flag)) {
                    if (colon < 0) at += 1;
                    continue;
                }
                return null;
            }
            if (at + 1 === args.length) return arg;
            return args.slice(at).map((word) => (/\s/.test(word) ? `"${word}"` : word)).join(' ');
        }
    }
    return null;
}

// The Git and aimhooman commands a program's code spells: the words after each
// git or aimhooman, read once with the quotes that join string literals taken
// out ('core.hooks''Path', 'comm''it') and once with every quote as a separator
// (['git','push']). Code that builds a word at run time ('--no-ver' + 'ify', a
// decoded string) is not seen; strict refuses a commit there, and CI stays the
// backstop.
function embeddedGitTexts(code) {
    const texts = [];
    const starts = (word) => isGitExecutable(word) || namesAimhooman(word);
    for (const view of [code.replace(/['"`]/g, ''), code.replace(/['"`]/g, ' ')]) {
        const fragments = view.split(/[\s,;()[\]{}+]+/).filter(Boolean);
        for (let at = 0; at < fragments.length; at += 1) {
            if (!starts(fragments[at])) continue;
            const words = [isGitExecutable(fragments[at]) ? 'git' : fragments[at]];
            for (let next = at + 1; next < fragments.length && words.length < 64; next += 1) {
                if (/^(?:&&|\|\||\||&)$/.test(fragments[next]) || starts(fragments[next])) break;
                words.push(fragments[next]);
            }
            texts.push(words.map(quoteShellWord).join(' '));
        }
    }
    // The same commands, ended where their strings end. A string of several words is a line
    // for a shell. A string that is the program takes the strings after it as its words, to
    // the end of their list. What the call goes on with (shell=True, { stdio: 'inherit' }) and
    // the code after it are no words of the command.
    const pieces = codePieces(code);
    pieces.forEach(([string, text], at) => {
        if (!string) return;
        const words = text.split(/\s+/).filter(Boolean);
        if (words.length !== 1) {
            if (text.split(/[\s;&|()]+/).some(starts)) texts.push(text);
            return;
        }
        if (!starts(words[0])) return;
        if (isGitExecutable(words[0])) words[0] = 'git';
        for (let next = at + 1; next < pieces.length && words.length < 64; next += 1) {
            if (pieces[next][0]) words.push(pieces[next][1]);
            // The words can stand in a list of their own: { args: [ ... ] }, p.arguments = [ ... ], c( ... ).
            else if (!/^[\s,;[{]*(?:[\w.]+\s*[:=(])?[\s[]*$/.test(pieces[next][1])) break;
        }
        if (words.length > 1) texts.push(words.map(quoteShellWord).join(' '));
    });
    return unique(texts);
}

// The strings of a program's code and the code between them, in order, each as [string, text].
// A quote pairs with the next one like it on its line. A string between three quotes runs over
// lines, each line of it a string, and the quotes inside it are text.
export function codePieces(code) {
    const pieces = [];
    let block = null;
    for (const line of code.split('\n')) {
        let at = 0;
        if (block) {
            const end = line.indexOf(block);
            pieces.push([true, line.slice(0, end < 0 ? line.length : end)]);
            if (end < 0) continue;
            at = end + 3;
            block = null;
        }
        let from = at;
        for (; at < line.length; at += 1) {
            const quote = line[at];
            if (quote !== "'" && quote !== '"' && quote !== '`') continue;
            if (at > from) pieces.push([false, line.slice(from, at)]);
            const triple = quote !== '`' && line.startsWith(quote.repeat(3), at) ? quote.repeat(3) : null;
            let end = triple ? line.indexOf(triple, at + 3) : at + 1;
            if (!triple) while (end < line.length && line[end] !== quote) end += line[end] === '\\' ? 2 : 1;
            pieces.push([true, line.slice(at + (triple ? 3 : 1), end < 0 ? line.length : end)]);
            if (end < 0) block = triple;
            at = end < 0 ? line.length : end + (triple ? 2 : 0);
            from = at + 1;
        }
        if (line.length > from) pieces.push([false, line.slice(from)]);
        pieces.push([false, '\n']);
    }
    return pieces;
}

function interpretedArgumentCommitInvocation(code, args, initialCwd) {
    if (!/\b(?:argv|child_process|exec|popen|spawn|subprocess|system)\b/.test(code)) return null;
    return literalCommitDetails(args.join(' '), initialCwd);
}

function literalCommitDetails(value, initialCwd) {
    const fragments = String(value || '')
        .split(/[\s'"`,;()[\]{}]+/)
        .filter(Boolean);
    return indirectCommitDetails(['literal', ...fragments], initialCwd, true);
}

function indirectCommitDetails(words, initialCwd, allowImplicitGit = false) {
    const fragments = words.slice(1).flatMap((word) => word.split(/\s+/).filter(Boolean));
    const commit = fragments.findIndex((word) => /^commit(?:[\s,]|$)/.test(word));
    if (commit < 0) return null;
    const git = fragments.findIndex((word, index) => (
        index < commit && isGitExecutable(word.replace(/^\(+/, '').replace(/\)+$/, ''))
    ));
    if (git < 0 && !allowImplicitGit) return null;
    let cwd = initialCwd;
    let targetUncertain = git < 0;
    let pathDialectUncertain = false;
    let explicitTargetOption = false;
    let forceTargetUncertain = false;
    const beforeCommit = fragments.slice(0, commit);
    const env = beforeCommit.findIndex((candidate, index) => (
        index < git && shellExecutable(candidate.replace(/^\(+/, '')) === 'env'
    ));
    for (let index = 0; index < beforeCommit.length; index++) {
        const word = beforeCommit[index].replace(/^\(+/, '');
        let path = null;
        if (word === 'cd' && beforeCommit[index + 1]) {
            path = beforeCommit[++index].replace(/\)+$/, '');
        } else if (
            env >= 0
            && index > env
            && index < git
            && (word === '-C' || word === '--chdir')
            && beforeCommit[index + 1]
        ) {
            explicitTargetOption = true;
            path = beforeCommit[++index].replace(/\)+$/, '');
        } else if (env >= 0 && index > env && index < git && word.startsWith('--chdir=')) {
            explicitTargetOption = true;
            path = word.slice('--chdir='.length).replace(/\)+$/, '');
        } else if (env >= 0 && index > env && index < git && word.startsWith('-C') && word.length > 2) {
            explicitTargetOption = true;
            path = word.slice(2).replace(/\)+$/, '');
        } else if (index > git && word === '-C' && beforeCommit[index + 1]) {
            explicitTargetOption = true;
            path = beforeCommit[++index].replace(/\)+$/, '');
        } else if (index > git && word.startsWith('-C') && word.length > 2) {
            explicitTargetOption = true;
            path = word.slice(2).replace(/\)+$/, '');
        } else if (index > git && (
            word === '--git-dir'
            || word === '--work-tree'
        ) && beforeCommit[index + 1]) {
            explicitTargetOption = true;
            forceTargetUncertain = true;
            index += 1;
        } else if (index > git && (
            word.startsWith('--git-dir=')
            || word.startsWith('--work-tree=')
        )) {
            explicitTargetOption = true;
            forceTargetUncertain = true;
        }
        if (path === null) continue;
        // A piece of a line in a word keeps the quotes of that line: -C "sub". Half a quote is
        // a path with a blank in it.
        path = path.replace(/^(["'])(.*)\1$/, '$2');
        if (shellPathHasExpansion(path) || /["']/.test(path)) {
            targetUncertain = true;
            continue;
        }
        pathDialectUncertain ||= shellPathIsAmbiguous(path);
        cwd = resolveShellPath(cwd, path);
    }
    return {
        cwd,
        targetUncertain: targetUncertain || forceTargetUncertain,
        pathDialectUncertain,
        explicitTargetOption,
    };
}

function isAssignment(token) {
    return typeof token === 'string' && /^[A-Za-z_][A-Za-z0-9_]*=/.test(token);
}

function updatePersistentEnvironment(words, risks, ifsCopy) {
    if (!words.length) return true;
    if (words.every(isAssignment)) {
        for (const name of assignmentRiskNames(words, ifsCopy)) risks.add(name);
        return true;
    }
    if (['declare', 'export', 'local', 'readonly', 'typeset'].includes(words[0])) {
        const declarations = words.slice(1).flatMap((word) => {
            if (isAssignment(word)) return [word];
            if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(word)) return [`${word}=<declared>`];
            return [];
        });
        for (const name of assignmentRiskNames(declarations, ifsCopy)) risks.add(name);
        return true;
    }
    if (words[0] === 'unset') {
        // Unset, a variable injects nothing. Without these Git reads another config, or another
        // program answers to its name.
        for (const word of words.slice(1)) {
            const name = word.toUpperCase();
            if (name === 'PATH' || gitConfigEnvName(name)) risks.add(name);
        }
        return true;
    }
    return false;
}

// The names that hold a copy of IFS and nothing else: put back from one, IFS has no value it
// did not have. A copy in single quotes is the text $IFS.
function ifsCopies(text) {
    const copy = /(?<![\w$])([A-Za-z_]\w*)=("?)\$(?:IFS|\{IFS\})\2(?![^\s;&|()<>])/g;
    const others = namesSetIn(text.replace(copy, ''));
    return new Set([...text.matchAll(copy)].map(([, name]) => name).filter((name) => !others.has(name)));
}

// An assignment that can inject arbitrary Git config can set core.hooksPath, so
// it can remove every managed hook. Named at the key level so both the
// assignment list and the already-computed risk names can ask the same question.
function gitConfigEnvName(key) {
    if (key === 'GIT_CONFIG_PARAMETERS' || key === 'GIT_CONFIG_COUNT') return true;
    if (/^GIT_CONFIG_(?:KEY|VALUE)_\d+$/.test(key)) return true;
    if ([
        'GIT_CONFIG', 'GIT_CONFIG_GLOBAL', 'GIT_CONFIG_SYSTEM', 'GIT_CONFIG_NOSYSTEM',
    ].includes(key)) return true;
    return ['HOME', 'XDG_CONFIG_HOME'].includes(key);
}

function gitConfigAssignmentsBypass(assignments) {
    return assignments.some((assignment) => {
        const separator = assignment.indexOf('=');
        return gitConfigEnvName(assignment.slice(0, separator).toUpperCase());
    });
}

// A command as it runs with these risky variables set around it.
function inEnvironment(candidate, names) {
    if (!names.length) return candidate;
    return {
        ...candidate,
        bypassHooks: true,
        hooksPathOverride: candidate.hooksPathOverride || names.some(gitConfigEnvName),
        environmentRisk: unique([...(candidate.environmentRisk || []), ...names]),
        targetEnvironmentRisk: candidate.targetEnvironmentRisk || hasCrossTargetEnvironmentRisk(names, 'git'),
    };
}

// Whether an assignment gives Git a hooks path, or a file that can hold one, by name.
function takesHooksAway(assignment) {
    const separator = assignment.indexOf('=');
    const name = assignment.slice(0, separator);
    const value = assignment.slice(separator + 1);
    if (/^GIT_CONFIG_KEY_\d+$/.test(name)) return !dynamicConfigKey(value) && hooksPathOverrideConfig(value);
    return name === 'GIT_CONFIG_PARAMETERS' && /core\.hookspath|include\.path|includeif\./i.test(value);
}

const EDITOR_VARIABLES = new Set(['EDITOR', 'GIT_EDITOR', 'GIT_SEQUENCE_EDITOR', 'VISUAL']);

// An editor named as a program on the PATH, or the no-ops true and :, with flags
// such as --wait. It edits a message or a todo list and the hooks run after it,
// and its value is read as a command line like any other (COMMAND_ENVIRONMENT).
// A path, a quote, a substitution or a script of its own is not plain.
const PLAIN_EDITORS = new Set([
    ':', 'cat', 'code', 'cursor', 'ed', 'emacs', 'emacsclient', 'hx', 'mate', 'nano', 'nvim',
    'pico', 'subl', 'true', 'vi', 'view', 'vim', 'zed',
]);

function plainEditor(value) {
    const [program, ...flags] = String(value).trim().split(/\s+/);
    return PLAIN_EDITORS.has(program) && flags.every((flag) => /^-{1,2}[A-Za-z][A-Za-z-]*$/.test(flag));
}

const RUNTIME_ASSIGNMENTS = new Set([
    'BASH_ENV', 'CDPATH', 'DOTNET_STARTUP_HOOKS', 'EDITOR', 'ENV',
    'GIT_ALTERNATE_OBJECT_DIRECTORIES', 'GIT_COMMON_DIR', 'GIT_DIR', 'GIT_EDITOR',
    'GIT_EXEC_PATH', 'GIT_INDEX_FILE', 'GIT_OBJECT_DIRECTORY', 'GIT_SEQUENCE_EDITOR',
    'GIT_WORK_TREE', 'GNUMAKEFLAGS', 'GOCACHEPROG', 'GOFLAGS', 'IFS',
    'JAVA_TOOL_OPTIONS', 'JDK_JAVA_OPTIONS', 'LD_LIBRARY_PATH', 'LD_PRELOAD',
    'MAKEFILES', 'MAKEFLAGS', 'NODE_OPTIONS', 'NODE_PATH',
    'NODE_REPL_EXTERNAL_MODULE', 'NPM_CONFIG_CALL', 'NPM_CONFIG_SCRIPT_SHELL',
    'NPM_CONFIG_SHELL_MODE', 'NPM_CONFIG_USERCONFIG', 'PATH', 'PERL5DB',
    'PERL5OPT', 'PHPRC', 'PHP_INI_SCAN_DIR', 'PYTHONINSPECT', 'PYTHONSTARTUP',
    'RAKEOPT', 'RUBYOPT', 'SHELLOPTS', 'VISUAL', 'ZDOTDIR', '_JAVA_OPTIONS',
]);

const CROSS_TARGET_ASSIGNMENTS = new Set([
    'BASH_ENV', 'CDPATH', 'ENV', 'GIT_COMMON_DIR', 'GIT_DIR', 'GIT_EXEC_PATH',
    'GIT_WORK_TREE', 'HOME', 'ZDOTDIR',
    'LD_LIBRARY_PATH', 'LD_PRELOAD',
]);

function hasCrossTargetEnvironmentRisk(names, executable) {
    return names.some((name) => (
        CROSS_TARGET_ASSIGNMENTS.has(name)
        || name.startsWith('DYLD_')
        || (name === 'PATH' && canResolveGitAlias(executable))
    ));
}

// ifsCopy tells whether a name holds a copy of IFS and nothing else.
function assignmentRiskNames(assignments, ifsCopy = () => false) {
    const risky = [];
    for (const assignment of assignments) {
        const separator = assignment.indexOf('=');
        const key = assignment.slice(0, separator).toUpperCase();
        const value = assignment.slice(separator + 1);
        if (EDITOR_VARIABLES.has(key) && plainEditor(value)) continue;
        // Blanks alone split no word where the IFS a shell starts with does not.
        if (key === 'IFS' && (/^[ \t\n]*$/.test(value) || ifsCopy(/^\$\{?(\w+)\}?$/.exec(value)?.[1]))) continue;
        if (
            RUNTIME_ASSIGNMENTS.has(key)
            || key.startsWith('DYLD_')
            || gitConfigAssignmentsBypass([assignment])
        ) risky.push(key);
    }
    return unique(risky);
}

export function unique(values) {
    return [...new Set(values)];
}

// Minimal shell tokenizer for recognizing Git commands without executing or
// expanding them. It preserves whitespace inside quotes and handles ordinary
// backslash escapes; shell expansion remains intentionally out of scope.
// limit stops it early for a caller that needs only the first words.
// escape off reads a backslash outside quotes as an ordinary character, as
// PowerShell and cmd do: it separates directories there.
// An unquoted $( ), ${ } or backtick substitution is one word with the blanks in it, as a
// POSIX shell cuts it: $(brew --prefix)/bin/env is the program env. One that does not close
// keeps no blank, so no word after it is hidden in it, and cmd hands $(a b) on as two words.
export function shellWords(s, limit = Infinity, { escape = true } = {}) {
    const out = [];
    let word = '';
    let started = false;
    let quote = '';
    let escaped = false;
    // What is open, innermost last: ( for $( and a subshell in it, { for ${, and a backtick.
    const open = [];
    // Where the blanks kept so far stand in the word, until what holds them closes.
    let kept = [];
    let previous = '';
    // A $( ) that holds a case statement, from its ( to its end: the ) of a pattern closes nothing there.
    const held = escape && s.includes('$(') && /\bcase\b/.test(s)
        ? new Map(substitutionSpans(s).filter((span) => span.inner !== null && s[span.start] === '$').map((span) => [span.start + 1, span.end - 1]))
        : null;
    let heldFrom = -1;
    let heldTo = -1;
    let next = 0;
    for (const c of s) {
        const before = previous;
        previous = '';
        const at = next;
        next += c.length;
        if (held && at > heldTo && held.has(at)) {
            heldFrom = at;
            heldTo = held.get(at);
        }
        if (escaped) {
            // A backslash-newline outside single quotes is a shell line
            // continuation: drop both characters instead of folding the newline
            // into the word. Folding it would split a flag/config key (e.g.
            // `--no-\<LF>verify` or `core.hook\<LF>sPath`) and hide a bypass.
            if (c === '\n') {
                escaped = false;
            } else {
                // Inside double quotes, POSIX shells preserve a backslash
                // unless it escapes $, `, ", or another backslash. Keeping it
                // here is load-bearing for native Windows target paths.
                if (quote === '"' && !['$', '`', '"', '\\'].includes(c)) word += '\\';
                word += c;
                started = true;
                escaped = false;
            }
        } else if (c === '\\' && quote !== "'" && escape) {
            escaped = true;
        } else if (quote) {
            if (c === quote) quote = '';
            else {
                word += c;
                started = true;
            }
        } else if (c === "'" || c === '"') {
            started = true;
            quote = c;
        } else if (/\s/.test(c)) {
            if (open.length) {
                kept.push(word.length);
                word += c;
            } else if (started) {
                out.push(word);
                if (out.length >= limit) return out;
                word = '';
                started = false;
            }
        } else {
            if (escape && !(at > heldFrom && at < heldTo)) {
                const inside = open.at(-1);
                if (c === '`') {
                    if (inside === '`') open.pop();
                    else open.push(c);
                } else if ((c === '(' || c === '{') && before === '$') open.push(c);
                else if (c === '(' && inside === '(') open.push(c);
                else if ((c === ')' && inside === '(') || (c === '}' && inside === '{')) open.pop();
                if (!open.length) kept = [];
                previous = c;
            }
            word += c;
            started = true;
        }
    }
    if (escaped) {
        word += '\\';
        started = true;
    }
    // The blanks of a substitution that never closed cut its word after all.
    let from = 0;
    for (const at of kept) {
        if (at > from) out.push(word.slice(from, at));
        from = at + 1;
    }
    if (from) {
        word = word.slice(from);
        started = word.length > 0;
    }
    if (started) out.push(word);
    return out;
}
