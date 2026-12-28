import { homedir } from 'node:os';
import { basename, isAbsolute, resolve } from 'node:path';

// Each nested payload (sh -c, rebase --exec, a command-valued variable) is
// parsed again. Real commands nest a few levels; past this many the line is
// refused rather than read, before deep nesting exhausts the stack.
export const MAX_PARSE_DEPTH = 16;

// How deep substitutions and expansions may nest inside quotes before the text
// is given up on as unreadable, ahead of the stack.
const MAX_NESTING = 64;

// How quotes read each character of a text: BARE outside them, SINGLE or DOUBLE for a quote
// mark and what is between two of them, ESCAPED for a backslash and the character after it.
// A substitution inside "..." is text here. Every splitter below reads quotes through this.
const BARE = 0;
export const SINGLE = 1;
export const DOUBLE = 2;
export const ESCAPED = 3;

// Where a text expands something: a $ at the end of a pattern, as in "zsh$", expands nothing.
export const EXPANDS = /\$[\w{(@*#?!$=~^-]|`/;

// A command substitution, not the arithmetic of $(( )), which only makes a number.
export const COMMAND_SUBSTITUTION = /\$\((?!\()|`/;

// Where a line expands a name and does nothing to its value. zsh reads on after $NAME:h and $NAME[1],
// and takes a = ~ or ^ in front of the name for how the value is cut or matched: $=NAME, ${~NAME}.
const PLAIN_EXPANSION = /\$(?:[=~^]*([A-Za-z_]\w*)(?!\w|:[A-Za-z]|\[)|\{[=~^]*([A-Za-z_]\w*)\})/g;

// eval, source or . where a command starts runs text the parser never sees.
// A newline starts a command too, so the blanks after a separator never need
// to cross one; letting them do so made a run of blank lines quadratic.
export const SOURCED_COMMAND = /(?:^|[\n;&|(])[^\S\n]*(?:eval|source|\.)\s/;

// name () { and function name {, the two ways a shell defines a function. A
// word before {, as in echo {} > f.json, is an ordinary command.
// A function's name in front of its body, after what opens a group: f() { ls; }, my-f () (ls),
// (function f { ls; }). In zsh the name can be left out, and the function runs at once.
const FUNCTION_NAME = /((?:[\s({]|(?:!|do|else|then|time)(?=\s)|(?:case\s+[^\s()]+\s+(?:in|\{)\s+)?[^\s(){};&|<>"'$`=]+\)(?=\s))*)(?:function(?=[\s({])(?:\s+[^\s(){};&|<>"'$`=]+)*(?:\s*\(\s*\))?|[^\s(){};&|<>"'$`=]+\s*\(\s*\))\s*/gy;
// NAME=value words where a word begins, and the command word after them on the line, if any.
export const ASSIGNMENTS_BEFORE = /(?<![^\s;&|(){}])((?:[A-Za-z_]\w*=[^\s;&|()`]*[^\S\n]*)+)([^\s;&|()`]+)?/g;
export const SHELL_FUNCTION = /(?:^|[;&\n(){!]|(?<![\w-])(?:then|do|else|time)\s)[^\S\n]*(?:function\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s*\(\s*\))?|([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*\))\s*\{/;

export const READ_ONLY_SHELL_COMMANDS = new Set(['echo', 'printf', 'pwd', 'test', 'true', '[']);

export const SHELL_CONTROL_PREFIXES = new Set([
    '!', 'if', 'then', 'elif', 'else', 'while', 'until', 'do',
]);

export const SHELL_CONTROL_WORDS = new Set([
    ...SHELL_CONTROL_PREFIXES,
    'case', 'esac', 'fi', 'for', 'function', 'done', 'select',
]);

export const SHELL_CONTROL_DECLARATIONS = new Set([
    'case', 'done', 'esac', 'fi', 'for', 'function', 'select',
]);

export const OPENS_COMPOUND = new Set(['case', 'for', 'foreach', 'if', 'select', 'until', 'while']);
export const INSIDE_COMPOUND = new Set(['do', 'elif', 'else', 'then']);
export const LOOP_WORDS = new Set(['for', 'foreach', 'repeat', 'select', 'until', 'while']);

export const CURRENT_SHELL_MUTATORS = new Set([
    '.', 'alias', 'autoload', 'enable', 'eval', 'hash', 'rehash', 'setopt',
    'source', 'unalias', 'unfunction',
]);

// A cd is left out: where time is a program, as in some sh, the line stays where it is.
const CHANGES_THE_SHELL = new Set([
    ...CURRENT_SHELL_MUTATORS, 'declare', 'export', 'local', 'mapfile', 'printf', 'read', 'readarray', 'readonly',
    'set', 'shift', 'trap', 'typeset', 'unset',
]);

export function createLexMemo() {
    return {
        quotingRead: [null, null],
        constructEnds: { text: '', ends: new Map() },
        arithmeticReaders: { text: '', readers: new Map() },
    };
}

// Per-parse state isolated to a single parseGit() call so an aborted parse
// (for example via vm.Script timeout, which skips finally blocks) never leaks
// partial depth, variable, or memo state into subsequent parses.
export function createParseContext(cmd = '', initialCwd = '') {
    return {
        parseDepth: 0,
        parseCalls: 0,
        writtenInLine: new Map(),
        valuesAround: null,
        spelledAround: null,
        writtenInSecond: new Set(),
        writtenOut: new Set(),
        outerLine: String(cmd ?? ''),
        outerCwd: String(initialCwd ?? ''),
        shownInLine: new Map(),
        spelledFinds: new Set(),
        cutOfLine: null,
        cutOnLine: null,
        writtenAway: null,
        groupsAreGlobs: false,
        memo: createLexMemo(),
        findRead: new WeakMap(),
    };
}

export function unique(values) {
    return [...new Set(values)];
}

// Whether the patterns occur in this order in text. Each search starts where
// the last one ended; one regex with [^;&\n]* between them was cubic.
export function inOrder(text, patterns) {
    let rest = text;
    for (const pattern of patterns) {
        const found = pattern.exec(rest);
        if (!found) return false;
        rest = rest.slice(found.index + found[0].length);
    }
    return true;
}

export function isAssignment(token) {
    return typeof token === 'string' && /^[A-Za-z_][A-Za-z0-9_]*=/.test(token);
}

export function quoteShellWord(word) {
    return `'${String(word).replace(/'/g, "'\\''")}'`;
}

// A word with each expansion the second reading writes out as a mark that no name matches. A
// path is asked about in lower case, so the names in it are looked up in that spelling too.
export function withoutWrittenOut(word, lowered = false, writtenOut = null) {
    if (!writtenOut?.size) return word;
    return word.replace(PLAIN_EXPANSION, (all, bare, braced) => (
        writtenOut.has(bare ?? braced) || (lowered && writtenOut.has(`\0${bare ?? braced}`)) ? '\0' : all
    ));
}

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

export function shellPathHasExpansion(path) {
    return /[$`*?\[\]{}]/.test(String(path || ''));
}

export function cdpathMayRedirect(path) {
    const value = String(path || '');
    return Boolean(process.env.CDPATH)
        && value.length > 0
        && !isAbsolute(value)
        && !/^\.\.?(?:[\\/]|$)/.test(value)
        && !value.startsWith('~');
}

export function resolveShellPath(cwd, path) {
    if (!path || path === '~') return homedir();
    if (path.startsWith('~/')) return resolve(homedir(), path.slice(2));
    return resolve(cwd, path);
}

function namesAimhoomanInner(word, depth) {
    if (depth >= 16) return false;
    const text = String(word ?? '');
    // A substitution that prints where the program is stands for it: $(which aimhooman).
    const printed = /^(?:\$\(([^]*)\)|`([^`]*)`)$/.exec(text);
    if (printed) return shellWords(printed[1] ?? printed[2]).some((part) => namesAimhoomanInner(part, depth + 1));
    return /^aimhooman(?:@\S*)?(?:\.(?:[cm]?js|cmd|bat|ps1|exe))?$/i.test(text.replace(/\\/g, '/').split('/').at(-1));
}

export function namesAimhooman(word) {
    return namesAimhoomanInner(word, 0);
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

export function quoting(text, escape = true, memo = null) {
    const store = memo ?? createLexMemo();
    const last = store.quotingRead[Number(escape)];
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
    store.quotingRead[Number(escape)] = { text, marks };
    return marks;
}

// Whether "..." holds a substitution that starts at text[at], whose marks are given.
export function substitutesInQuotes(text, at, marks) {
    return marks[at] === DOUBLE && (text[at] === '`' || (text[at] === '$' && text[at + 1] === '('));
}

// Whether the | at text[at] belongs to >|, a redirect that overrides noclobber.
export function isNoclobber(text, at, marks) {
    return text[at] === '|' && text[at - 1] === '>' && !marks[at - 1];
}

// Whether the shell expands anything in a text: a $ in '...' or behind a backslash is a character.
export function expandsOutsideQuotes(text, memo = null) {
    if (!EXPANDS.test(text)) return false;
    const marks = quoting(text, true, memo);
    return [...text.matchAll(/[$`]/g)].some(({ index }) => marks[index] !== SINGLE && marks[index] !== ESCAPED && EXPANDS.test(text.slice(index, index + 2)));
}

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

export function normalizeAnsiCQuotes(command, memo = null) {
    const text = String(command ?? '');
    if (!text.includes("$'")) return text;
    const store = memo ?? createLexMemo();
    const context = arithmeticReader(text, (line, at, s) => contextEnd(line, at, s), contextEnd, store);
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
export function stripShellComments(text, memo = null) {
    if (!/#|\\\n/.test(text)) return text;
    const store = memo ?? createLexMemo();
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
            end = closingArithmetic(text, i + 2, 0, store);
            // No arithmetic has a blank behind such a #. A shell without (( )), as dash is, reads two
            // subshells there and a comment in them.
            if (end >= 0 && /(?:^|[\s(])#\s/.test(text.slice(i + 2, end))) {
                budget -= end - i;
                end = null;
            }
        } else if (budget > 0) end = contextEnd(text, i, store);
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

export function calledFunctionBody(text) {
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

// Two short forms of bash, zsh and ksh written out: a |& b is a 2>&1 | b, and $(<file) prints the
// file as $(cat file) does.
const SHORT_FORM = /\|&(?![&>])|\$\(\s*<\s*(?=(?:[^\s()<>|;&"'`\\]|"[^"`\\]*"|'[^']*')+\s*\))/g;
function withShortForms(text, memo = null) {
    if (!text.includes('|&') && !/\$\(\s*</.test(text)) return text;
    const marks = quoting(text, true, memo);
    return text.replace(SHORT_FORM, (all, at) => {
        if (marks[at] === SINGLE || marks[at] === ESCAPED) return all;
        if (all !== '|&') return '$(cat ';
        return marks[at] || text[at - 1] === '|' ? all : ' 2>&1 |';
    });
}

// chdir where a command starts. It is cd in zsh and in cmd, and no command in bash, so what
// follows may run in either place: cd -L is read as going there without being sure of it.
export const CHDIR = /((?:^|[;&|(){!\n]|\b(?:do|elif|else|if|then|time(?:[^\S\n]+-p)?|until|while)[^\S\n])[^\S\n]*)chdir(?=[\s;&|)]|$)/gi;

// The line as every check reads it: a heredoc in the place of a word, no comments and no
// backslash-newlines, and $'...' decoded.
export function normalizeShellLine(command, memo = null) {
    const store = memo ?? createLexMemo();
    return withShortForms(
        normalizeAnsiCQuotes(
            stripShellComments(
                withPrintedTexts(
                    inlineHeredocs(joinOpenerContinuations(String(command ?? '')), store),
                    store,
                ),
                store,
            ),
            store,
        ),
        store,
    );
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
function inlineHeredocs(text, memo = null) {
    if (!text.includes('<<')) return text;
    const store = memo ?? createLexMemo();
    const closing = arithmeticReader(text, (line, at, s) => closingArithmetic(line, at, 0, s), closingArithmetic, store);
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
        let end = contextEnd(text, i, store);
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
                const value = heredocWord(text.slice(at, body.end), operator, store);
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
function withPrintedTexts(text, memo = null) {
    if (!text.includes('<<') || !text.includes('"$(')) return text;
    const store = memo ?? createLexMemo();
    let out = '';
    let copied = 0;
    for (const span of substitutionSpans(text, true, store)) {
        const word = span.inner?.includes('<<') && span.opened === span.start - 1 && text[span.end] === '"'
            ? PRINTS_ITS_TEXT.exec(inlineHeredocs(span.inner, store))?.[1] : null;
        if (!word) continue;
        out += text.slice(copied, span.opened) + word;
        copied = span.end + 1;
    }
    return out + text.slice(copied);
}

// A heredoc's body as one word, and the rest of it from an expansion on that cannot be read.
// Where it expands it reads as text in double quotes does, except that a " is a character of it.
function heredocWord(body, { quoted, dash }, memo = null) {
    // <<- drops the tabs a line starts with, but not those of a line the one before runs on into.
    const tabs = quoted ? /^\t+/gm : /\\\n\t*|\\.|^\t+/gm;
    const text = (dash ? body.replace(tabs, (found) => (found[0] === '\t' ? '' : found)) : body).replace(/\n$/, '');
    if (quoted) return { word: `'${text.replaceAll("'", "'\\''")}'`, rest: '' };
    let out = '';
    for (let i = 0; i < text.length; i += 1) {
        const char = text[i];
        const end = nestedConstructEnd(text, i, 0, true, memo);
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
function contextEnd(text, at, memo = null) {
    if (text[at] === '$' && text[at + 1] === "'") return closingAnsiC(text, at + 2);
    if ((text[at] === '<' || text[at] === '>') && text[at + 1] === '(') return closingParen(text, at + 2, 0, memo);
    return quotedEnd(text, at, 0, memo) ?? nestedConstructEnd(text, at, 0, false, memo);
}

export function endsInQuote(text, memo = null) {
    const store = memo ?? createLexMemo();
    for (let i = 0; i < text.length; i += 1) {
        const end = text[i] === '\\' ? i + 1 : quotedEnd(text, i, 0, store);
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
function nestedConstructEnd(text, at, nesting = 0, inDouble = false, memo = null) {
    if (text[at] === '`') return closingBacktick(text, at + 1);
    if (text[at] !== '$') return null;
    if (text[at + 1] === '{') return closingBrace(text, at + 2, inDouble, nesting + 1, memo);
    if (text[at + 1] !== '(') return null;
    const store = memo ?? createLexMemo();
    if (!madeFor(store.constructEnds, text)) store.constructEnds = { text, ends: new Map() };
    const { ends } = store.constructEnds;
    if (!ends.has(at)) {
        const arithmetic = text[at + 2] === '(' ? closingArithmetic(text, at + 3, nesting + 1, store) : -1;
        ends.set(at, arithmetic < 0 ? closingParen(text, at + 2, nesting + 1, store) : arithmetic);
    }
    return ends.get(at);
}

// The index where what a quote mark or a backslash at text[at] opens ends: the mark that
// closes it, or the character the backslash escapes. -1 when it never closes, null for any
// other character. What is inside "..." is read with the substitutions in it.
function quotedEnd(text, at, nesting = 0, memo = null) {
    if (text[at] === '\\') return at + 1;
    if (text[at] === "'") return text.indexOf("'", at + 1);
    return text[at] === '"' ? closingQuote(text, at + 1, nesting, memo) : null;
}

// The index of the " that closes a double-quoted string whose text starts at
// `from`, or -1. "$(echo "it's")" is one string, not a string, a word and an open
// single quote.
function closingQuote(text, from, nesting = 0, memo = null) {
    if (nesting > MAX_NESTING) return -1;
    for (let i = from; i < text.length; i += 1) {
        const char = text[i];
        if (char === '\\') {
            i += 1;
            continue;
        }
        if (char === '"') return i;
        const end = nestedConstructEnd(text, i, nesting, true, memo);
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
function closingBrace(text, from, inDouble, nesting = 0, memo = null) {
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
        let end = quotedEnd(text, i, nesting + 1, memo) ?? nestedConstructEnd(text, i, nesting, inDouble, memo);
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
function closingArithmetic(text, from, nesting = 0, memo = null) {
    if (nesting > MAX_NESTING) return -1;
    let depth = 2;
    for (let i = from; i < text.length; i += 1) {
        const char = text[i];
        if (char === '\n') return -1;
        // Only these start something: a call for every other character is most of the work.
        let end = null;
        if (char === '\\' || char === "'" || char === '"' || char === '`' || char === '$') {
            end = quotedEnd(text, i, nesting + 1, memo) ?? nestedConstructEnd(text, i, nesting, false, memo);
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
function budgetedReader(read, closing, memo) {
    let budget = 8 * read.text.length + 256;
    const ends = new Map();
    return (from) => {
        if (ends.has(from)) return ends.get(from);
        if (budget <= 0) return -1;
        // The string of the pass that asked last, as its other calls have it.
        const end = closing(read.text, from, memo);
        if (end < 0) budget -= read.text.length - from;
        ends.set(from, end);
        return end;
    };
}

// Every pass over a text asks about the same openers, so the passes share one reader, with its
// answers and its budget, for the text last read. The key tells the readers of a text apart.
function arithmeticReader(text, closing = (line, at, s) => closingArithmetic(line, at, 0, s), key = closing, memo = null) {
    const store = memo ?? createLexMemo();
    if (!madeFor(store.arithmeticReaders, text)) store.arithmeticReaders = { text, readers: new Map() };
    const read = store.arithmeticReaders;
    if (!read.readers.has(key)) read.readers.set(key, budgetedReader(read, closing, store));
    return read.readers.get(key);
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
function closingTest(text, from, memo = null) {
    for (let i = from; i < text.length && text[i] !== ';'; i += 1) {
        const end = quotedEnd(text, i, 0, memo) ?? nestedConstructEnd(text, i, 0, false, memo);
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
export function separateGroups(text, groups = [], memo = null) {
    if (!/[)}]|\]\]|\b(?:done|esac|fi)\b/.test(text)) return text;
    const store = memo ?? createLexMemo();
    const construct = arithmeticReader(text, (line, at, s) => nestedConstructEnd(line, at, 0, false, s), nestedConstructEnd, store);
    const arithmetic = arithmeticReader(text, (line, at, s) => closingArithmetic(line, at, 0, s), closingArithmetic, store);
    const test = arithmeticReader(text, closingTest, closingTest, store);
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
            const quoted = quotedEnd(text, at, 0, store);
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
export function maskPatterns(text) {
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
function plainArithmeticCommand(body, inFor, memo = null) {
    const spans = substitutionSpans(body, true, memo);
    const parts = maskSubstitutions(body, spans, '0').split(inFor ? ';' : '\0');
    if (!parts.every((part) => (inFor && !part.trim()) || isPlainArithmetic(part))) return null;
    const words = ['0', ...spans.map((span) => body.slice(span.start, span.end))].join(' ');
    return inFor ? `i in ${words}\n` : `(${words})`;
}

// Whether a shell can take the text of a $(( )) for commands: two words stand side by side in
// it, which no arithmetic has, and a parenthesis, in a quote or after a case pattern, which the
// shells pair in more than one way. Without one it is arithmetic to all of them, if a wrong one.
function mayHoldCommands(body, memo = null) {
    const text = maskSubstitutions(body, substitutionSpans(body, true, memo), '0');
    return /[()]/.test(text) && /[\w"'})]\s+["'\w$({]/.test(text);
}

// The line with each plain $(( )) in it replaced by a variable's expansion: a value
// the shell makes of it, and one no path, option or Git subcommand it sits in can be
// read from (git -C g$((0)) is not the directory g000000). A single-quoted one is
// text and is left alone.
export function maskPlainArithmetic(text, memo = null) {
    if (!text.includes('((')) return text;
    const store = memo ?? createLexMemo();
    let doubled = MAX_NESTING;
    const closing = arithmeticReader(text, (line, at, s) => closingArithmetic(line, at, 0, s), closingArithmetic, store);
    const closingCommand = arithmeticReader(text, (line, at, s) => closingParen(line, at, 0, s), closingParen, store);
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
            } else if (inner > 0 && (text[inner + 1] !== ')' || mayHoldCommands(text.slice(i + 3, inner), store)) && closingCommand(i + 2) > 0) {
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
                const plain = plainArithmeticCommand(text.slice(i + 2, inner), /\bfor\s*$/.test(text.slice(Math.max(0, i - 16), i)), store);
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
function closingParen(text, from, nesting = 0, memo = null) {
    if (nesting > MAX_NESTING) return -1;
    const store = memo ?? createLexMemo();
    let depth = 1;
    // The depth of each case statement still open: a ) there ends a pattern and closes nothing.
    const cases = [];
    const braced = [];
    const pending = [];
    const arithmetic = arithmeticReader(text, (line, at, s) => closingArithmetic(line, at, nesting + 1, s), nesting + 1, store);
    const word = wordTracker();
    for (let i = from; i < text.length; i += 1) {
        const char = text[i];
        const start = i;
        if (char === '\\' && text[i + 1] === '\n') {
            i += 1;
            continue;
        }
        const quoted = char === '\\' || char === "'" || char === '"' ? quotedEnd(text, i, nesting + 1, store) : null;
        if (quoted !== null) {
            if (quoted < 0) return -1;
            i = quoted;
        } else if (char === '$' && text[i + 1] === "'") {
            const close = closingAnsiC(text, i + 2);
            if (close < 0) return -1;
            i = close;
        } else if (char === '`' || (char === '$' && (text[i + 1] === '{' || (text[i + 1] === '(' && text[i + 2] === '(')))) {
            const close = nestedConstructEnd(text, i, nesting, false, store);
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
export function substitutionSpans(text, posix = true, memo = null) {
    const store = memo ?? createLexMemo();
    const spans = [];
    let quote = '';
    // Where the double quote that is open was opened.
    let opened = -1;
    let arithmeticEnd = -1;
    const closing = arithmeticReader(text, (line, at, s) => closingArithmetic(line, at, 0, s), closingArithmetic, store);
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
        if (char === '$' && text[i + 1] === '{' && quote === '"' && closingBrace(text, i + 2, true, 0, store) < 0) {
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
        const close = closingParen(text, from, 0, store);
        if (close < 0) {
            spans.push({ start: i, end: text.length, inner: null, kind });
            break;
        }
        spans.push({ start: i, end: close + 1, inner: text.slice(from, close), kind, opened: quote ? opened : -1 });
        i = close;
    }
    return spans;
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
export function isBraceGroupToken(command, i) {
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

// The line with the ( ) and { } blanked: the guard reads what a group holds, so
// the group itself hides nothing.
export function blankGroups(text, memo = null) {
    const marks = quoting(text, true, memo);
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
export function maskHazardousSubstitutions(text, spans, posix) {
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
export function looseLine(text, spans, settled) {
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

// The line with every substitution that was read replaced by a plain word, to
// ask what else in it is opaque.
export function maskSubstitutions(text, spans, word = 'X') {
    let out = '';
    let at = 0;
    for (const span of spans) {
        if (span.inner === null || span.start < at) continue;
        out += `${text.slice(at, span.start)}${word}`;
        at = span.end;
    }
    return out + text.slice(at);
}

// Whether a word opens a compound command, which time runs as it runs a simple one.
export function opensCompound(word) {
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

// The units of a line without the name of a function in front of its body, which is read
// like any other group, and with the subshells each of them opens and ends. The parentheses of
// $( ), of a case pattern, an array or a glob are none.
export function commandUnits(text, posix, memo = null) {
    const store = memo ?? createLexMemo();
    const groups = [];
    if (posix) separateGroups(text, groups, store);
    let next = 0;
    return shellUnits(text, { escape: posix, memo: store }).map((unit) => {
        const functions = [];
        const body = unit.text.replace(FUNCTION_NAME, (all, lead) => {
            functions.push(...all.slice(lead.length).replace(/^function(?=[\s({])|\(\s*\)\s*$/g, '').match(/\S+/g) ?? []);
            return lead;
        });
        const subshells = shellSubshellState(body, store);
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

// The words of the command a unit runs, and the keywords in front of it: both ( if { ls and
// time (ls) run ls.
export function commandWords(input, text, { posix = true, memo = null } = {}) {
    // How many ( of the unit an ) of a later one closes, or below zero how many ) it holds that
    // close one of an earlier unit.
    const unclosed = posix ? shellSubshellState(text, memo).delta : 0;
    const read = withoutGrouping(input, unclosed, posix);
    // The ) of a case pattern closes none.
    const patterns = posix ? read.keywords.filter((word) => /^[^(]*\)$/.test(word)).length : 0;
    return patterns ? withoutGrouping(input, unclosed + patterns, posix) : read;
}

function withoutGrouping(input, unclosed, posix = true) {
    let { tokens, keywords } = unwrapShellControl(input);
    const open = { count: unclosed };
    tokens = stripCommandGrouping(tokens, open, posix);
    for (let round = 0; round < MAX_NESTING; round += 1) {
        const control = unwrapShellControl(tokens);
        if (!control.keywords.length) break;
        keywords = [...keywords, ...control.keywords];
        tokens = stripCommandGrouping(control.tokens, open, posix);
    }
    return { tokens, keywords };
}

// Whether a group opens in the middle of a command of the line, as in if [[ x ]] { ls } or
// (f() { ls; }): what is in it was read as arguments. The ( ) of a test only group its
// conditions: [[ ( -d a ) ]].
export function opensGroupLater(line, memo = null) {
    const store = memo ?? createLexMemo();
    const marks = quoting(line, true, store);
    const bare = line.replace(/[^]/g, (char, i) => (marks[i] ? 'X' : char)).replace(TEST_EXPRESSION, 'X');
    return commandUnits(bare, true, store).some((unit) => {
        const words = commandWords(shellWords(unit.text, Infinity, { memo: store }), unit.text, { memo: store }).tokens;
        return words[0] === 'function' || words.some((word) => /^\{$|^\(|(?<!=)\(\)/.test(word));
    });
}

// ( and { group commands without changing what the words inside run, so
// (git -c core.hooksPath=/dev/null commit) is that commit. The shell splits a parenthesis off a
// word and this tokenizer does not, so one glued to the first word is taken off, and at the end
// each ) that closes one, here or in an earlier unit: the subcommand of aimhooman uninstall) is
// uninstall. Behind a ( that a later unit closes, the ) of "$(cat x)" is the word's own. (( is
// arithmetic and stays. A lone } or ) only closes a group an earlier unit opened.
function stripCommandGrouping(tokens, open, posix = true) {
    // Positions, not slices: a line of nothing but ( made every slice copy the rest.
    let start = 0;
    let first = tokens[0];
    let parens = -open.count;
    let braces = 0;
    while (start < tokens.length) {
        if (first === '{') {
            braces += 1;
        } else if (!posix && first.startsWith('{')) {
            braces += 1;
            first = first.slice(1);
            if (first) continue;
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
    let tail;
    while ((braces > 0 || parens > 0) && end > 0) {
        const last = tail ?? words[end - 1];
        if (braces > 0 && last === '}') {
            end -= 1;
            braces -= 1;
            tail = undefined;
        } else if (braces > 0 && !posix && last.endsWith('}')) {
            braces -= 1;
            tail = last.slice(0, -1);
        } else if (parens > 0 && last === ')') {
            end -= 1;
            parens -= 1;
            tail = undefined;
        } else if (parens > 0 && last.endsWith(')')) {
            parens -= 1;
            tail = last.slice(0, -1);
        } else {
            break;
        }
    }
    words.length = end;
    if (tail !== undefined && end > 0) words[end - 1] = tail;
    return words;
}

// hasUnquotedPipe reports whether command contains a pipe `|` that is not
// `||`, outside of any quote. Used to decide whether the opaque-pipeline deny
// message should mention a pipe at all — the original message always named
// `| bash` even for commands with no pipe.
export function hasUnquotedPipe(command, memo = null) {
    const marks = quoting(command, true, memo);
    for (let i = 0; i < command.length; i += 1) {
        if (marks[i] || command[i] !== '|' || isNoclobber(command, i, marks)) continue;
        if (command[i + 1] !== '|') return true;
        i += 1;
    }
    return false;
}

export function shellUnits(s, { escape = true, memo = null } = {}) {
    const out = [];
    const marks = quoting(s, escape, memo);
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
export function inputRedirectTargets(text, { escape = true, memo = null } = {}) {
    const targets = [];
    const marks = quoting(text, escape, memo);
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

// The files the unquoted > and >> of a command write.
// Characters are compared in place: slicing the rest of a long line at each >
// made a run of >&2 quadratic.
export function redirectTargets(text, { escape = true, memo = null } = {}) {
    const targets = [];
    const marks = quoting(text, escape, memo);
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

// A unit without its redirections, which are the shell's: the command never gets
// them. Each is replaced by a space, so what is left reads as the words the command
// is given, wherever the operator sits. `git push --no-verify>/dev/null origin main`
// passes the same words as `git push --no-verify origin main`. An operator ends the
// word before it, and a leading &, the number or {name} that opens its word and the
// word after it belong to it. A quoted operator is an argument, and so is <( or >( .
export function withoutRedirections(text, escape = true, memo = null) {
    if (!/[<>]/.test(text)) return text;
    const store = memo ?? createLexMemo();
    let out = '';
    let quote = '';
    // Where the digits that make up the word so far start in out, and where a & that
    // can open &> is, each -1 when there is none.
    let digits = -1;
    let amp = -1;
    let star = -1;
    let boundary = true;
    const closing = escape ? arithmeticReader(text, (line, at, s) => closingArithmetic(line, at, 0, s), closingArithmetic, store) : null;
    for (let i = 0; i < text.length; i += 1) {
        const c = text[i];
        if (quote) {
            out += c;
            if (c === quote) quote = '';
            else if (escape && c === '\\' && quote === '"' && i + 1 < text.length) out += text[++i];
            continue;
        }
        if (c !== '<' && c !== '>') {
            // A < or > in arithmetic compares two numbers: $((1>2)), ((x < 3)).
            const arithmetic = !escape ? 0 : c === '$' && text[i + 1] === '(' && text[i + 2] === '('
                ? 3
                : c === '(' && text[i + 1] === '(' && boundary ? 2 : 0;
            const arithmeticEnd = arithmetic ? closing(i + arithmetic) : -1;
            if (arithmeticEnd >= 0) {
                out += text.slice(i, arithmeticEnd + 1);
                i = arithmeticEnd;
                digits = -1;
                amp = -1;
                star = -1;
                boundary = false;
                continue;
            }
            if (escape && c === '\\') {
                out += c;
                if (i + 1 < text.length) out += text[++i];
                digits = -1;
                amp = -1;
                star = -1;
                boundary = false;
                continue;
            }
            if (c === "'" || c === '"') quote = c;
            if (/[\s(]/.test(c)) {
                boundary = true;
                digits = -1;
                star = -1;
            } else if (c >= '0' && c <= '9') {
                if (boundary) digits = out.length;
                boundary = false;
                star = -1;
            } else {
                star = !escape && boundary && c === '*' ? out.length : -1;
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
            star = -1;
            boundary = false;
            continue;
        }
        if (c === '>' && amp >= 0 && amp === out.length - 1) out = out.slice(0, -1);
        else if (c === '>' && star >= 0 && star === out.length - 1) out = out.slice(0, -1);
        else if (digits >= 0) out = out.slice(0, digits);
        else if (escape && out.endsWith('}')) {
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
        star = -1;
        boundary = true;
    }
    return out;
}

// The here-strings of a command, heredocs among them: their texts, and the command without them.
export function takeHereStrings(source, memo = null) {
    const texts = [];
    let first = -1;
    let rest = '';
    let copied = 0;
    const marks = quoting(source, true, memo);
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

export function commandMayChangeShellTarget(command) {
    return /(?:^|[;&\n{}])[^\S\n]*(?:(?:builtin|command)\s+)?(?:(?:alias|autoload|cd|enable|eval|hash|popd|pushd|rehash|setopt|source|unalias|unfunction)\b|\.(?=\s|$))/m
        .test(String(command || ''));
}

export function shellSubshellState(value, memo = null) {
    const text = String(value || '');
    const marks = quoting(text, true, memo);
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

// shellWords cuts an unquoted $( ) or backtick substitution at its blanks, so
// the command word of $(which git) push reaches the checks as $(which, then
// git). A substitution runs as one word however many blanks it holds, and the
// word is put back together before it is read.
export function wholeCommandWord(tokens, posix = true) {
    let word = tokens[0] ?? '';
    let at = 1;
    const depth = { parens: 0, braces: 0, ticks: 0 };
    let open = opensSubstitution(word, depth, posix);
    while (at < tokens.length && open) {
        const more = ` ${tokens[at++]}`;
        word += more;
        open = opensSubstitution(more, depth, posix);
    }
    return at > 1 ? [word, ...tokens.slice(at)] : tokens;
}

// Whether text holds a $(, a ${ or a backtick that nothing in it closes yet. depth carries
// what the words before it left open, so a word put together from many is read once.
function opensSubstitution(text, depth, posix = true) {
    for (let i = 0; i < text.length; i += 1) {
        if (posix && text[i] === '`') depth.ticks += 1;
        else if (text[i] === '$' && text[i + 1] === '(') { depth.parens += 1; i += 1; }
        else if (text[i] === '$' && text[i + 1] === '{') { depth.braces += 1; i += 1; }
        else if (depth.parens > 0 && text[i] === '(') depth.parens += 1;
        else if (depth.parens > 0 && text[i] === ')') depth.parens -= 1;
        else if (depth.braces > 0 && text[i] === '}') depth.braces -= 1;
    }
    return depth.parens > 0 || depth.braces > 0 || (posix && depth.ticks % 2 === 1);
}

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
export const PASSTHROUGH_PREFIX_EXECUTORS = new Set(PASSTHROUGH_PREFIXES.keys());
const MAX_PREFIXED_WORDS = 4096;
const PREFIX_WORDS = new Set([
    ...PASSTHROUGH_PREFIX_EXECUTORS, '-', 'builtin', 'command', 'coproc', 'env', 'exec', 'nocorrect', 'noglob', 'repeat',
]);

export function prefixChainTooLong(words) {
    return words.length > MAX_PREFIXED_WORDS
        && (isAssignment(words[0]) || PREFIX_WORDS.has(words[0]) || PREFIX_WORDS.has(shellExecutable(words[0])));
}

export function unwrapCommand(input, initialCwd, memo = null) {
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
                    toks.splice(0, Math.min(2, toks.length), ...shellWords(payload || '', Infinity, { memo }));
                    uncertain = true;
                    envSplits += 1;
                    if (envSplits >= 8) break;
                } else if (toks[0].startsWith('--split-string=')) {
                    const payload = toks.shift().slice('--split-string='.length);
                    toks.unshift(...shellWords(payload, Infinity, { memo }));
                    uncertain = true;
                    envSplits += 1;
                    if (envSplits >= 8) break;
                } else if (/^-S.+/.test(toks[0])) {
                    const payload = toks.shift().slice(2);
                    toks.unshift(...shellWords(payload, Infinity, { memo }));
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
                            toks.splice(0, j < flag.length - 1 ? 1 : Math.min(2, toks.length), ...shellWords(payload || '', Infinity, { memo }));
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
                } else if (isAssignment(toks[0])) assignments.push(toks.shift());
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

// The command behind every prefix. time, timeout, nice and the like run the command after them
// with the same argv, so that command is unwrapped again, env and all.
export function unwrapPrefixes(words, initialCwd, memo = null) {
    let unwrapped = unwrapCommand(words, initialCwd, memo);
    for (let after = passthroughTarget(unwrapped.tokens); after; after = passthroughTarget(unwrapped.tokens)) {
        const otherUser = PASSTHROUGH_PREFIXES.get(shellExecutable(unwrapped.tokens[0])).otherUser === true;
        const inner = unwrapCommand(after, unwrapped.cwd, memo);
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

// Minimal shell tokenizer for recognizing Git commands without executing or
// expanding them. It preserves whitespace inside quotes and handles ordinary
// backslash escapes; shell expansion remains intentionally out of scope.
// limit stops it early for a caller that needs only the first words.
// escape off reads a backslash outside quotes as an ordinary character, as
// PowerShell and cmd do: it separates directories there.
// An unquoted $( ), ${ } or backtick substitution is one word with the blanks in it, as a
// POSIX shell cuts it: $(brew --prefix)/bin/env is the program env. One that does not close
// keeps no blank, so no word after it is hidden in it, and cmd hands $(a b) on as two words.
export function shellWords(s, limit = Infinity, { escape = true, memo = null } = {}) {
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
        ? new Map(substitutionSpans(s, true, memo).filter((span) => span.inner !== null && s[span.start] === '$').map((span) => [span.start + 1, span.end - 1]))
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
