// shell-parse implements the static shell-command analysis behind the
// PreToolUse guard: a non-executing tokenizer, cd/pushd/directory-stack
// tracking, and classification of Git invocations (commits, staged paths,
// ref mutations, hook bypasses, read-only pipelines). Pure string/command
// analysis only: nothing here touches a repository, policy, or output.
import { homedir } from 'node:os';
import { basename, dirname, isAbsolute, posix, resolve } from 'node:path';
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

// parseGit inspects a shell command line for staged-path, commit, policy-transition,
// and branch/reference operations that need an agent-side guard decision.
export function parseGit(cmd, initialCwd = process.cwd(), { posix = true } = {}) {
    const outermost = writtenInLine === null;
    if (outermost) writtenInLine = new Map();
    try {
        const parsed = parseGitNested(cmd, initialCwd, posix);
        // A script's text is known once the whole line has been read, whatever
        // came first: the file, or the unit that writes it.
        if (outermost && writtenInLine.size) {
            for (const [index, candidate] of parsed.commands.entries()) {
                if (candidate.verb === 'script') {
                    parsed.commands[index] = { ...candidate, inline: inlineScriptTexts(candidate, writtenInLine, candidate.cwd) };
                }
            }
        }
        return { ...parsed, initialCwd };
    } finally {
        if (outermost) writtenInLine = null;
    }
}

function parseGitNested(cmd, initialCwd, posix) {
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
            commands: [unreadableCommand(initialCwd)],
        };
    }
    parseDepth += 1;
    try {
        return parseGitLine(cmd, initialCwd, posix);
    } finally {
        parseDepth -= 1;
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
    };
}

// eval, source or . where a command starts runs text the parser never sees.
// A newline starts a command too, so the blanks after a separator never need
// to cross one; letting them do so made a run of blank lines quadratic.
const SOURCED_COMMAND = /(?:^|[\n;&|(])[^\S\n]*(?:eval|source|\.)\s/;

// name () { and function name {, the two ways a shell defines a function. A
// word before {, as in echo {} > f.json, is an ordinary command.
const SHELL_FUNCTION = /(?:^|[;&\n])[^\S\n]*(?:function\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s*\(\s*\))?|([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*\))\s*\{/;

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
// The printable character an ANSI-C escape at text[at] (after the backslash)
// spells, as in $'\x67it', or null. Whitespace and control characters keep
// their escape, so a decoded line never gains a separator.
function ansiCCode(text, at) {
    const forms = { x: [16, 2], u: [16, 4], U: [16, 8] };
    const [base, max, skip] = forms[text[at]] ? [...forms[text[at]], 1] : /[0-7]/.test(text[at]) ? [8, 3, 0] : [];
    if (!base) return null;
    const digits = text.slice(at + skip, at + skip + max).match(base === 16 ? /^[0-9a-fA-F]+/ : /^[0-7]+/)?.[0];
    if (!digits) return null;
    const code = parseInt(digits, base);
    return code > 0x20 && code < 0x7f ? { char: String.fromCharCode(code), length: skip + digits.length } : null;
}

// A backslash-newline is gone before the shell reads a word, so $\<newline>( is $( and
// $(\<newline>( is $((. Only these openers are joined here: the word splitter drops the
// other ones, and joining every one would move where a heredoc body ends.
function joinOpenerContinuations(text) {
    return text.includes('\\\n')
        ? text.replace(/\$(?:\\\n)+(?=[({])|([(<>])(?:\\\n)+(?=\()/g, (match, opener) => opener ?? '$')
        : text;
}

export function normalizeAnsiCQuotes(command) {
    const text = joinOpenerContinuations(String(command ?? ''));
    if (!text.includes("$'")) return text;
    let out = '';
    let quote = '';
    for (let i = 0; i < text.length; i += 1) {
        const char = text[i];
        if (quote) {
            // A substitution inside double quotes reads its own quotes: it is passed
            // on whole, and rewritten where it is parsed.
            const end = quote === '"' ? nestedConstructEnd(text, i, 0, true) : null;
            if (end !== null) {
                if (end < 0) return out + text.slice(i);
                out += text.slice(i, end + 1);
                i = end;
                continue;
            }
            out += char;
            if (quote === '"' && char === '\\' && i + 1 < text.length) out += text[++i];
            else if (char === quote) quote = '';
            continue;
        }
        if (char === '\\' && i + 1 < text.length) {
            out += char + text[++i];
            continue;
        }
        // A comment holds quotes that open nothing; it is cut later, with the rest.
        if (char === '#' && (i === 0 || /[\s;&|()<>]/.test(text[i - 1]))) {
            const end = text.indexOf('\n', i);
            if (end < 0) return out + text.slice(i);
            out += text.slice(i, end);
            i = end - 1;
            continue;
        }
        if (char === '$' && text[i + 1] === "'") {
            let body = '';
            let kept = false;
            let end = i + 2;
            for (; end < text.length && text[end] !== "'"; end += 1) {
                if (text[end] === '\\' && end + 1 < text.length) {
                    const escaped = text[++end];
                    const decoded = escaped === "'" || escaped === '\\' ? null : ansiCCode(text, end);
                    if (decoded) {
                        body += decoded.char;
                        end += decoded.length - 1;
                    } else if (escaped === "'" || escaped === '\\') {
                        body += escaped;
                    } else {
                        body += `\\${escaped}`;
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
        if (char === "'" || char === '"') quote = char;
        out += char;
    }
    return out;
}

// A # that starts a word begins a comment, which the shell ends at the newline,
// and whatever quotes it holds open nothing. The splitters in this module track
// quotes on their own, so "# don't hurry" ahead of a command made them read the
// next line as inside a quote and never see the command on it. The comment is
// cut here, with the shell's quote and escape rules, before anything reads the
// line. $#, ${#x}, a#b and "x"#y hold a # that is not a comment. Run after the
// $'...' strings are rewritten, which end at \' where a plain quote does not.
export function stripShellComments(text) {
    if (!text.includes('#')) return text;
    let out = '';
    let quote = '';
    // A construct that never closes costs a read to the end of the text. The reads that fail
    // share a budget, and once it is spent a # is no longer taken for a comment: the rest of
    // the line is read as code, so more is read and never less.
    let budget = 8 * text.length + 256;
    for (let i = 0; i < text.length; i += 1) {
        const char = text[i];
        if (quote) {
            // A substitution inside double quotes is a context of its own, with
            // comments of its own: it is passed on whole, and cut where it is parsed.
            const end = quote === '"' ? nestedConstructEnd(text, i, 0, true) : null;
            if (end !== null) {
                if (end < 0) return out + text.slice(i);
                out += text.slice(i, end + 1);
                i = end;
                continue;
            }
            out += char;
            if (char === '\\' && quote === '"' && i + 1 < text.length) out += text[++i];
            else if (char === quote) quote = '';
            continue;
        }
        if (char === '\\' && i + 1 < text.length) {
            out += char + text[++i];
            continue;
        }
        if (char === "'" || char === '"') quote = char;
        else if ((char === '$' && (text[i + 1] === '{' || (text[i + 1] === '(' && text[i + 2] === '(')))
            || (char === '(' && text[i + 1] === '(' && (i === 0 || /[\s;&|(){]/.test(text[i - 1])))) {
            // ${x:- #}, ${(#)x} and an arithmetic body such as $((##A)) hold a # that is
            // not a comment (zsh reads ##A as a character code): what follows is code.
            if (budget > 0) {
                const end = char === '(' ? closingArithmetic(text, i + 2) : nestedConstructEnd(text, i);
                if (end > 0) {
                    out += text.slice(i, end + 1);
                    i = end;
                    continue;
                }
                budget -= text.length - i;
            }
        } else if (char === '#' && budget > 0 && (i === 0 || /[\s;&|()<>]/.test(text[i - 1]))) {
            while (i < text.length && text[i] !== '\n') i += 1;
            i -= 1;
            continue;
        }
        out += char;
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

function parseGitLine(command, initialCwd, posix = true) {
    const normalized = normalizeAnsiCQuotes(command);
    const cmd = posix
        ? maskPlainArithmetic(calledFunctionBody(stripShellComments(normalized)))
        : calledFunctionBody(normalized);
    let commit = false;
    let noVerify = false;
    let bypassHooks = false;
    let uncertainShell = false;
    let sawAdd = false;
    const addPaths = [];
    const commands = [];
    // What a substitution runs and keeps its hooks (a commit, a push, a ref update) is no
    // reason to refuse the line; it is kept apart so the managed guards can still be
    // asked for in the repository it reaches.
    const nestedMutations = [];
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
            commands,
            nestedMutations,
        };
    }
    const substitutions = substitutionSpans(cmd, posix);
    uncertainShell = hasUncertainShellSyntax(cmd) || substitutions.length > 0;
    // The units are cut from the line with each substitution that holds a quote, a
    // comment or a line break reduced to $(X): what is inside it is read on its
    // own below, and must not change where the line around it splits or what is
    // inside a quote.
    const unitCmd = maskHazardousSubstitutions(cmd, substitutions);
    const substitutionRuns = substitutions.map(({ inner }) => (inner === null ? null : parseGit(dropDataHeredocs(inner), initialCwd)));
    // A substitution that was read, runs nothing that moves a ref or touches the
    // hooks, and feeds a program that takes data, as gh pr create --body "$(cat
    // file)" or kill $(pgrep node), only supplies text. It is set aside, like a
    // variable, when the line is asked what else in it is uncertain; the checks
    // that read the line one word at a time still see it.
    const settled = settledSubstitutions(cmd, substitutions, substitutionRuns);
    const looseCmd = settled.size ? looseLine(cmd, substitutions, settled) : unitCmd;
    // An output redirect cannot hide a commit, and a nested shell read in full
    // hides nothing. The line stays uncertain for the checks around a commit, but
    // only the rest of what makes it uncertain can make it opaque. A redirect
    // that lands on the hooks or the index is caught at the return below.
    const redirectOnly = uncertainShell && !hasUnquotedPipe(unitCmd) && !hasUncertainShellSyntax(unitCmd, { payload: true });
    let opaqueShell = uncertainShell && !redirectOnly;
    // What can run a command this parser never reads: a pipe into a program that
    // is not a text filter or tee, a script fed to one, a background job, eval. A
    // substitution it did read is not one, so a line that only holds git add
    // $(git ls-files -m), or pipes npm test into tail or tee, is not opaque; nor
    // is a group or a loop, whose commands are read one by one.
    let opaqueSink = opaqueShell && hasUncertainShellSyntax(blankGroups(maskSubstitutions(cmd, substitutions)), {
        payload: true,
        safePipes: PIPE_SINKS_THAT_ONLY_STORE,
        controlFlow: false,
        programFilters: true,
    });
    // The same three, for the line with the settled substitutions set aside. What
    // the units go on to find marks both.
    const loose = { uncertain: uncertainShell, redirectOnly, opaque: opaqueShell, sink: opaqueSink };
    if (settled.size) {
        loose.uncertain = hasUncertainShellSyntax(looseCmd) || substitutions.length > settled.size;
        loose.redirectOnly = loose.uncertain && !hasUnquotedPipe(looseCmd) && !hasUncertainShellSyntax(looseCmd, { payload: true });
        loose.opaque = loose.uncertain && !loose.redirectOnly;
        loose.sink = loose.opaque && hasUncertainShellSyntax(blankGroups(maskSubstitutions(looseCmd, substitutionSpans(looseCmd, posix))), {
            payload: true,
            safePipes: PIPE_SINKS_THAT_ONLY_STORE,
            controlFlow: false,
            programFilters: true,
        });
    }
    // Uncertain, and opaque to the checks that ask for any command at all, but
    // not a place for code to hide: a loop, a group or an env flag whose
    // commands are read like the rest.
    const markRead = () => {
        uncertainShell = true;
        opaqueShell = true;
        loose.uncertain = true;
        loose.opaque = true;
    };
    const markUncertain = () => {
        markRead();
        opaqueSink = true;
        loose.sink = true;
    };
    let unreadable = payloadUnreadable(cmd);
    let setNames;
    const wordReads = new Map();
    let assignedHooks;
    // Whether a unit reads its own input as code (a bare sh, python -), for the
    // >( ) that holds one; and the text echo and printf units write to files.
    let stdinCode = false;
    const writtenFiles = writtenInLine;
    let echoedBefore = null;
    let filesBefore = null;
    const assignedProtectedPath = () => {
        if (assignedHooks === undefined) {
            const values = shellUnits(unitCmd, { escape: posix })
                .flatMap((unit) => shellWords(unit.text.trim(), Infinity, { escape: posix }))
                .map((word) => word.replace(/^[({]+/, '').replace(/[)}]+$/, ''))
                .filter(isAssignment)
                .map((word) => word.slice(word.indexOf('=') + 1));
            assignedDirectHooks = values.some((val) => namesGitInternals(val, true) || namesGlobalGitConfig(val));
            assignedHooks = assignedDirectHooks || commandMayTouchHooks(['', ...values], '');
            assignedState = values.some((val) => namesAimhoomanState(val));
        }
        return assignedDirectHooks;
    };
    let assignedDirectHooks = false;
    let assignedState = false;
    // A command before Git can take the hooks away when its words name them,
    // when it runs inside .git (cd .git && rm -rf hooks), or when it expands a
    // word and the line assigns a value that names them (H=.git/hooks; rm -rf $H).
    const prefixTouchesHooks = (tokens, text, cwd) => commandMayTouchHooks(tokens, text, cwd, posix)
        || ((!FILE_READERS.has(shellExecutable(tokens[0])) && (insideGitDirectory(cwd)
            || ((/[$`]/.test(text) || dirState.expandedCwd) && (assignedProtectedPath(), assignedHooks))))
            || ((redirectTargets(text, Infinity, { escape: posix }).some((target) => /[$`]/.test(target))
                || (dirState.expandedCwd && redirectTargets(text, Infinity, { escape: posix }).length > 0))
                && (assignedProtectedPath(), assignedHooks)));
    const directlyTampersHooks = (tokens, text, cwd) => {
        if (writesProtectedPath(tokens, text, cwd, posix)) return true;
        const reader = DATA_ARGUMENT_PROGRAMS.has(shellExecutable(tokens[0]));
        if (!reader && (
            /--git-path\s+hooks\b/i.test(pathText(tokens, text))
            || interpreterCodeTouchesHooks(tokens, cwd)
        )) {
            return true;
        }
        const targets = redirectTargets(text, Infinity, { escape: posix });
        return ((!reader && (/[$`]/.test(text) || dirState.expandedCwd))
            || targets.some((target) => /[$`]/.test(target))
            || (dirState.expandedCwd && targets.length > 0))
            && assignedProtectedPath();
    };
    const dirState = {
        cwd: initialCwd,
        directoryStack: [],
        targetUncertain: false,
        pathDialectUncertain: false,
        expandedCwd: false,
    };
    let subshellDepth = 0;
    let substitutionOpen = false;
    let previousOperator = null;
    const definesShellFunction = SHELL_FUNCTION.test(cmd);
    const persistentEnvironmentRisk = new Set();
    let prefixRisk = false;
    let prefixIndexMutationRisk = false;
    let prefixIndexRedirectRisk = false;
    let prefixHooksRisk = false;
    let policyTransitionRisk = false;
    // What Git runs for the line (an --exec, a command-valued config key or
    // environment variable) is read as a sh -c payload is. Git picks where it
    // runs, so a guarded Git command in it has no known target. Only what it
    // can do to Git counts against the rest of the line; a pager or a test
    // run does not, and neither does a read-only listing such as git branch.
    const mergeGitRun = (ran, cwd) => {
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
        if (ran.unreadable) commands.push(unreadableCommand(cwd));
        prefixRisk ||= ran.prefixHooksRisk;
        prefixHooksRisk ||= ran.prefixHooksRisk;
    };
    // echo $(git push --no-verify) runs that push before echo starts. Only what
    // skips or repoints the hooks, loosens the policy or runs a script counts
    // against the rest of the line: a substitution that reads (git branch
    // --show-current) or runs Git with its hooks is no reason to refuse. One
    // that cannot be read to its end is unreadable.
    for (const [index, { inner, kind }] of substitutions.entries()) {
        if (inner === null) {
            if (posix) {
                markUncertain();
                commands.push(unreadableCommand(initialCwd));
            }
            continue;
        }
        const ran = substitutionRuns[index];
        nestedMutations.push(
            ...ran.commands.filter((candidate) => (
                !runsBeyondTheLine(candidate)
                && (candidate.verb !== 'unknown' || candidate.inlineAliasRisk || candidate.subcommand)
                && isProtectedMutation(candidate) && !gitReadOnlyRefCommand(candidate.verb, candidate.args || [])
            )),
            ...(ran.nestedMutations || []),
        );
        mergeGitRun({ ...ran, unreadable: false, commands: ran.commands.filter(runsBeyondTheLine) }, initialCwd);
        // tee >(sh) writes text into a shell: the substitution that was read is
        // the program that runs it.
        if (kind === 'process' && ran.stdinCode) markUncertain();
    }
    if (posix && heredocBodyLeaksQuote(unitCmd)) {
        markUncertain();
        commands.push(unreadableCommand(initialCwd));
    }
    const inspectUnitRedirects = (text, cwd) => {
        const targets = redirectTargets(text, Infinity, { escape: posix });
        let pushedHooks = false;
        let pushedState = false;
        if (!targets.length) return { targets, pushedHooks, pushedState };
        const inGit = insideGitDirectory(cwd);
        const gitBase = inGit ? String(cwd).replace(/\\/g, '/') : '';
        const inState = /(?:^|\/)\.git\/aimhooman(?:\/|$)/i.test(gitBase);
        if (targets.some((target) => commandMayReplaceIndex([], target))) {
            prefixRisk = true;
            prefixIndexMutationRisk = true;
            prefixIndexRedirectRisk = true;
        }
        const touchesState = inState || targets.some((target) => {
            const cleanTarget = unescapeNonPosix(target, posix);
            return namesAimhoomanState(cleanTarget)
                || (inGit && !/[\r\n\t]|^\s|\s$/.test(cleanTarget) && !/^[/~\\$]/.test(cleanTarget)
                    && namesAimhoomanState(posix.join(gitBase, cleanTarget.replace(/\\/g, '/'))));
        }) || ((targets.some((target) => /[$`]/.test(target)) || dirState.expandedCwd)
            && (assignedProtectedPath(), assignedState));
        if (touchesState) {
            commands.push({ verb: 'aimhooman-state', cwd });
            pushedState = true;
        }
        const touchesHooks = targets.some((target) => {
            const cleanTarget = unescapeNonPosix(target, posix);
            return namesGitInternals(cleanTarget, false)
                || namesGlobalGitConfig(cleanTarget)
                || (inGit && !/[\r\n\t]|^\s|\s$/.test(cleanTarget) && !/^[/~\\$]/.test(cleanTarget)
                    && namesGitInternals(posix.join(gitBase, cleanTarget.replace(/\\/g, '/')), false));
        }) || ((targets.some((target) => /[$`]/.test(target)) || dirState.expandedCwd)
            && (assignedProtectedPath(), assignedHooks));
        if (touchesHooks) {
            prefixRisk = true;
            prefixHooksRisk = true;
            commands.push({ verb: 'aimhooman-hooks', cwd });
            pushedHooks = true;
        }
        return { targets, pushedHooks, pushedState };
    };
    for (const unit of shellUnits(unitCmd, { escape: posix })) {
        const precedingOperator = previousOperator;
        previousOperator = unit.operator;
        const subshellState = shellSubshellState(unit.text);
        const unitInSubshell = subshellDepth > 0 || subshellState.opensSubshell;
        const directoryExecutionUncertain = unitInSubshell
            || uncertainShell
            || precedingOperator === '&&'
            || precedingOperator === '||';
        subshellDepth = Math.max(0, subshellDepth + subshellState.delta);
        // A backtick substitution that holds several commands is cut into units at its
        // own separators: the unit that ends it carries the closing backtick.
        const endsSubstitution = substitutionOpen && subshellState.ticks % 2 === 1;
        if (subshellState.ticks % 2 === 1) substitutionOpen = !substitutionOpen;
        const outer = unwrapShellControl(shellWords(withoutRedirections(unit.text.trim(), posix), Infinity, { escape: posix }));
        const control = unwrapShellControl(posix ? groupedWords(outer.tokens, unit.text, endsSubstitution) : stripCommandGrouping(outer.tokens));
        const words = control.tokens;
        if (outer.uncertain || control.uncertain) markRead();
        const redirectInfo = inspectUnitRedirects(unit.text, dirState.cwd);
        const unitRedirects = redirectInfo.targets;
        if (updatePersistentEnvironment(words, persistentEnvironmentRisk)) {
            // An exported GIT_SSH_COMMAND runs under the Git commands after it.
            const exported = environmentCommands(words.filter(isAssignment));
            const text = exported.join('\n');
            if (exported.length) mergeGitRun(parseGit(text, dirState.cwd), dirState.cwd);
            continue;
        }
        // Stripping prefixes one word at a time is quadratic, and a real command
        // has a handful. Past the limit the line cannot be read in time.
        if (prefixChainTooLong(words)) {
            markUncertain();
            commands.push(unreadableCommand(dirState.cwd));
            continue;
        }
        let unwrapped = unwrapCommand(words, dirState.cwd);
        // time, timeout, nice and the like run the command after them with the
        // same argv, so that command is unwrapped again, env and all.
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
            };
        }
        const toks = dashedGitInvocation(unwrapped.tokens) ?? unwrapped.tokens;
        if (unwrapped.uncertain) markRead();
        const dynamicAimhoomanState = !FILE_READERS.has(shellExecutable(toks[0]))
            && (/[$`]/.test(unit.text) || dirState.expandedCwd)
            && (assignedProtectedPath(), assignedState);
        let unitPushedState = redirectInfo.pushedState;
        if (!unitPushedState
            && (mayChangeAimhoomanState(toks, unit.text, unwrapped.cwd, posix) || dynamicAimhoomanState)) {
            commands.push({ verb: 'aimhooman-state', cwd: unwrapped.cwd });
            unitPushedState = true;
        }
        const admin = aimhoomanInvocation(toks) ?? expandedAimhoomanInvocation(toks, () => (setNames ??= namesSetIn(cmd)));
        if (admin) commands.push({ verb: 'aimhooman', ...admin, cwd: unwrapped.cwd });
        let commandPathDialectUncertain = dirState.pathDialectUncertain
            || unwrapped.pathDialectUncertain;
        let commandTargetUncertain = dirState.targetUncertain || unwrapped.targetUncertain;
        let commandExplicitTargetOption = unwrapped.explicitTargetOption;
        const nested = nestedShellPayload(toks);
        if (nested !== null) {
            const nestedStartupTargetUncertain = nestedShellStartupTargetUncertain(toks);
            const outerEnvironmentRisk = unique([
                ...persistentEnvironmentRisk,
                ...assignmentRiskNames(unwrapped.assignments),
            ]);
            const outerTargetEnvironmentRisk = hasCrossTargetEnvironmentRisk(
                outerEnvironmentRisk,
                'git',
            );
            const parsed = parseGit(nested, unwrapped.cwd);
            commit ||= parsed.commit;
            noVerify ||= parsed.noVerify;
            bypassHooks ||= parsed.bypassHooks || outerEnvironmentRisk.length > 0;
            uncertainShell = true;
            loose.uncertain = true;
            opaqueShell ||= parsed.opaqueCommitHiding || Boolean(parsed.unreadable);
            opaqueSink ||= parsed.opaqueSink || Boolean(parsed.unreadable);
            loose.opaque ||= parsed.opaqueCommitHiding || Boolean(parsed.unreadable);
            loose.sink ||= parsed.opaqueSink || Boolean(parsed.unreadable);
            for (const path of parsed.addPaths) addPaths.push(path);
            const inherit = (candidate) => ({
                ...candidate,
                bypassHooks: candidate.bypassHooks || outerEnvironmentRisk.length > 0,
                environmentRisk: unique([
                    ...(candidate.environmentRisk || []),
                    ...outerEnvironmentRisk,
                ]),
                targetEnvironmentRisk: candidate.targetEnvironmentRisk
                    || outerTargetEnvironmentRisk,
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
            // sh -c 'echo $(git commit ...)' runs that commit as it would outside the payload.
            for (const candidate of parsed.nestedMutations || []) nestedMutations.push(inherit(candidate));
            sawAdd ||= parsed.addPaths.length > 0;
            unreadable ||= parsed.unreadable;
            // What the nested shell runs is a prefix to every command after it.
            prefixRisk ||= parsed.prefixRisk;
            prefixHooksRisk ||= parsed.prefixHooksRisk;
            if (!parsed.commit) {
                const positional = nestedShellArgumentCommitInvocation(toks, nested, unwrapped.cwd);
                if (positional) {
                    commit = true;
                    commands.push({
                        verb: 'commit',
                        cwd: positional.cwd,
                        noVerify: false,
                        bypassHooks: outerEnvironmentRisk.length > 0,
                        futureIndex: true,
                        indirect: true,
                        classification: 'uncertain',
                        environmentRisk: outerEnvironmentRisk,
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
        if (applyDirectoryChange(
            dirState,
            toks,
            unwrapped,
            unit.operator,
            directoryExecutionUncertain,
            unitInSubshell,
        )) {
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
                commands.push(unreadableCommand(dirState.cwd));
            }
        }
        if (SHELL_CONTROL_DECLARATIONS.has(toks[0])) continue;
        // A shell or interpreter that takes its code from a file made by a process
        // substitution, bash <(...), or reads it from its own input, runs text this
        // parser cannot see.
        if (isCodeReader(shellExecutable(toks[0]))
            && toks.slice(1).some((word) => /^[<>]\(/.test(word))) markUncertain();
        if (readsStdinAsCode(toks)) stdinCode = true;
        // echo 'git push --no-verify' > r.sh writes a script that a later unit may
        // run: the file is not there yet for the guard to read, but its text is here.
        const pipedText = precedingOperator === '|' ? echoedBefore : null;
        const pipedFiles = precedingOperator === '|' ? filesBefore : null;
        const written = writtenScript(toks, unit.text, unwrapped.cwd, pipedText, posix);
        if (written) {
            for (const path of written.paths) writtenFiles.set(path, `${writtenFiles.get(path) ?? ''}\n${written.text}`);
        }
        if (pipedText !== null && pipelineCommandConsumesCode(toks)) {
            const ran = parseGit(pipedText, unwrapped.cwd);
            mergeGitRun({
                ...ran,
                unreadable: false,
                commands: ran.commands.filter((candidate) => (
                    ((candidate.verb !== 'commit' && skipsGitHooks(candidate)) || NOTE_VERBS.has(candidate.verb))
                    && !candidate.dynamic
                )),
            }, unwrapped.cwd);
        }
        const fed = stdinScript(toks, unit.text, pipedFiles, posix);
        if (fed) {
            // The shell opens a < file where it stands, before env -C or the like moves the command.
            const paths = unwrapped.cwd === dirState.cwd ? fed.paths : fed.paths.map((path) => resolveShellPath(dirState.cwd, path));
            commands.push({ verb: 'script', ...fed, paths, cwd: unwrapped.cwd });
        }
        const hereString = hereStringPayload(toks, unit.text, posix);
        if (hereString !== null) {
            const ran = parseGit(hereString, unwrapped.cwd);
            mergeGitRun({
                ...ran,
                unreadable: false,
                commands: ran.commands.filter((candidate) => (
                    (skipsGitHooks(candidate) || NOTE_VERBS.has(candidate.verb)) && !candidate.dynamic
                )),
            }, unwrapped.cwd);
        } else if (posix && toks.length && isCodeReader(shellExecutable(toks[0])) && unit.text.includes('<<<')) {
            const codeHere = hereStringTargets(unit.text, true).join('\n');
            if (codeHere) {
                const normalizedCode = codeHere.replace(/\\/g, '/');
                if (/(?:^|[\s"'=/(`])\.git\/aimhooman\b/i.test(normalizedCode)) {
                    commands.push({ verb: 'aimhooman-state', cwd: unwrapped.cwd });
                }
                if (/(?:^|[\s"'=/(`])\.git\/h(?!ead\b)/i.test(normalizedCode)
                    || /(?:^|[\s"'=/(`])\.git\/config\b/i.test(normalizedCode)
                    || /(?:^|[\s"'=/(`])(?:\.gitconfig|\.config\/git\/config|\/etc\/gitconfig)\b/i.test(normalizedCode)) {
                    prefixRisk = true;
                    prefixHooksRisk = true;
                    commands.push({ verb: 'aimhooman-hooks', cwd: unwrapped.cwd });
                }
            }
        }
        const unitExec = shellExecutable(toks[0]);
        if (unitExec === 'cat' && posix && unit.text.includes('<<<')) {
            const catHere = hereStringTargets(unit.text, true);
            echoedBefore = catHere.length ? catHere.join('\n') : null;
        } else if (pipedText !== null && (unitExec === 'cat' || unitExec === 'tee')) {
            echoedBefore = pipedText;
        } else {
            echoedBefore = printedText(toks);
        }
        // The files cat passes on, or what a < hands any program that relays its input
        // (tee x < r.sh), and a tee after it, for a shell the pipe ends in.
        const relayed = STDIN_RELAYS.has(unitExec) ? inputRedirectTargets(unit.text, { escape: posix }) : [];
        const catFiles = unitExec === 'cat'
            ? [...toks.slice(1).filter((word) => !word.startsWith('-')), ...relayed]
            : relayed;
        filesBefore = catFiles.length ? catFiles : unitExec === 'cat' || unitExec === 'tee' ? pipedFiles : null;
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
                prefixIndexMutationRisk ||= commandMayReplaceIndex(toks, unit.text);
                prefixHooksRisk ||= prefixTouchesHooks(toks, unit.text, unwrapped.cwd);
                if (!redirectInfo.pushedHooks && directlyTampersHooks(toks, unit.text, unwrapped.cwd)) {
                    commands.push({ verb: 'aimhooman-hooks', cwd: unwrapped.cwd });
                }
                prefixRisk = true;
            }
            continue;
        }
        const g0 = toks[0];
        const environmentRisk = unique([
            ...persistentEnvironmentRisk,
            ...assignmentRiskNames(unwrapped.assignments),
        ]);
        const targetEnvironmentRisk = hasCrossTargetEnvironmentRisk(environmentRisk, g0);
        if (dynamicName || !isGitExecutable(g0)) {
            if (CURRENT_SHELL_MUTATORS.has(shellExecutable(g0))) markUncertain();
            const indirect = indirectCommitInvocation(toks, unwrapped.cwd)
                || interpretedCommitInvocation(toks, unwrapped.cwd)
                || (unwrapped.uncertain && possibleGitCommit(words)
                    ? indirectCommitDetails(words, unwrapped.cwd, true)
                    : null);
            if (indirect) {
                const indirectTargetEnvironmentRisk = hasCrossTargetEnvironmentRisk(
                    environmentRisk,
                    'git',
                );
                commit = true;
                markUncertain();
                commands.push({
                    verb: 'commit',
                    cwd: indirect.cwd,
                    noVerify: false,
                    bypassHooks: environmentRisk.length > 0,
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
                });
                const winPayload = WINDOWS_SHELLS.has(shellExecutable(g0))
                    ? windowsShellPayload(shellExecutable(g0), toks.slice(1))
                    : null;
                if (winPayload) {
                    const ran = parseGit(winPayload, unwrapped.cwd, { posix: false });
                    mergeGitRun({
                        ...ran,
                        unreadable: false,
                        commands: ran.commands.filter((candidate) => (
                            (skipsGitHooks(candidate) || NOTE_VERBS.has(candidate.verb)) && !candidate.dynamic
                        )),
                    }, unwrapped.cwd);
                }
            } else if (!dynamicName && !NON_EXECUTING_COMMANDS.has(shellExecutable(g0))
                && !REMOTE_COMMAND_DRIVERS.has(shellExecutable(g0))) {
                // Any program can run Git: a wrapper such as find -exec, xargs
                // or caffeinate runs the command from its first Git or shell
                // word, su -c and watch a command line, and an interpreter the
                // Git its code spells. That Git is read at a target the program
                // may change. Only a skipped hook counts: Git run with its hooks
                // is no reason to refuse, nor is a loop the wrapper's shell
                // runs, or grep -l "git push" under find.
                const args = toks.slice(1);
                const wholeLine = ['parallel', 'watch'].includes(shellExecutable(g0));
                const texts = args.filter((word, index) => /\s/.test(word)
                    && (wholeLine || args[index - 1] === '-c' || args[index - 1] === '--command'));
                // parallel gives its command the inputs after :::.
                const rest = shellExecutable(g0) === 'parallel' ? args.filter((word) => !/^::::?\+?$/.test(word)) : args;
                const at = rest.findIndex((word) => (
                    isGitExecutable(word)
                    || WRAPPED_SHELLS.has(shellExecutable(word))
                    || WINDOWS_SHELLS.has(shellExecutable(word))
                ));
                if (at >= 0) texts.unshift(rest.slice(at).map(quoteShellWord).join(' '));
                // The wrapper passes its input on to the shell it runs: caffeinate sh < r.sh.
                // xargs and parallel read that input themselves.
                const fedByWrapper = at >= 0 && WRAPPED_SHELLS.has(shellExecutable(rest[at])) && !['parallel', 'xargs'].includes(shellExecutable(g0))
                    ? stdinScript(rest.slice(at), unit.text, pipedFiles, posix)
                    : null;
                if (fedByWrapper) commands.push({ verb: 'script', ...fedByWrapper, cwd: unwrapped.cwd });
                // aimhooman among the words is a command of its own, up to the
                // next one: find -exec aimhooman allow x \;. Its subcommand is the
                // next word, so gh --repo owner/aimhooman --label review is not
                // one, and printed or searched for (xargs echo aimhooman allow) it
                // is only text.
                const adminAt = rest.flatMap((word, index) => (
                    namesAimhooman(word) && !NON_EXECUTING_COMMANDS.has(shellExecutable(rest[index - 1])) ? [index] : []
                ));
                adminAt.forEach((from, next) => {
                    const admin = aimhoomanInvocation(rest.slice(from, adminAt[next + 1]), { adjacent: true });
                    if (admin) commands.push({ verb: 'aimhooman', ...admin, cwd: unwrapped.cwd });
                });
                for (const command of wrappedCommands(shellExecutable(g0), args)) texts.push(command.map(quoteShellWord).join(' '));
                const winPayload = windowsShellPayload(shellExecutable(g0), args);
                if (winPayload) {
                    const ran = parseGit(winPayload, unwrapped.cwd, { posix: false });
                    mergeGitRun({
                        ...ran,
                        unreadable: false,
                        commands: ran.commands.filter((candidate) => (skipsGitHooks(candidate) || NOTE_VERBS.has(candidate.verb)) && !candidate.dynamic),
                    }, unwrapped.cwd);
                }
                const program = interpreterCode(toks);
                if (program && (program.shell || SHELL_CODE_PROGRAMS.has(shellExecutable(g0)) || CODE_RUNS_COMMANDS.test(program.code))) {
                    if (program.shell) texts.push(program.code);
                    texts.push(...embeddedGitTexts([program.code, ...program.rest].join(' ')));
                }
                const script = executedScript(toks);
                if (script) {
                    const { packageDir, ...scriptInfo } = script;
                    const scriptCwd = packageDir ? resolveShellPath(unwrapped.cwd, packageDir) : unwrapped.cwd;
                    commands.push({ verb: 'script', ...scriptInfo, cwd: scriptCwd });
                }
                for (const text of texts) {
                    const ran = parseGit(text, unwrapped.cwd);
                    mergeGitRun({
                        ...ran,
                        unreadable: false,
                        commands: ran.commands.filter((candidate) => (skipsGitHooks(candidate) || NOTE_VERBS.has(candidate.verb)) && !candidate.dynamic),
                    }, unwrapped.cwd);
                }
            } else if (dynamicName) {
                const word = expandedWordRuns(toks, () => (setNames ??= namesSetIn(cmd)), unwrapped.cwd, wordReads);
                for (const note of word.notes) commands.push({ ...note, cwd: unwrapped.cwd });
                if (word.payload !== null) {
                    const ran = parseGit(word.payload, unwrapped.cwd);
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
                prefixIndexMutationRisk ||= commandMayReplaceIndex(toks, unit.text);
                prefixHooksRisk ||= prefixTouchesHooks(toks, unit.text, unwrapped.cwd);
                if (!redirectInfo.pushedHooks && directlyTampersHooks(toks, unit.text, unwrapped.cwd)) {
                    commands.push({ verb: 'aimhooman-hooks', cwd: unwrapped.cwd });
                }
                prefixRisk = true;
                if (CURRENT_SHELL_MUTATORS.has(shellExecutable(g0)) || definesShellFunction) {
                    dirState.targetUncertain = true;
                }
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
        let unknownGlobalOption = false;
        let unseenConfig = null;
        const configRuns = [];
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
                unseenConfig ||= unseenConfigKey(toks[i + 1]);
                if (hookAffectingConfig(toks[i + 1])) commandBypass = true;
                if (hooksPathOverrideConfig(toks[i + 1])) commandHooksPathOverride = true;
                if (aliasAffectingConfig(toks[i + 1])) {
                    aliasResolutionRisk = true;
                    inlineAliasRisk = true;
                }
                configRuns.push(...configCommands(toks[i + 1]));
                i += 2;
            } else if (option.startsWith('-c') && option.length > 2) {
                unseenConfig ||= unseenConfigKey(option.slice(2));
                if (hookAffectingConfig(option.slice(2))) commandBypass = true;
                if (hooksPathOverrideConfig(option.slice(2))) commandHooksPathOverride = true;
                if (aliasAffectingConfig(option.slice(2))) {
                    aliasResolutionRisk = true;
                    inlineAliasRisk = true;
                }
                configRuns.push(...configCommands(option.slice(2)));
                i += 1;
            } else if (option === '--config-env' && toks[i + 1]) {
                // A command-valued key read from the environment is a command
                // this check cannot see.
                unknownGlobalOption ||= commandConfigKey(toks[i + 1].split('=', 1)[0]);
                unseenConfig ||= unseenConfigKey(toks[i + 1]);
                if (hookAffectingConfig(toks[i + 1])) commandBypass = true;
                if (hooksPathOverrideConfig(toks[i + 1])) commandHooksPathOverride = true;
                if (aliasAffectingConfig(toks[i + 1])) {
                    aliasResolutionRisk = true;
                    inlineAliasRisk = true;
                }
                i += 2;
            } else if (option.startsWith('--config-env=')) {
                unknownGlobalOption ||= commandConfigKey(option.slice('--config-env='.length).split('=', 1)[0]);
                unseenConfig ||= unseenConfigKey(option.slice('--config-env='.length));
                if (hookAffectingConfig(option.slice('--config-env='.length))) commandBypass = true;
                if (hooksPathOverrideConfig(option.slice('--config-env='.length))) commandHooksPathOverride = true;
                if (aliasAffectingConfig(option.slice('--config-env='.length))) {
                    aliasResolutionRisk = true;
                    inlineAliasRisk = true;
                }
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
                commandPathDialectUncertain ||= shellPathIsAmbiguous(toks[i + 1]);
                i += 2;
            } else if (option.startsWith('--work-tree=')) {
                commandExplicitTargetOption = true;
                const target = option.slice('--work-tree='.length);
                commandTargetUncertain = true;
                commandPathDialectUncertain ||= shellPathIsAmbiguous(target);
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
        if (i >= toks.length) continue;
        const verb = toks[i];
        const verbArgs = toks.slice(i + 1);
        // A custom receive-pack can turn a seemingly remote push into a local
        // receive-pack invocation whose hook path is outside the command we
        // inspected. Treat that explicit indirection like a hook override.
        commandBypass ||= gitCommandMayBypassRefGuard(verb, verbArgs);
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
        const ran = gitRun.length ? parseGit(gitRun.join('\n'), cwd) : null;
        if (ran?.prefixHooksRisk) {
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
                explicitTargetOption: commandExplicitTargetOption,
                targetUncertain: commandTargetUncertain,
                pathDialectUncertain: commandPathDialectUncertain,
            });
            sawAdd = true;
        } else if (verb === 'config') {
            if (gitConfigMayMutate(verbArgs)) {
                prefixRisk = true;
                const risk = gitConfigHookRisk(verbArgs, toks, unit.text, cwd, posix);
                const dynamicHookConfig = verbArgs.some((arg) => /[$`]/.test(arg))
                    && (assignedProtectedPath(), assignedHooks);
                prefixHooksRisk ||= risk.touches || dynamicHookConfig;
                if (risk.tampers || dynamicHookConfig) commands.push({ verb: 'aimhooman-hooks', cwd });
                if (!unitPushedState && gitConfigStateRisk(verbArgs, cwd)) {
                    commands.push({ verb: 'aimhooman-state', cwd });
                    unitPushedState = true;
                }
            }
        } else if (verb === 'init') {
            // init copies the hook templates into the hooks directory, and
            // --separate-git-dir moves the directory itself, so the hooks read
            // here are not necessarily the ones the commit runs.
            prefixRisk = true;
            prefixHooksRisk = true;
        } else if (!SAFE_NON_COMMIT_GIT.has(verb)) {
            commands.push({
                verb: 'unknown',
                subcommand: verb,
                args: verbArgs,
                cwd,
                bypassHooks: commandBypass,
                environmentRisk,
                targetEnvironmentRisk: commandTargetEnvironmentRisk,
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
            commands.push({
                verb,
                args: verbArgs,
                cwd,
                noVerify: skip.noVerify,
                bypassHooks: commandBypass,
                environmentRisk,
                targetEnvironmentRisk: commandTargetEnvironmentRisk,
                prefixRisk,
                policyTransitionRisk,
                explicitTargetOption: commandExplicitTargetOption,
                targetUncertain: commandTargetUncertain,
                pathDialectUncertain: commandPathDialectUncertain,
                expansionMaySkipHooks: skip.expanded,
                classification: skip.uncertain ? 'uncertain' : 'mutation',
            });
            policyTransitionRisk ||= raisesPolicyTransitionRisk(verb, verbArgs);
        }
        // git submodule foreach git pull runs with each submodule's own hooks.
        if (ran) {
            mergeGitRun(verb === 'submodule'
                ? { ...ran, commands: ran.commands.filter((candidate) => candidate.verb === 'commit' || skipsGitHooks(candidate) || NOTE_VERBS.has(candidate.verb)) }
                : ran, cwd);
        }
    }
    const indirectCommits = [
        ...pipedShellCommitInvocations(unitCmd, initialCwd),
        ...dynamicLiteralCommitInvocations(cmd, initialCwd),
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
    const opaqueCommitHiding = (loose.opaque || (loose.redirectOnly && (prefixHooksRisk || prefixIndexMutationRisk)))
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
        // Opaque only because ordinary programs are piped into text filters: no
        // substitution, group, loop, background job or hidden code. A pipe lends the
        // programs in it nothing they lack alone, so it is not a reason to refuse
        // a line that holds no Git command. A line that names the hooks or may
        // replace the index is not one of those.
        pipelineOnly: loose.opaque && !loose.sink && !prefixHooksRisk && !prefixIndexMutationRisk
            && !containsOpaquePipeLexeme(looseCmd) && !hasShellControlWord(looseCmd) && !pipesIntoGitViaXargs(looseCmd),
        opaqueCommitHiding,
        opaqueSink: opaqueCommitHiding && (loose.sink || (loose.redirectOnly && (prefixHooksRisk || prefixIndexMutationRisk))),
        stdinCode,
        classification,
        environmentRisk: unique(commands.flatMap((candidate) => candidate.environmentRisk || [])),
        prefixRisk,
        prefixHooksRisk,
        unreadable,
        addPaths,
        commands,
        // What the line exports reaches a substitution that runs after it, and where the line
        // changes directory the substitution runs somewhere other than where it was read.
        nestedMutations: nestedMutations.map((candidate) => ({
            ...candidate,
            ...(persistentEnvironmentRisk.size ? {
                bypassHooks: true,
                hooksPathOverride: candidate.hooksPathOverride || [...persistentEnvironmentRisk].some(gitConfigEnvName),
                environmentRisk: unique([...(candidate.environmentRisk || []), ...persistentEnvironmentRisk]),
                targetEnvironmentRisk: candidate.targetEnvironmentRisk
                    || hasCrossTargetEnvironmentRisk([...persistentEnvironmentRisk], 'git'),
            } : {}),
            targetUncertain: candidate.targetUncertain || changedDirectory,
        })),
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

const CURRENT_SHELL_MUTATORS = new Set([
    '.', 'alias', 'autoload', 'enable', 'eval', 'hash', 'rehash', 'setopt',
    'source', 'unalias', 'unfunction',
]);

// A compound shell segment such as `then git commit` is still tokenized as a
// command whose first word is `then`. Strip only reserved prefixes that can be
// followed by an executable command. The whole input remains uncertain so
// strict denies it, while clean/compliance can inspect the surfaced commit's
// staged content before a host allows execution.
export function unwrapShellControl(input) {
    const tokens = [...input];
    let uncertain = false;
    for (;;) {
        if (SHELL_CONTROL_PREFIXES.has(tokens[0])) {
            tokens.shift();
        } else if (tokens[0] === 'case' && tokens[2] === 'in') {
            // case WORD in PATTERN) COMMAND runs the command like any other.
            tokens.splice(0, 3);
        } else if (tokens.length > 1 && /^\(?[^()]*\)$/.test(tokens[0])) {
            // A case pattern such as a), *) or x|y) ahead of its command.
            tokens.shift();
        } else break;
        uncertain = true;
    }
    return { tokens, uncertain };
}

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
        || NOTE_VERBS.has(candidate.verb);
}

// <<WORD, <<-WORD, <<'WORD' and <<"WORD" at text[at]: the delimiter, whether it
// was quoted (a quoted delimiter keeps the body from being expanded), and where
// the operator ends. <<< is a here-string, not a heredoc.
function heredocOperator(text, at) {
    if (text[at] !== '<' || text[at + 1] !== '<') return null;
    if (text[at + 2] === '<') return { hereString: true, end: at + 3 };
    let i = at + 2;
    const dash = text[i] === '-';
    if (dash) i += 1;
    while (text[i] === ' ' || text[i] === '\t') i += 1;
    let delimiter = '';
    let quoted = false;
    for (; i < text.length && !/[\s;&|<>()]/.test(text[i]); i += 1) {
        const char = text[i];
        if (char === "'" || char === '"') {
            const close = text.indexOf(char, i + 1);
            if (close < 0 || text.slice(i + 1, close).includes('\n')) return null;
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
// the start of the line that is the delimiter, and the index past that line. A
// body with no such line runs to the end of the text, as the shell reads it.
function heredocBody(text, from, { delimiter, dash }) {
    for (let line = from; line < text.length;) {
        let end = text.indexOf('\n', line);
        if (end < 0) end = text.length;
        const content = text.slice(line, end);
        if ((dash ? content.replace(/^\t+/, '') : content) === delimiter) {
            return { end: line, after: Math.min(end + 1, text.length) };
        }
        line = end + 1;
    }
    return { end: text.length, after: text.length };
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

// The index of the last character of the $( ), $(( )), ${ } or ` ` that starts
// at text[at], or null when none does, or -1 when its end cannot be told. Inside
// double quotes (and anywhere else) each is a context of its own: a quote in it
// belongs to it.
function nestedConstructEnd(text, at, nesting = 0, inDouble = false) {
    if (text[at] === '`') return closingBacktick(text, at + 1);
    if (text[at] !== '$') return null;
    if (text[at + 1] === '{') return closingBrace(text, at + 2, inDouble, nesting + 1);
    if (text[at + 1] !== '(') return null;
    return text[at + 2] === '(' ? closingArithmetic(text, at + 3, nesting + 1) : closingParen(text, at + 2, nesting + 1);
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

// The index of the } that closes a ${ } expansion whose text starts at `from`, or
// -1. A quote inside one that sits in double quotes is read differently from one
// shell to the next ("${x:-"it's"}"), so it is given up on: the caller treats it
// as unreadable.
function closingBrace(text, from, inDouble, nesting = 0) {
    if (nesting > MAX_NESTING) return -1;
    for (let i = from; i < text.length; i += 1) {
        const char = text[i];
        if (char === '\\') {
            i += 1;
            continue;
        }
        if (char === '}') return i;
        let end = nestedConstructEnd(text, i, nesting, inDouble);
        if (char === '$' && text[i + 1] === "'" && !inDouble) end = closingAnsiC(text, i + 2);
        if (char === "'" || char === '"') {
            if (inDouble) return -1;
            end = char === "'" ? text.indexOf("'", i + 1) : closingQuote(text, i + 1, nesting + 1);
        }
        if (end === null) continue;
        if (end < 0) return -1;
        i = end;
    }
    return -1;
}

// The index of the last ) of a $(( )) or (( )) whose text starts at `from`, just
// after the two opening parentheses, or -1. Arithmetic holds no heredoc (1 << 2 is
// a shift), and a line break in it is given up on: it may be two subshells.
function closingArithmetic(text, from, nesting = 0) {
    if (nesting > MAX_NESTING) return -1;
    let depth = 2;
    for (let i = from; i < text.length; i += 1) {
        const char = text[i];
        if (char === '\\') {
            i += 1;
            continue;
        }
        if (char === '\n') return -1;
        let end = nestedConstructEnd(text, i, nesting, false);
        if (char === '$' && text[i + 1] === "'") end = closingAnsiC(text, i + 2);
        if (char === "'" || char === '"') end = char === "'" ? text.indexOf("'", i + 1) : closingQuote(text, i + 1, nesting + 1);
        if (end === null) {
            if (char === '(') depth += 1;
            else if (char === ')') {
                depth -= 1;
                if (!depth) return i;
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
function arithmeticReader(text) {
    let budget = 8 * text.length + 256;
    return (from) => {
        if (budget <= 0) return -1;
        const end = closingArithmetic(text, from);
        if (end < 0) budget -= text.length - from;
        return end;
    };
}

// A $(( )) over numbers and names reads as a number to the shell: its < > | & are
// comparison and bit operators, not a redirect, a pipe or a list. Anything else in
// it (a quote, a substitution, a path, two words side by side) may be a command
// the shell reads another way, and stays with the checks for what cannot be read.
const ARITHMETIC_OPERAND = /(?:0[xX][0-9a-fA-F]+|[0-9]+#[0-9A-Za-z@_]+|[0-9]+|\$\{[A-Za-z_][A-Za-z0-9_]*\}|\$[A-Za-z_][A-Za-z0-9_]*|\$[0-9#?$]|[A-Za-z_][A-Za-z0-9_]*)/y;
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

// The line with each plain $(( )) in it replaced by a variable's expansion: a value
// the shell makes of it, and one no path, option or Git subcommand it sits in can be
// read from (git -C g$((0)) is not the directory g000000). A single-quoted one is
// text and is left alone.
function maskPlainArithmetic(text) {
    if (!text.includes('$((')) return text;
    const closing = arithmeticReader(text);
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
            // $((1>2) ) is a subshell: its first ) is not followed by the second, so it stays in the body.
            const end = closing(i + 3);
            if (end > 0 && isPlainArithmetic(text.slice(i + 3, end - 1))) {
                masked += `${text.slice(copied, i)}$AIMHNUM`;
                copied = end + 1;
                i = end;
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
    const pending = [];
    for (let i = from; i < text.length; i += 1) {
        const char = text[i];
        if (char === '\\') {
            i += 1;
        } else if (char === "'" || char === '"') {
            const close = char === "'" ? text.indexOf("'", i + 1) : closingQuote(text, i + 1, nesting + 1);
            if (close < 0) return -1;
            i = close;
        } else if (char === '$' && text[i + 1] === "'") {
            const close = closingAnsiC(text, i + 2);
            if (close < 0) return -1;
            i = close;
        } else if (char === '`' || (char === '$' && (text[i + 1] === '{' || (text[i + 1] === '(' && text[i + 2] === '(')))) {
            const close = nestedConstructEnd(text, i, nesting, false);
            if (close < 0) return -1;
            i = close;
        } else if (char === '(' && text[i + 1] === '(') {
            const close = closingArithmetic(text, i + 2, nesting + 1);
            if (close < 0) return -1;
            i = close;
        } else if (char === '<' && text[i + 1] === '<') {
            const operator = heredocOperator(text, i);
            if (operator) {
                if (!operator.hereString) pending.push(operator);
                i = operator.end - 1;
            }
        } else if (char === '\n' && pending.length) {
            let at = i + 1;
            for (const operator of pending.splice(0)) at = heredocBody(text, at, operator).after;
            i = at - 1;
        } else if (char === '#' && (i === from || /[\s;&|()<>]/.test(text[i - 1]))) {
            const end = text.indexOf('\n', i);
            if (end < 0) return -1;
            i = end - 1;
        } else if (char === 'c' && text.startsWith('case', i) && !/[\w-]/.test(text[i - 1] ?? ' ')
            && CASE_STATEMENT.test(text.slice(i, i + 512))) {
            // The ) that ends a case pattern closes nothing, and this count cannot
            // tell which ) that is, so a case statement is given up on.
            return -1;
        } else if (char === '(') {
            depth += 1;
        } else if (char === ')') {
            depth -= 1;
            if (!depth) return i;
        }
    }
    return -1;
}

const CASE_STATEMENT = /^case\s+\S+\s+in(?![\w-])/;

// What follows the ( of a zsh glob qualifier that runs code: an e, then any
// character that delimits the code. A function the qualifier calls, (+fn), is
// defined in the line, where its body is read like any other command.
const GLOB_QUALIFIER_CODE = /^[^)]*?(?:^|[^\w])e[^\w\s]/;
// The flags of ${(...)x} when one of them is e, which evaluates the value.
const ZSH_EVAL_FLAG = /^\([^)]*e[^)]*\)/;

// The substitutions a line runs, $(...), `...`, <(...) and >(...), outermost
// only: parsing each finds the ones inside it. A single quote keeps them text, a
// double quote does not. Each is {start, end, inner} in the text, with inner null
// when its end cannot be found. The expanded body of a heredoc runs them too.
// Backticks are substitutions only to a POSIX shell: PowerShell escapes with them.
function substitutionSpans(text, backticks = true) {
    const spans = [];
    const pending = [];
    let quote = '';
    let arithmeticEnd = -1;
    const closing = arithmeticReader(text);
    for (let i = 0; i < text.length; i += 1) {
        const char = text[i];
        if (quote === "'") {
            if (char === "'") quote = '';
            continue;
        }
        if (char === '\\') {
            i += 1;
            continue;
        }
        if (char === '"') {
            quote = quote ? '' : '"';
            continue;
        }
        if (char === "'" && !quote) {
            quote = "'";
            continue;
        }
        if (char === '<' && text[i + 1] === '<' && !quote) {
            const operator = heredocOperator(text, i);
            if (operator) {
                if (!operator.hereString) pending.push(operator);
                i = operator.end - 1;
                continue;
            }
        }
        if (char === '\n' && pending.length && !quote) {
            let at = i + 1;
            for (const operator of pending.splice(0)) {
                const body = heredocBody(text, at, operator);
                if (!operator.quoted) {
                    for (const span of substitutionSpans(text.slice(at, body.end), backticks)) {
                        spans.push({ ...span, start: span.start + at, end: span.end + at });
                    }
                }
                at = body.after;
            }
            i = at - 1;
            continue;
        }
        if (char === '`' && backticks) {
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
        // "${x:-"it's"}" is read differently from one shell to the next, and the
        // quotes in it would pair differently here: it cannot be read.
        if (char === '$' && text[i + 1] === '{' && quote === '"' && closingBrace(text, i + 2, true) < 0) {
            spans.push({ start: i, end: text.length, inner: null, kind: 'command' });
            break;
        }
        // Arithmetic is read for the substitutions in it, but 2*(e+1) in it is no
        // glob qualifier.
        if (!quote && ((char === '$' && text[i + 1] === '(' && text[i + 2] === '(')
            || (char === '(' && text[i + 1] === '(' && (i === 0 || /[\s;&|(){]/.test(text[i - 1]))))) {
            arithmeticEnd = closing(i + (char === '$' ? 3 : 2));
        }
        // zsh runs the code of a glob qualifier, *(e:cmd:), and of the flag e in
        // ${(e)x}. Neither is a command this parser reads.
        if ((char === '(' && !quote && i > arithmeticEnd && /[*?\])]/.test(text[i - 1] ?? '')
                && GLOB_QUALIFIER_CODE.test(text.slice(i + 1, i + 257)))
            || (char === '$' && text[i + 1] === '{' && ZSH_EVAL_FLAG.test(text.slice(i + 2, i + 40)))) {
            spans.push({ start: i, end: text.length, inner: null, kind: 'command' });
            break;
        }
        // =( ) at the start of a word is zsh's process substitution into a file.
        const opens = text[i + 1] === '(' && text[i + 2] !== '('
            && (char === '$' || (!quote && (char === '<' || char === '>'
                || (char === '=' && (i === 0 || /[\s;&|(){]/.test(text[i - 1]))))));
        if (!opens) continue;
        // $( ) and backticks hand their output to the line as text; <( ) and >( )
        // hand a file, or a pipe into a program.
        const kind = char === '$' ? 'command' : 'process';
        const close = closingParen(text, i + 2);
        if (close < 0) {
            spans.push({ start: i, end: text.length, inner: null, kind });
            break;
        }
        spans.push({ start: i, end: close + 1, inner: text.slice(i + 2, close), kind });
        i = close;
    }
    return spans;
}

// The line with the ( ) and { } blanked: the guard reads what a group holds, so
// the group itself hides nothing.
function blankGroups(text) {
    let out = '';
    let quote = '';
    for (let i = 0; i < text.length; i += 1) {
        const char = text[i];
        if (quote) {
            out += char;
            if (char === '\\' && quote === '"' && i + 1 < text.length) out += text[++i];
            else if (char === quote) quote = '';
            continue;
        }
        if (char === '\\' && i + 1 < text.length) {
            out += char + text[++i];
            continue;
        }
        if (char === "'" || char === '"') quote = char;
        // A brace inside a word, as in xargs -I{} or {a,b}, is not a group.
        out += char === '(' || char === ')' || ((char === '{' || char === '}') && isBraceGroupToken(text, i)) ? ' ' : char;
    }
    return out;
}

// The line with each substitution whose text holds a quote, a backslash, a #
// or a line break reduced to its delimiters around a plain word: $(X), `X`, <(X).
// Such text changes how a splitter that tracks quotes without nesting reads the
// rest of the line ("$(echo "it's")" leaves a single quote open). The others
// are left as they are.
function maskHazardousSubstitutions(text, spans) {
    let out = '';
    let at = 0;
    for (const span of spans) {
        if (span.inner === null || span.start < at || !/["'\\#\n]/.test(span.inner)) continue;
        const ticks = text[span.start] === '`';
        out += `${text.slice(at, span.start)}${ticks ? '`' : text.slice(span.start, span.start + 2)}X${ticks ? '`' : ')'}`;
        at = span.end;
    }
    return at ? out + text.slice(at) : text;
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
        const ticks = text[span.start] === '`';
        out += `${text.slice(at, span.start)}${settled.has(index) ? '$AIMHSUB' : `${ticks ? '`' : text.slice(span.start, span.start + 2)}X${ticks ? '`' : ')'}`}`;
        at = span.end;
    }
    return at ? out + text.slice(at) : text;
}

// The units of a line as parseGit cuts them.
export function lineUnits(command, posix = true) {
    const normalized = normalizeAnsiCQuotes(command);
    const text = posix ? stripShellComments(normalized) : normalized;
    return shellUnits(maskHazardousSubstitutions(text, substitutionSpans(text, posix)), { escape: posix });
}

// The text each substitution of a line runs, outermost only, $( ) and backticks as
// well as <( ) and >( ): a writer inside one is a command of the line.
export function substitutionBodies(command, posix = true) {
    const normalized = normalizeAnsiCQuotes(command);
    const text = posix ? stripShellComments(normalized) : normalized;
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
    return !run.opaqueCommitHiding && !run.prefixHooksRisk
        && run.commands.every((candidate) => NOTE_VERBS.has(candidate.verb)
            || (candidate.verb !== 'unknown' && gitReadOnlyRefCommand(candidate.verb, candidate.args || [])));
}

// Whether a unit hands its words to a program that takes them as data, and
// writes no file of its own: a redirect can name a path the substitution builds.
function feedsData(unitText) {
    const words = unwrapShellControl(stripCommandGrouping(unwrapShellControl(shellWords(unitText.trim())).tokens)).tokens;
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

// A heredoc body is data to the command that reads it, not a command line:
// $(cat <<'EOF' ... EOF) is how a commit or a pull request message is written,
// and a line of it such as "Never run git push --no-verify" must not read as one.
// A body is dropped when what reads it only prints it (cat and the filters that
// pass text on) and nothing else shares its line; any other body stays, as it is
// for bash <<EOF. An unquoted delimiter still expands the body, so the
// substitutions in it stay.
const HEREDOC_DATA_READERS = new Set([
    'base64', 'cat', 'column', 'cut', 'fmt', 'fold', 'head', 'nl', 'rev', 'sort', 'tac', 'tail',
    'tr', 'uniq', 'wc',
]);

function dataReaderLine(line) {
    const rest = line.replace(/<<-?[^\S\n]*(?:'[^'\n]*'|"[^"\n]*"|\\?[^\s;&|<>()'"]+)/g, ' ')
        .replace(/'[^']*'|"[^"]*"/g, "''");
    if (/[;&`$(){}<>]|\|\|/.test(rest)) return false;
    // cat <<EOF | fold -w 72: the body may pass through a pipe of text filters.
    const [reader, ...sinks] = rest.split('|').map((segment) => shellExecutable(shellWords(segment.trim())[0] ?? ''));
    return HEREDOC_DATA_READERS.has(reader) && sinks.every((sink) => SAFE_PIPE_EXECUTABLES.has(sink));
}

// Whether a heredoc body that stands in the line itself, not inside a
// substitution, leaves a quote open. The body is not shell text, but the
// splitters here read it as such, so "echo it's" in it would turn everything
// after the terminator into one quoted word and the command there would never be
// seen. The shell reads the same lines as data; this parser cannot, so a body
// that would leak a quote is refused.
function heredocBodyLeaksQuote(text) {
    if (!text.includes('<<')) return false;
    const pending = [];
    let quote = '';
    for (let i = 0; i < text.length; i += 1) {
        const char = text[i];
        if (quote) {
            if (char === '\\' && quote === '"') i += 1;
            else if (char === quote) quote = '';
            continue;
        }
        if (char === '\\') {
            i += 1;
        } else if (char === "'" || char === '"') {
            quote = char;
        } else if (char === '<' && text[i + 1] === '<') {
            const operator = heredocOperator(text, i);
            if (operator) {
                if (!operator.hereString) pending.push(operator);
                i = operator.end - 1;
            }
        } else if (char === '\n' && pending.length) {
            let at = i + 1;
            for (const operator of pending.splice(0)) {
                const body = heredocBody(text, at, operator);
                if (endsInsideQuote(text.slice(at, body.end))) return true;
                at = body.after;
            }
            i = at - 1;
        } else if ((char === '$' || char === '<' || char === '>') && text[i + 1] === '(' && text[i + 2] !== '(') {
            // A substitution is parsed on its own, with its heredocs.
            const close = closingParen(text, i + 2);
            if (close < 0) return false;
            i = close;
        }
    }
    return false;
}

function endsInsideQuote(text) {
    let quote = '';
    for (let i = 0; i < text.length; i += 1) {
        const char = text[i];
        if (quote) {
            if (char === '\\' && quote === '"') i += 1;
            else if (char === quote) quote = '';
        } else if (char === '\\') {
            i += 1;
        } else if (char === "'" || char === '"') {
            quote = char;
        }
    }
    return quote !== '';
}

function dropDataHeredocs(text) {
    if (!text.includes('<<')) return text;
    let out = '';
    let copied = 0;
    let lineStart = 0;
    let quote = '';
    const pending = [];
    for (let i = 0; i < text.length; i += 1) {
        const char = text[i];
        if (quote) {
            // A substitution inside double quotes reads its own quotes.
            const end = quote === '"' ? nestedConstructEnd(text, i, 0, true) : null;
            if (end !== null) {
                if (end < 0) return text;
                i = end;
                continue;
            }
            if (char === '\\' && quote === '"') i += 1;
            else if (char === quote) quote = '';
            continue;
        }
        if (char === '\\') {
            i += 1;
        } else if (char === "'" || char === '"') {
            quote = char;
        } else if (char === '<' && text[i + 1] === '<') {
            const operator = heredocOperator(text, i);
            if (operator) {
                if (!operator.hereString) pending.push({ ...operator, start: i });
                i = operator.end - 1;
            }
        } else if (char === '\n') {
            if (pending.length) {
                const data = dataReaderLine(text.slice(lineStart, i));
                let at = i + 1;
                // A reader that only prints its body is left alone on its line: the
                // operator goes with the body and the terminator.
                if (data) {
                    for (const operator of pending) {
                        out += text.slice(copied, operator.start);
                        copied = operator.end;
                    }
                }
                out += text.slice(copied, at);
                for (const operator of pending.splice(0)) {
                    const body = heredocBody(text, at, operator);
                    if (data) {
                        if (!operator.quoted) {
                            for (const span of substitutionSpans(text.slice(at, body.end))) {
                                if (span.inner !== null) out += `$(${span.inner})\n`;
                            }
                        }
                    } else {
                        out += text.slice(at, body.after);
                    }
                    at = body.after;
                }
                copied = at;
                i = at - 1;
            }
            lineStart = i + 1;
        }
    }
    return out + text.slice(copied);
}

// ( and { group commands without changing what the words inside run, so
// (git -c core.hooksPath=/dev/null commit) is that commit. The shell splits a
// parenthesis off a word and this tokenizer does not, so one glued to the first
// word is taken off, and as many at the end; (( is arithmetic and stays. A lone
// } or ) only closes a group an earlier unit opened.
// A unit's words without the grouping of the line around it: the ( that opens a subshell,
// and the ) a unit holds beyond its own, which ends a subshell an earlier unit opened. It
// is glued to the last word, so the subcommand of aimhooman uninstall) is uninstall) unless
// it is taken off. So is the backtick that ends a substitution an earlier unit opened.
export function groupedWords(tokens, text, endsSubstitution = false) {
    const words = stripCommandGrouping(tokens, Math.max(0, -shellSubshellState(text).delta));
    const last = words.length - 1;
    if (endsSubstitution && last >= 0 && words[last].endsWith('`') && /[^\\]`\s*$/.test(text)) {
        if (words[last] === '`') words.pop();
        else words[last] = words[last].slice(0, -1);
    }
    return words;
}

function stripCommandGrouping(tokens, closers = 0) {
    // Positions, not slices: a line of nothing but ( made every slice copy the rest.
    let start = 0;
    let first = tokens[0];
    let parens = closers;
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
    const words = tokens.slice(start);
    if (words.length) words[0] = first;
    let end = words.length;
    while (braces && end > 0 && words[end - 1] === '}') {
        end -= 1;
        braces -= 1;
    }
    let tail;
    while (parens && end > 0) {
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

function applyDirectoryChange(state, tokens, unwrapped, operator, directoryExecutionUncertain, unitInSubshell) {
    const directoryTokens = directoryCommandTokens(tokens);
    if (String(directoryTokens[0]).replace(/^[({]+/, '') === 'cd') {
        const args = directoryTokens.slice(1);
        const hasEndOfOptions = args[0] === '--';
        const positionals = hasEndOfOptions ? args.slice(1) : args;
        const path = positionals[0];
        const directoryEnvironmentRisk = assignmentRiskNames(unwrapped.assignments)
            .some((name) => name === 'CDPATH' || name === 'HOME');
        const hasExpansion = shellPathHasExpansion(path);
        if (hasExpansion) state.expandedCwd = true;
        if (unitInSubshell || unwrapped.targetUncertain) {
            state.targetUncertain = true;
            state.pathDialectUncertain ||= shellPathIsAmbiguous(path);
        } else if (positionals.length !== 1
            || (!hasEndOfOptions && path?.startsWith('-'))
            || path === '-'
            || hasExpansion) {
            state.targetUncertain = true;
        } else {
            state.cwd = resolveShellPath(state.cwd, path);
            state.expandedCwd = false;
            state.targetUncertain ||= directoryExecutionUncertain
                || directoryEnvironmentRisk
                || cdpathMayRedirect(path)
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
    );
    if (stackChange) {
        state.cwd = stackChange.cwd;
        if (stackChange.expanded) state.expandedCwd = true;
        else if (!stackChange.uncertain) state.expandedCwd = false;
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

function updateDirectoryStack(tokens, cwd, stack, followingOperator) {
    const command = directoryCommandTokens(tokens);
    const executable = shellExecutable(command[0]);
    if (executable !== 'pushd' && executable !== 'popd') return null;
    const args = command.slice(1);
    const conditionalOnSuccess = followingOperator === '&&' || followingOperator === null;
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
        if (shellPathHasExpansion(path)) {
            return { cwd, uncertain: true, pathDialectUncertain: false, expanded: true };
        }
        stack.push(cwd);
        return {
            cwd: resolveShellPath(cwd, path),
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
    '--exclude', '--exclude-dir', '--exclude-from', '--include', '--ignore',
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
    const reader = DATA_ARGUMENT_PROGRAMS.has(executable);
    const targets = [
        ...redirectTargets(source, Infinity, { escape: isPosix }),
        ...sedWriteTargets(tokens),
    ];
    const inHooksDir = /(?:^|\/)\.git\/hooks(?:\/|$)/i.test(String(cwd || '').replace(/\\/g, '/'));
    if (inHooksDir && (!reader || targets.some((target) => /[$`]/.test(target)))) return true;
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
            if (namesGitInternals(cand, destroys) || namesGlobalGitConfig(cand)) return true;
            if (!inGit || /[\r\n\t]|^\s|\s$/.test(cand) || /^[/~\\$]/.test(cand)) return false;
            return namesGitInternals(posix.join(gitBase, String(cand).replace(/\\/g, '/')), destroys);
        });
    };
    if ([...paths, ...targets].some(matchesProtected)) return true;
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
                const resolvedDest = inGit && rawDest && !/[\r\n\t]|^\s|\s$/.test(rawDest) && !/^[/~\\$]/.test(rawDest)
                    ? posix.join(gitBase, rawDest.replace(/\\/g, '/'))
                    : rawDest;
                if (namesGitInternals(resolvedDest, true) && !namesGitInternals(resolvedDest, false)) {
                    for (const src of sources) {
                        const base = pathLastSegment(unescapeNonPosix(src, isPosix));
                        if (base && namesGitInternals(posix.join(resolvedDest.replace(/\\/g, '/'), base), false)) {
                            return true;
                        }
                    }
                }
            }
        }
    }
    return false;
}

function interpreterCodeTouchesHooks(tokens, cwd = '') {
    const program = interpreterCode(tokens);
    if (!program?.code) return false;
    const code = program.code.replace(/\\/g, '/');
    return /(?:^|[\s"'=/(`])\.git\/h(?!ead\b)/i.test(code)
        || /(?:^|[\s"'=/(`])\.git\/config\b/i.test(code)
        || /--git-path\s+hooks\b/i.test(code)
        || /(?:^|[\s"'=/(`])(?:\.gitconfig|\.config\/git\/config|\/etc\/gitconfig)\b/i.test(code)
        || (insideGitDirectory(cwd) && /(?:^|[\s"'=/(`])(?:hooks|config(?:\.worktree)?)\b/i.test(code));
}

// Whether the word is a path to the hooks directory or the config file inside a
// .git, or a glob that can match them, or the .git directory itself when the
// command removes or moves what it names.
function namesGitInternals(word, destroys) {
    const text = String(word || '');
    if (!text || /[\r\n\t]|^\s|\s$/.test(text)) return false;
    const segments = posix.normalize(text.replace(/\\/g, '/')).replace(/\/+$/, '').split('/');
    const at = segments.findIndex((segment) => segment.toLowerCase() === '.git');
    if (at < 0) return false;
    if (at > 0 && /\s$/.test(segments[at - 1])) return false;
    if (at === segments.length - 1) return destroys;
    const next = segments[at + 1].toLowerCase();
    const last = at + 2 === segments.length;
    return next === 'hooks' || ((next === 'config' || next === 'config.worktree') && last)
        || (/[*?[]/.test(next) && !/\s/.test(next)
            && (globMatches(next, 'hooks') || (last && (globMatches(next, 'config') || globMatches(next, 'config.worktree')))));
}

function namesGlobalGitConfig(word) {
    const text = String(word || '');
    if (!text || /[\r\n\t]|^\s|\s$|\s\/|\/\s/.test(text)) return false;
    const normalized = posix.normalize(text.replace(/\\/g, '/'));
    if (/(?:^|\/)[^/]*\s~/.test(normalized)) return false;
    return /(?:^|\/)\.gitconfig$|(?:^|\/)\.config\/git\/config$|^\/etc\/gitconfig$|^\$\{?XDG_CONFIG_HOME\}?\/git\/config$/i
        .test(normalized);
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
// such as hooks/pre-commit names the hooks.
function insideGitDirectory(path) {
    return /(?:^|\/)\.git(?:\/|$)/i.test(String(path || '').replace(/\\/g, '/'));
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

// An unquoted > or >> that writes a file. fd duplications (2>&1, >&2, >&-)
// write none.
function hasFileRedirect(text) {
    return redirectTargets(text, 1).length > 0;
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
    let quote = '';
    for (let i = 0; i < text.length; i += 1) {
        const char = text[i];
        if (quote) {
            if (char === quote) quote = '';
            else if (escape && char === '\\' && quote === '"') i += 1;
            continue;
        }
        if (escape && char === '\\') {
            i += 1;
            continue;
        }
        if (char === "'" || char === '"') {
            quote = char;
            continue;
        }
        if (char !== '<') continue;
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

// The files the unquoted > and >> of a command write, up to limit of them.
// Characters are compared in place: slicing the rest of a long line at each >
// made a run of >&2 quadratic.
export function redirectTargets(text, limit = Infinity, { escape = true } = {}) {
    const targets = [];
    let quote = '';
    for (let i = 0; i < text.length && targets.length < limit; i += 1) {
        const char = text[i];
        if (quote) {
            if (char === quote) quote = '';
            else if (escape && char === '\\' && quote === '"') i += 1;
            continue;
        }
        if (escape && char === '\\') {
            i += 1;
            continue;
        }
        if (char === "'" || char === '"') {
            quote = char;
            continue;
        }
        if (char !== '>' || text[i + 1] === '(' || (text[i + 1] === '&' && /[0-9-]/.test(text[i + 2] ?? ''))) continue;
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

function hereStringTargets(source, isPosix = true) {
    if (!isPosix || !source || !source.includes('<<<')) return [];
    const payloads = [];
    let quote = '';
    for (let i = 0; i < source.length; i += 1) {
        const char = source[i];
        if (quote) {
            if (char === quote) quote = '';
            else if (char === '\\' && quote === '"') i += 1;
            continue;
        }
        if (char === '\\') {
            i += 1;
            continue;
        }
        if (char === "'" || char === '"') {
            quote = char;
            continue;
        }
        if (char === '<' && source[i + 1] === '<' && source[i + 2] === '<') {
            let at = i + 3;
            while (at < source.length && /\s/.test(source[at])) at += 1;
            const { word, end } = scanShellWordAt(source, at, true);
            if (word) payloads.push(word);
            i = Math.max(i + 2, end - 1);
        }
    }
    return payloads;
}

function hereStringPayload(tokens, source, isPosix = true) {
    if (!isPosix || !tokens.length || !WRAPPED_SHELLS.has(shellExecutable(tokens[0])) || !source.includes('<<<')) {
        return null;
    }
    const payloads = hereStringTargets(source, true);
    return payloads.length ? payloads.join('\n') : null;
}

// aimhooman's own commands that loosen what this guard enforces: allow and
// review add exceptions, policy-review accepts a weaker policy, override remove
// and reset drop deny rules, uninstall takes the hooks away, and init with
// --profile can change the profile. Found at the start of a command, by name or
// path, or after the program that launches it (npx, node, npm exec); the word
// aimhooman among another command's arguments, as in cd aimhooman or a message
// that says "run aimhooman allow", is not one.
const AIMHOOMAN_LAUNCHERS = new Set(['bun', 'bunx', 'deno', 'node', 'nodejs', 'npm', 'npx', 'pnpm', 'pnpx', 'yarn']);

function namesAimhooman(word) {
    return /^aimhooman(?:@\S*)?(?:\.[cm]?js)?$/i.test(String(word ?? '').replace(/\\/g, '/').split('/').at(-1));
}

// With adjacent, the subcommand is the word right after the name: the words of a
// program that merely has aimhooman among its arguments follow it.
function aimhoomanInvocation(tokens, { adjacent = false } = {}) {
    let at = 0;
    if (!namesAimhooman(tokens[0])) {
        if (!AIMHOOMAN_LAUNCHERS.has(shellExecutable(tokens[0]))) return null;
        at = 1;
        while (at < tokens.length && (tokens[at].startsWith('-') || ['dlx', 'exec', 'run', 'x'].includes(tokens[at]))) at += 1;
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

// $A allow x where the line sets A to aimhooman: the variable is read as the
// command. One set to a value the line does not show, or not set in it, is not.
function expandedAimhoomanInvocation(tokens, setNames) {
    const name = /^\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?$/.exec(tokens[0] ?? '')?.[1];
    return name && namesAimhooman(setNames().get(name)) ? aimhoomanInvocation(['aimhooman', ...tokens.slice(1)]) : null;
}

// Programs that change nothing in the files they name, so they change the
// guard's state only through a redirect.
const FILE_READERS = new Set([
    ...READ_ONLY_SHELL_COMMANDS,
    'cd', 'popd', 'pushd',
    'ack', 'ag', 'cat', 'cmp', 'diff', 'du', 'egrep', 'fgrep', 'file', 'grep', 'head',
    'hexdump', 'jq', 'less', 'ls', 'md5', 'md5sum', 'more', 'od', 'rg', 'sha1sum',
    'sha256sum', 'shasum', 'stat', 'tail', 'tree', 'wc', 'xxd',
]);

function namesAimhoomanState(word) {
    const text = String(word || '');
    if (!text || /[\r\n\t]|^\s|\s$/.test(text)) return false;
    const segments = posix.normalize(text.replace(/\\/g, '/')).replace(/\/+$/, '').split('/');
    const at = segments.findIndex((segment) => segment.toLowerCase() === '.git');
    if (at < 0 || at + 1 >= segments.length) return false;
    if (at > 0 && /\s$/.test(segments[at - 1])) return false;
    const next = segments[at + 1].toLowerCase();
    return next === 'aimhooman'
        || (/[*?[]/.test(next) && !/\s/.test(next) && globMatches(next, 'aimhooman'));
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
        return namesAimhoomanState(posix.join(gitBase, text.replace(/\\/g, '/')));
    });
}

// Whether a command writes or removes aimhooman's state in .git/aimhooman: the
// commits it refused, the overrides, the profile. Only a path word counts, so a
// commit message that mentions the directory is not a path. A reader changes it
// only through a redirect.
function mayChangeAimhoomanState(tokens, source, cwd, isPosix = true) {
    const inState = /(?:^|\/)\.git\/aimhooman(?:\/|$)/i.test(String(cwd || '').replace(/\\/g, '/'));
    const inGit = insideGitDirectory(cwd);
    const gitBase = inGit ? String(cwd).replace(/\\/g, '/') : '';
    const namesSingle = (word) => {
        if (namesAimhoomanState(word)) return true;
        const text = String(word || '');
        if (!inGit || !text || /[\r\n\t]|^\s|\s$/.test(text) || /^[/~\\$]/.test(text)) return false;
        return namesAimhoomanState(posix.join(gitBase, text.replace(/\\/g, '/')));
    };
    const names = (word) => {
        if (namesSingle(word)) return true;
        if (isPosix) return false;
        const unescaped = unescapeNonPosix(word, false);
        return unescaped !== word && namesSingle(unescaped);
    };
    const targets = [
        ...redirectTargets(source, Infinity, { escape: isPosix }),
        ...sedWriteTargets(tokens),
    ];
    const executable = shellExecutable(unescapeNonPosix(tokens[0], isPosix));
    const reader = FILE_READERS.has(executable);
    if (inState && (!reader || targets.length)) return true;
    const argPaths = [];
    if (!reader) {
        const hasTargetDirFlag = COPY_TARGET_DIR_COMMANDS.has(executable) || executable === 'mv';
        const copyValueShortChars = executable === 'install' ? 'Smog' : 'S';
        const gitConfigArgs = extractGitConfigArgs(tokens);
        if (gitConfigArgs) {
            for (const target of parseGitConfigArgs(gitConfigArgs).fileTargets) argPaths.push(target);
        }
        for (let i = 1; i < tokens.length; i += 1) {
            const word = tokens[i];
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
                ? posix.join(gitBase, raw.replace(/\\/g, '/'))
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
        const code = program?.code?.replace(/\\/g, '/') ?? '';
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
    'am', 'branch', 'checkout', 'cherry-pick', 'commit', 'merge', 'pull', 'read-tree', 'rebase',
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
    'replace', 'reset', 'restore', 'revert', 'rm', 'stash', 'switch', 'symbolic-ref',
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
    'pull', 'push', 'rebase', 'remote', 'replace', 'reset', 'revert', 'stash', 'switch',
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
    'add', 'checkout', 'mv', 'read-tree', 'reset', 'rm', 'switch', 'update-index',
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
    const text = String(word || '');
    if (!text || /[\r\n\t]|^\s|\s$/.test(text)) return false;
    const segments = posix.normalize(text.replace(/\\/g, '/')).replace(/\/+$/, '').split('/');
    const at = segments.findIndex((segment) => segment.toLowerCase() === '.git');
    if (at < 0 || at + 1 >= segments.length) return false;
    if (at > 0 && /\s$/.test(segments[at - 1])) return false;
    const next = segments[at + 1].toLowerCase();
    return next === 'hooks' || (/[*?[]/.test(next) && !/\s/.test(next) && globMatches(next, 'hooks'));
}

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
        ...redirectTargets(source, Infinity, { escape: isPosix }),
    ].some((target) => {
        const cleanTarget = unescapeNonPosix(target, isPosix);
        return namesHooksPath(cleanTarget)
            || (inGit && !/[\r\n\t]|^\s|\s$/.test(cleanTarget) && !/^[/~\\$]/.test(cleanTarget)
                && namesHooksPath(posix.join(gitBase, cleanTarget.replace(/\\/g, '/'))));
    });
    const touches = isEdit || touchesProtectedSection || writesHooksDir || commandMayTouchHooks(tokens, source, cwd, isPosix);
    // Unsetting a dangerous override (hook.*, include.path, protocol.ext.allow)
    // is the remediation aimhooman itself prescribes; setting them, editing
    // config directly, removing/renaming protected sections, writing into
    // .git/hooks, or altering core.hooksPath disarms the managed hooks.
    const isUnset = parsed.leadingUnsetFlag || subcommand === 'unset';
    const unsettingNonHooksPath = isUnset && !isEdit && !touchesProtectedSection && !writesHooksDir
        && !/\bhookspath\b/i.test(pathText(tokens, source));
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

// A verb missing from this list is captured as 'unknown' before the ref-mutation
// branch below is ever reached, so membership here is what lets a verb be
// modelled at all. Ref-moving verbs need both lists, never this one alone.
export const SAFE_NON_COMMIT_GIT = new Set([
    'add', 'am', 'annotate', 'apply', 'archive', 'bisect', 'blame', 'branch', 'bundle', 'cat-file',
    'check-attr', 'check-ignore', 'check-mailmap', 'check-ref-format', 'checkout',
    'cherry', 'cherry-pick', 'clean', 'clone', 'column', 'commit-graph', 'config', 'count-objects',
    'credential', 'describe',
    'diff', 'diff-files', 'diff-index', 'diff-tree', 'difftool', 'fetch', 'fmt-merge-msg', 'for-each-ref',
    'format-patch', 'fsck', 'gc', 'get-tar-commit-id', 'grep', 'hash-object', 'help', 'index-pack', 'init',
    'interpret-trailers',
    'log', 'ls-files', 'ls-remote', 'ls-tree', 'maintenance', 'merge', 'merge-base', 'merge-tree',
    'mktag', 'mktree', 'mv',
    'name-rev', 'notes', 'pack-objects', 'patch-id', 'prune', 'pull', 'push', 'range-diff', 'read-tree',
    'rebase',
    'reflog', 'remote', 'repack', 'replace', 'rerere', 'reset', 'restore', 'rev-list', 'rev-parse',
    'revert',
    'rm', 'shortlog', 'show', 'show-branch', 'show-index', 'show-ref', 'sparse-checkout', 'stash', 'status',
    'stripspace', 'submodule', 'switch', 'symbolic-ref', 'tag', 'unpack-objects', 'update-index',
    'update-ref', 'var', 'verify-commit', 'verify-pack', 'verify-tag', 'version', 'whatchanged',
    'worktree', 'write-tree',
]);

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
    ...SAFE_NON_COMMIT_GIT, ...GIT_REF_MUTATION_COMMANDS, ...GIT_POLICY_TRANSITION_COMMANDS,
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
export function hookSkipOptions(verb, args) {
    if (!['push', 'merge', 'pull'].includes(verb)) return { noVerify: false, uncertain: false, expanded: false };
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
        uncertain ||= /[$`].*--/.test(arg) || globOrBraceMayBeOption(arg);
        expanded ||= /[$`]/.test(arg);
    }
    // merge and pull skip only hooks that strict alone requires, so there an
    // expansion counts as --no-verify, not as a ref update nothing can verify.
    if (verb !== 'push' && (uncertain || expanded)) return { noVerify: true, uncertain: false, expanded: false };
    return { noVerify, uncertain, expanded };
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
// the hooks, the guard's state or its policy. They are refused wherever they
// appear, whatever program the words turn out to start.
function guardTamperNotes(ran, withAdmin = false) {
    return ran.commands.filter((candidate) => (
        candidate.verb === 'aimhooman-hooks' || candidate.verb === 'aimhooman-state'
        || (withAdmin && candidate.verb === 'aimhooman')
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
function expandedWordRuns(rawTokens, setNames, cwd, reads) {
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
    // $(npm bin)/eslint: once whole, a literal last segment names the program, unless
    // the program is Git or aimhooman, whose words are the ones this reads.
    if (!commandWordExpands(word) && !/^(?:git(?:\.exe)?|aimhooman(?:\.[a-z]+)?)$/i.test(word.slice(word.lastIndexOf('/') + 1))) {
        return { mayRunGit: false, notes, payload: null };
    }
    if (/(?:^|[^a-z])aimhooman(?![a-z])/i.test(word)) {
        const admin = aimhoomanInvocation(['aimhooman', ...args]);
        if (admin) notes.push({ verb: 'aimhooman', ...admin });
    }
    if (/\$(?:[@*0-9]|\{[#!]?[@*0-9])/.test(word)) return result(true);
    // Inside ${...}, a ? or a comma belongs to the expansion: ${PYTHON:?}.
    const plain = word.replace(/\$\{[^{}]*\}/g, '$');
    if (/[*?]/.test(plain) || inOrder(plain, [/\[/, /\]/]) || inOrder(plain, [/\{/, /,|\.\./, /\}/])) return result(true);
    if (/(?:^|[^a-z])git(?![a-z])/i.test(word)) {
        // $GIT status reads like git status; anything glued to it can hide more.
        if (!args.length || !/^\$(?:[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*\})$/.test(word)) return result(true);
        const ran = read(['git', ...args].map(quoteShellWord).join(' '));
        notes.push(...guardTamperNotes(ran));
        return result(Boolean(ran.unreadable) || ran.commands.some(isGuardedCandidate));
    }
    for (const [, name] of word.matchAll(/\$\{?[#!]?([A-Za-z_][A-Za-z0-9_]*)/g)) {
        if (!setNames().has(name)) continue;
        const value = setNames().get(name);
        if (!value || (word !== `$${name}` && word !== `\${${name}}`)) return result(true);
        const ran = read([value, ...args].map(quoteShellWord).join(' '));
        notes.push(...guardTamperNotes(ran));
        return result(Boolean(ran.unreadable) || ran.commands.some(isGuardedCandidate));
    }
    // On its own it can hold a whole command, unless a literal start makes it a
    // path to one program, as in ./$SCRIPT.
    if (!args.length) return result(/^[$`]/.test(word));
    const ran = read(['git', ...args].map(quoteShellWord).join(' '));
    notes.push(...guardTamperNotes(ran));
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

// What a line sets, in one pass each: a plain NAME=value keeps its value, and
// anything else that can set a name (read, for, printf -vNAME, ${NAME:=...}, a
// value with an expansion, two different values) leaves null, an unknown.
function namesSetIn(line) {
    const names = new Map();
    for (const [, name, raw] of line.matchAll(/(?:^|[\s;&|(){}])([A-Za-z_][A-Za-z0-9_]*)\+?=([^\s;&|()<>]*)/g)) {
        const value = raw.replace(/^(["'])([^"'$`\\*?[\]{}]*)\1$/, '$2');
        const plain = /^[^"'$`\\*?[\]{}]*$/.test(value) && (!names.has(name) || names.get(name) === value);
        names.set(name, plain ? value : null);
    }
    for (const [, assigned, viaOption] of line.matchAll(/\$\{([A-Za-z_][A-Za-z0-9_]*):?=|-v[^\S\n]*([A-Za-z_][A-Za-z0-9_]*)/g)) {
        names.set(assigned ?? viaOption, null);
    }
    for (const [, words] of line.matchAll(/\b(?:for|getopts|mapfile|read|readarray|select)\b([^;&|\n]*)/g)) {
        for (const [name] of words.matchAll(/[A-Za-z_][A-Za-z0-9_]*/g)) names.set(name, null);
    }
    return names;
}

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
const URL_VERBS = new Set(['archive', 'clone', 'config', 'fetch', 'ls-remote', 'pull', 'push', 'remote', 'submodule']);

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
        if (/^GIT_CONFIG_VALUE_\d+$/.test(name)) return [value, ...extCommands(value)];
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
} = {}) {
    let quote = '';
    let escaped = false;
    // >| is a redirect that overrides noclobber, not a pipe after a >.
    let afterRedirect = false;
    for (let i = 0; i < command.length; i++) {
        const char = command[i];
        const noclobber = afterRedirect && char === '|';
        afterRedirect = false;
        if (escaped) {
            escaped = false;
            continue;
        }
        if (char === '\\' && quote !== "'") {
            escaped = true;
            continue;
        }
        if (quote) {
            if (quote === '"' && (char === '`' || (char === '$' && command[i + 1] === '('))) {
                return true;
            }
            if (char === quote) quote = '';
            continue;
        }
        if (char === "'" || char === '"') {
            quote = char;
            continue;
        }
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
        if (payload && char === '>' && command[i + 1] !== '(') {
            afterRedirect = true;
            continue;
        }
        if (payload && noclobber) continue;
        if (payload && char === '&' && (command[i - 1] === '>' || command[i + 1] === '>')) continue;
        // The program a pipe feeds, cut at the next shell metacharacter (| head; ls
        // feeds head) and read from a short window, which a longer name is not.
        if (payload && char === '|') {
            const [first = '', ...after] = shellWords(command.slice(i + 1, i + 257), 10).map(String);
            const sink = shellExecutable(first.split(/[;&|)]/)[0]);
            // The sink's own words end where the next command starts.
            const own = after.findIndex((word) => /^(?:\|\|?|&&?|;)$/.test(word));
            if (safePipes.has(sink)
                || (programFilters && (PIPE_INTO_READ_LOOP.has(sink)
                    || textFilterIsData(sink, own < 0 ? after : after.slice(0, own))))) continue;
        }
        if (char === '`' || char === '(' || char === ')' || char === '<' || char === '>') return true;
        if (char === '|' || char === '&') return true;
    }
    return controlFlow && hasShellControlWord(command);
}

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
    if (['awk', 'gawk', 'mawk', 'nawk'].includes(program)) {
        if (words.some((word) => {
            if (word === '-f' || /^-[^Fv]*f/.test(word)) return true;
            if (word.startsWith('--')) {
                const name = word.split('=', 1)[0];
                if (name.length >= 4 && '--file'.startsWith(name)) return true;
                if (program === 'gawk' && (
                    (name.length >= 5 && '--include'.startsWith(name))
                    || (name.length >= 4 && '--load'.startsWith(name))
                    || (name.length >= 4 && '--exec'.startsWith(name))
                )) {
                    return true;
                }
                return false;
            }
            return program === 'gawk' && /^-[^Fv]*[ilE]/.test(word);
        })) {
            return false;
        }
        return !/\b(?:system|getline|popen|ENVIRON)\b|(?:^|[^|])\|(?!\|)/.test(text);
    }
    if (program === 'sed') {
        const inspected = inspectSedInvocation(['sed', ...words]);
        return !inspected.sawFile && !inspected.sawInPlace && !inspected.sawExec && inspected.targets.length === 0;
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
    let quote = '';
    let escaped = false;
    // >| is a redirect that overrides noclobber, not a pipe after a >.
    let afterRedirect = false;
    for (let i = 0; i < command.length; i += 1) {
        const char = command[i];
        const noclobber = afterRedirect && char === '|';
        afterRedirect = false;
        if (escaped) { escaped = false; continue; }
        if (char === '\\' && quote !== "'") { escaped = true; continue; }
        if (quote) {
            if (char === quote) quote = '';
            continue;
        }
        if (char === "'" || char === '"') { quote = char; continue; }
        if (char === '>') { afterRedirect = true; continue; }
        if (noclobber) continue;
        if (char === '|' && command[i + 1] === '|') { i += 1; continue; }
        if (char === '|') return true;
    }
    return false;
}

export function shellUnits(s, { escape = true } = {}) {
    const out = [];
    let segment = '';
    let quote = '';
    let escaped = false;
    const push = (operator) => {
        if (segment.trim()) out.push({ text: segment, operator });
        segment = '';
    };
    // >| is a redirect that overrides noclobber, not a pipe after a >.
    let afterRedirect = false;
    for (let i = 0; i < s.length; i++) {
        const c = s[i];
        const noclobber = escape && afterRedirect && c === '|';
        afterRedirect = false;
        if (escaped) {
            segment += c;
            escaped = false;
        } else if (escape && c === '\\' && quote !== "'") {
            segment += c;
            escaped = true;
        } else if (quote) {
            segment += c;
            if (c === quote) quote = '';
        } else if (c === "'" || c === '"') {
            segment += c;
            quote = c;
        } else if (c === '&' && (s[i - 1] === '>' || s[i - 1] === '<' || s[i + 1] === '>')) {
            segment += c;
        } else if (noclobber) {
            segment += c;
        } else if (c === ';' || c === '\n' || c === '|' || c === '&') {
            let operator = c;
            if ((c === '|' && s[i + 1] === '|') || (c === '&' && s[i + 1] === '&')) {
                operator += s[++i];
            }
            push(operator);
        } else {
            segment += c;
            afterRedirect = c === '>';
        }
    }
    push(null);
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

// The pipe sinks above, and tee: it writes its input to files and runs nothing,
// so a line that pipes into it hides no command.
const PIPE_SINKS_THAT_ONLY_STORE = new Set([...SAFE_PIPE_EXECUTABLES, 'tee']);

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
    // language runtimes used as direct tools (eval flags excluded in safeBuildPipeSource)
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
    let quote = '';
    let escaped = false;
    for (let i = 0; i < command.length; i += 1) {
        const char = command[i];
        const prev = command[i - 1];
        const next = command[i + 1];
        if (escaped) { escaped = false; continue; }
        if (char === '\\' && quote !== "'") { escaped = true; continue; }
        if (quote) {
            if (quote === '"' && (char === '`' || (char === '$' && next === '('))) return true;
            if (char === quote) quote = '';
            continue;
        }
        if (char === "'" || char === '"') { quote = char; continue; }
        // Brace expansion (`{a,b}`, `{owner}`) is not opaque: it only expands to
        // arguments for the same command and cannot feed code into a pipe sink.
        // Brace groups (`{ list; }`) are opaque. See isBraceGroupToken.
        if (char === '{' || char === '}') {
            if (isBraceGroupToken(command, i)) return true;
            continue;
        }
        if (char === '`' || char === '(' || char === ')') return true;
        if (char === '$' && (next === '(' || next === '{')) return true;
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
    let segment = '';
    let quote = '';
    let escaped = false;
    let afterRedirect = false;
    for (let i = 0; i < command.length; i += 1) {
        const char = command[i];
        const noclobber = afterRedirect && char === '|';
        afterRedirect = false;
        if (escaped) { segment += char; escaped = false; continue; }
        if (char === '\\' && quote !== "'") { segment += char; escaped = true; continue; }
        if (quote) { segment += char; if (char === quote) quote = ''; continue; }
        if (char === "'" || char === '"') { segment += char; quote = char; continue; }
        if (char === '|' && command[i + 1] !== '|' && !noclobber) { segments.push(segment); segment = ''; continue; }
        segment += char;
        afterRedirect = char === '>';
    }
    segments.push(segment);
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
    return words;
}

const PYTHON_BOOLEAN_LONG_OPTIONS = new Set([
    '--help', '--help-env', '--help-xoptions', '--help-all', '--version',
]);
const PYTHON_VALUE_LONG_OPTIONS = new Set(['--check-hash-based-pycs']);
const PYTHON_OPAQUE_MODULES = new Set([
    'timeit', 'code', 'pdb', 'asyncio', 'idlelib', 'idlelib.idle', 'idlelib.pyshell', 'runpy',
]);
const PYTHON_DELEGATED_MODULES = new Set([
    'uv', 'poetry', 'pdm', 'rye', 'pipx',
]);
const PYTHON_PROFILE_SPEC = {
    boolFlags: new Set(['-h', '--help', '-m']),
    boolShortChars: 'hm',
    valueFlags: new Set(['-o', '--outfile', '-s', '--sort']),
    allowShortValueAttach: true,
    allowLongPrefix: true,
};
const PYTHON_TRACE_SPEC = {
    boolFlags: new Set([
        '-h', '--help', '--version', '-c', '--count', '-t', '--trace',
        '-l', '--listfuncs', '-T', '--trackcalls', '-r', '--report',
        '-R', '--no-report', '-m', '--missing', '-s', '--summary',
        '-g', '--timing', '--module',
    ]),
    boolShortChars: 'hctlTrRmsg',
    valueFlags: new Set([
        '-f', '--file', '-C', '--coverdir', '--ignore-module', '--ignore-dir',
    ]),
    allowShortValueAttach: true,
    allowLongPrefix: true,
};
const NODE_BOOLEAN_OPTIONS = new Set([
    '-c', '--check', '-h', '--help', '-v', '--version',
    '--test', '--test-only', '--test-force-exit', '--test-update-snapshots',
    '--experimental-test-coverage', '--experimental-test-module-mocks',
    '--watch', '--watch-preserve-output',
    '--inspect', '--inspect-brk', '--inspect-wait',
    '--no-warnings', '--no-deprecation', '--throw-deprecation', '--trace-deprecation',
    '--trace-warnings', '--pending-deprecation', '--enable-source-maps',
    '--preserve-symlinks', '--preserve-symlinks-main', '--experimental-vm-modules',
    '--experimental-strip-types', '--experimental-transform-types',
    '--experimental-require-module', '--no-experimental-detect-module',
    '--no-experimental-strip-types', '--no-experimental-require-module',
    '--experimental-default-config-file', '--expose-gc', '--zero-fill-buffers',
    '--prof', '--cpu-prof', '--heap-prof', '--permission', '--experimental-permission',
    '--allow-addons', '--allow-child-process', '--allow-wasi', '--allow-worker',
    '--abort-on-uncaught-exception', '--frozen-intrinsics', '--jitless', '--no-addons',
    '--use-system-ca', '--use-bundled-ca', '--use-openssl-ca', '--use-env-proxy',
    '--trace-uncaught', '--trace-exit', '--trace-promises', '--trace-sigint',
    '--trace-sync-io', '--trace-tls', '--trace-env', '--trace-env-js-stack',
    '--trace-env-native-stack', '--track-heap-objects', '--report-compact',
    '--report-exclude-env', '--report-exclude-network', '--report-on-fatalerror',
    '--report-on-signal', '--report-uncaught-exception', '--insecure-http-parser',
    '--enable-fips', '--force-fips', '--entry-url', '--completion-bash',
    '--v8-options', '--build-snapshot', '--disable-sigusr1',
    '--disable-wasm-trap-handler', '--disallow-code-generation-from-strings',
    '--huge-max-old-generation-size', '--interpreted-frames-native-stack',
    '--openssl-shared-config', '--force-context-aware',
    '--force-node-api-uncaught-exceptions-policy', '--prof-process',
    '--openssl-legacy-provider',
]);
const BUN_BOOLEAN_OPTIONS = new Set([
    '-b', '--bun', '-v', '--version', '-h', '--help',
    '--smol', '--watch', '--hot', '--silent', '--no-install',
    '--prefer-offline', '--prefer-latest', '--no-clear-screen',
    '--expose-gc', '--no-macros', '--no-deprecation', '--zero-fill-buffers',
    '--inspect', '--inspect-brk', '--inspect-wait', '--frozen-lockfile',
]);
const BUN_VALUE_OPTIONS = new Set([
    '--config', '--cwd', '--env-file', '--filter', '--preload', '--require',
    '--import', '--loader', '--define', '--port', '--conditions',
    '--main-fields', '--extension-order', '--tsconfig-override',
]);
const BUN_OPAQUE_SUBCOMMANDS = new Set(['eval', 'repl', 'x', 'exec', 'run']);
const RUBY_BOOLEAN_LONG_OPTIONS = new Set([
    '--debug', '--verbose', '--version', '--help', '--copyright',
    '--jit', '--yjit', '--rjit', '--mjit', '--prism',
    '--jit-warnings', '--jit-debug', '--jit-wait', '--jit-save-temps',
]);
const PHP_BOOLEAN_LONG_OPTIONS = new Set([
    '--no-php-ini', '--syntax-highlight', '--strip', '--version', '--help',
    '--info', '--modules', '--ini', '--syntax-check', '--extended-info', '--hide-args',
]);
const DENO_VALUE_OPTIONS = new Set([
    '-c', '--config', '--import-map', '--ext', '--location', '--seed',
    '-L', '--log-level', '--cert', '--v8-flags', '--inspect-port',
    '--preload', '--watch-exclude',
]);
const DENO_BOOLEAN_OPTIONS = new Set([
    '-q', '--quiet', '-h', '--help', '-V', '--version', '-A',
    '--cached-only', '--check', '--watch', '--vendor', '--reload', '-r', '--frozen',
    '--inspect', '--inspect-brk', '--inspect-wait', '--node-modules-dir',
]);
const DENO_OPAQUE_SUBCOMMANDS = new Set(['eval', 'repl', 'run', 'x', 'jupyter']);
const SWIFT_BOOLEAN_OPTIONS = new Set([
    '-v', '--version', '-h', '--help', '-g', '-O', '-Onone', '-Osize',
    '-suppress-warnings', '-warnings-as-errors',
]);
const NPM_OPTIONAL_BOOL_VALUES = new Set(['true', 'false', 'null', 'always']);
const BOOL_LITERAL_VALUES = new Set(['true', 'false']);
const NPX_WRAPPER_SPEC = {
    rejectFlags: new Set(['-c', '--call']),
    boolFlags: new Set([
        '-y', '--yes', '-q', '--quiet', '-n', '--no', '--no-install',
        '--prefer-offline', '--prefer-online', '--offline', '--ignore-existing',
        '--workspaces', '--include-workspace-root', '-b', '--bun',
    ]),
    boolShortChars: 'yqnb',
    valueFlags: new Set([
        '-p', '--package', '--cache', '--userconfig', '--prefix',
        '--registry', '--workspace', '-w', '--cwd',
    ]),
    optionalBoolValues: NPM_OPTIONAL_BOOL_VALUES,
};
const RUNNER_SPECS = {
    poetry: {
        global: {
            boolFlags: new Set([
                '-q', '--quiet', '-v', '--verbose', '-n', '--no-interaction',
                '--no-ansi', '--ansi', '--no-cache', '--no-plugins',
            ]),
            boolShortChars: 'qvn',
            valueFlags: new Set(['-C', '--directory', '-P', '--project']),
        },
        run: {
            boolFlags: new Set([
                '-q', '--quiet', '-v', '--verbose', '-n', '--no-interaction',
                '--no-ansi', '--ansi', '--no-cache', '--no-plugins',
            ]),
            boolShortChars: 'qvn',
            valueFlags: new Set(['-C', '--directory', '-P', '--project']),
        },
    },
    pdm: {
        global: {
            boolFlags: new Set(['-q', '--quiet', '-v', '--verbose', '-I', '--ignore-python']),
            boolShortChars: 'qvI',
            valueFlags: new Set(['-p', '--project', '-c', '--config']),
        },
        run: {
            boolFlags: new Set([
                '-q', '--quiet', '-v', '--verbose', '-l', '--list', '--site-packages',
            ]),
            boolShortChars: 'qvl',
            valueFlags: new Set(['-p', '--project', '-c', '--config']),
        },
    },
    rye: {
        global: { boolFlags: new Set(), boolShortChars: '', valueFlags: new Set() },
        run: {
            boolFlags: new Set(['-l', '--list']),
            boolShortChars: 'l',
            valueFlags: new Set(['--pyproject']),
        },
    },
    pipx: {
        global: {
            boolFlags: new Set(['-q', '--quiet', '-v', '--verbose', '--global']),
            boolShortChars: 'qv',
            valueFlags: new Set(),
        },
        run: {
            boolFlags: new Set([
                '-q', '--quiet', '-v', '--verbose', '--no-cache',
                '--system-site-packages', '--fetch-missing-python',
            ]),
            boolShortChars: 'qv',
            valueFlags: new Set(['--spec', '--index-url', '--python']),
        },
    },
    conda: {
        global: {
            boolFlags: new Set(['-q', '--quiet', '-v', '--verbose', '--offline', '--json', '--no-plugins']),
            boolShortChars: 'qv',
            valueFlags: new Set(),
        },
        run: {
            boolFlags: new Set([
                '-q', '--quiet', '-v', '--verbose', '--live-stream',
                '--no-capture-output', '--debug-wrapper-scripts',
            ]),
            boolShortChars: 'qv',
            valueFlags: new Set(['-n', '--name', '-p', '--prefix', '--cwd']),
        },
    },
};
RUNNER_SPECS.mamba = RUNNER_SPECS.conda;

function scanWrapperArgs(args, spec = {}) {
    const rejectFlags = spec.rejectFlags || new Set();
    const boolFlags = spec.boolFlags || new Set();
    const boolShortChars = spec.boolShortChars || '';
    const valueFlags = spec.valueFlags || new Set();
    const optionalBoolValues = spec.optionalBoolValues || null;
    const shellModeReject = spec.shellModeReject === true;
    const allowNoPrefix = spec.allowNoPrefix === true;
    const allowShortValueAttach = spec.allowShortValueAttach === true;
    const allowLongPrefix = spec.allowLongPrefix === true;
    const resolveLongFlag = (flag) => {
        if (!allowLongPrefix || !flag.startsWith('--') || flag.length <= 2
            || rejectFlags.has(flag) || boolFlags.has(flag) || valueFlags.has(flag)) return flag;
        const matches = [];
        for (const set of [rejectFlags, boolFlags, valueFlags]) {
            for (const candidate of set) {
                if (candidate.startsWith('--') && candidate.startsWith(flag)) matches.push(candidate);
            }
        }
        return matches.length === 1 ? matches[0] : flag;
    };
    const seenFlags = [];
    for (let i = 0; i < args.length; i += 1) {
        const arg = args[i];
        if (arg === '--') return { opaque: false, eval: null, rest: args.slice(i + 1), seenFlags };
        if (!arg.startsWith('-')) return { opaque: false, eval: null, rest: args.slice(i), seenFlags };
        const eq = arg.indexOf('=');
        const rawFlag = eq >= 0 ? arg.slice(0, eq) : arg;
        const flag = resolveLongFlag(rawFlag);
        if (rejectFlags.has(flag)) {
            if (shellModeReject) {
                return { opaque: true, eval: { code: args.slice(i + 1).join(' '), rest: [], shell: true }, rest: [], seenFlags };
            }
            const code = eq >= 0 ? arg.slice(eq + 1) : (args[i + 1] ?? '');
            const rest = eq >= 0 ? args.slice(i + 1) : args.slice(i + 2);
            return { opaque: true, eval: { code, rest, shell: true }, rest: [], seenFlags };
        }
        if (!arg.startsWith('--') && arg.length > 2) {
            const chars = arg.slice(1);
            for (let k = 0; k < chars.length; k += 1) {
                const ch = chars[k];
                if (rejectFlags.has(`-${ch}`)) {
                    const attached = k < chars.length - 1;
                    const tail = attached ? chars.slice(k + 1) : '';
                    const cleaned = attached && tail.startsWith('=') ? tail.slice(1) : tail;
                    if (shellModeReject) {
                        const pieces = attached ? [cleaned, ...args.slice(i + 1)] : args.slice(i + 1);
                        return {
                            opaque: true,
                            eval: { code: pieces.filter(Boolean).join(' '), rest: [], shell: true },
                            rest: [],
                            seenFlags,
                        };
                    }
                    return {
                        opaque: true,
                        eval: {
                            code: attached ? cleaned : (args[i + 1] ?? ''),
                            rest: attached ? args.slice(i + 1) : args.slice(i + 2),
                            shell: true,
                        },
                        rest: [],
                        seenFlags,
                    };
                }
                if (!boolShortChars.includes(ch)) break;
            }
        }
        if (allowShortValueAttach && !arg.startsWith('--') && arg.length > 2) {
            const chars = arg.slice(1);
            const clusterFlags = [];
            let valid = true;
            for (let k = 0; k < chars.length; k += 1) {
                const ch = chars[k];
                if (boolShortChars.includes(ch)) {
                    clusterFlags.push(`-${ch}`);
                    continue;
                }
                if (valueFlags.has(`-${ch}`)) {
                    clusterFlags.push(`-${ch}`);
                    if (k === chars.length - 1) i += 1;
                    break;
                }
                valid = false;
                break;
            }
            if (valid) {
                seenFlags.push(...clusterFlags);
                continue;
            }
            return { opaque: true, eval: null, rest: [], seenFlags };
        }
        if (eq >= 0) {
            const knownEq = valueFlags.has(flag)
                || boolFlags.has(flag)
                || (allowNoPrefix && /^--no-[a-z0-9-]+$/.test(flag));
            if (!knownEq || ((!arg.startsWith('--') || allowLongPrefix) && !valueFlags.has(flag))) {
                return { opaque: true, eval: null, rest: [], seenFlags };
            }
            seenFlags.push(flag);
            continue;
        }
        if (valueFlags.has(flag)) {
            seenFlags.push(flag);
            i += 1;
            continue;
        }
        if (boolFlags.has(flag) || (allowNoPrefix && /^--no-[a-z0-9-]+$/.test(arg))) {
            seenFlags.push(flag);
            if (optionalBoolValues && typeof args[i + 1] === 'string'
                && optionalBoolValues.has(args[i + 1].toLowerCase())) {
                i += 1;
            }
            continue;
        }
        if (!arg.startsWith('--') && arg.length > 2 && boolShortChars
            && [...arg.slice(1)].every((ch) => boolShortChars.includes(ch))) {
            seenFlags.push(arg);
            if (optionalBoolValues && typeof args[i + 1] === 'string'
                && optionalBoolValues.has(args[i + 1].toLowerCase())) {
                i += 1;
            }
            continue;
        }
        return { opaque: true, eval: null, rest: [], seenFlags };
    }
    return { opaque: false, eval: null, rest: [], seenFlags };
}

const BUN_RUN_VALUE_FLAGS = new Set([
    '-c', '--config', '--cwd', '-F', '--filter', '-r', '--preload',
    '--require', '--import', '--loader', '--elide-lines',
]);
const PNPM_BUILTIN_SUBCOMMANDS = new Set(['env', 'find', 'start', 'test']);

function isDelegatedExecutable(name) {
    return SAFE_BUILD_PIPE_EXECUTABLES.has(name)
        || isCodeReader(name)
        || INDIRECT_EXECUTORS.has(name)
        || PREFIX_WORDS.has(name);
}

function shouldDelegateRuntimeTarget(words) {
    const target = words[0];
    const targetExec = shellExecutable(target);
    if (isDelegatedExecutable(targetExec) || isGitExecutable(target) || dashedGitInvocation(words)) {
        return true;
    }
    return target.includes('\\') && isDelegatedExecutable(shellExecutable(target.replace(/\\/g, '/')));
}

function bunPreloadDataEval(args, limit = args.length) {
    for (let j = 0; j < limit; j += 1) {
        const opt = args[j];
        if (opt === '--' || !opt.startsWith('-')) break;
        if (/^--(?:import|loader|preload|require)=data:/i.test(opt)) {
            return { code: opt.slice(opt.indexOf('=') + 1), rest: args.slice(j + 1) };
        }
        if (/^-b*r=?data:/i.test(opt)) {
            const idx = opt.toLowerCase().indexOf('data:');
            return { code: opt.slice(idx), rest: args.slice(j + 1) };
        }
        if ((opt === '--import' || opt === '--loader' || opt === '--preload'
            || opt === '--require' || /^-b*r$/.test(opt))
            && /^data:/i.test(args[j + 1] ?? '')) {
            return { code: args[j + 1], rest: args.slice(j + 2) };
        }
        if (!opt.includes('=') && (BUN_RUN_VALUE_FLAGS.has(opt) || /^-b*r$/.test(opt))) j += 1;
    }
    return null;
}

function denoPreloadDataEval(words, index) {
    const word = words[index];
    if (/^--preload=data:/i.test(word)) {
        return { code: word.slice(word.indexOf('=') + 1), rest: words.slice(index + 1) };
    }
    if (word === '--preload' && /^data:/i.test(words[index + 1] ?? '')) {
        return { code: words[index + 1], rest: words.slice(index + 2) };
    }
    return null;
}

function isDenoBool(flag) {
    return DENO_BOOLEAN_OPTIONS.has(flag)
        || /^--(?:unstable(?:-[a-z0-9-]+)?|allow-[a-z0-9-]+|deny-[a-z0-9-]+|no-[a-z0-9-]+)$/.test(flag);
}

function stepDenoOption(words, index) {
    const word = words[index];
    if (word.includes('=') || isDenoBool(word)) return index;
    if (DENO_VALUE_OPTIONS.has(word)) return index + 1;
    const next = words[index + 1];
    const nextSkippable = Boolean(
        next && !next.startsWith('-') && !DENO_OPAQUE_SUBCOMMANDS.has(next) && !/^data:/i.test(next),
    );
    if (!word.startsWith('--')) {
        for (let j = 1; j < word.length; j += 1) {
            const ch = word[j];
            if (ch === 'c' || ch === 'L') return j === word.length - 1 ? index + 1 : index;
            if (!'qhVAr'.includes(ch)) return j === word.length - 1 && nextSkippable ? index + 1 : index;
        }
        return index;
    }
    return nextSkippable ? index + 1 : index;
}

function isPhpDangerousIni(value) {
    return /^(?:auto_prepend_file|auto_append_file)\s*=\s*["']?(?:data:|php:|expect:|phar:)/i.test(String(value || '').trim());
}

function isPhpStdinFile(value) {
    return value === '-' || /^(?:php:\/\/(?:stdin|input|fd\/|filter\/)|data:|expect:|phar:)/i.test(String(value || ''));
}

function isRakeExecuteLong(word) {
    if (!word.startsWith('--')) return false;
    const eq = word.indexOf('=');
    const name = eq >= 0 ? word.slice(0, eq) : word;
    return name.length >= 3 && (
        '--execute'.startsWith(name)
        || '--execute-continue'.startsWith(name)
        || '--execute-print'.startsWith(name)
    );
}

function inspectPdbArgs(args) {
    const commands = [];
    const positional = [];
    let leadingDoubleDash = false;
    for (let i = 0; i < args.length; i += 1) {
        const arg = args[i];
        if (arg === '--') {
            if (!positional.length) {
                leadingDoubleDash = true;
                positional.push(...args.slice(i + 1));
            } else {
                positional.push(...args.slice(i));
            }
            break;
        }
        if (arg === '-c' || arg === '--command') {
            if (typeof args[i + 1] === 'string') commands.push(args[++i]);
            continue;
        }
        if (arg.startsWith('--command=')) {
            commands.push(arg.slice('--command='.length));
            continue;
        }
        if (arg.startsWith('-c') && arg.length > 2) {
            commands.push(arg.slice(2));
            continue;
        }
        positional.push(arg);
    }
    let delegated = null;
    if (!leadingDoubleDash) {
        if (positional[0] === '-m' && positional[1]) {
            delegated = ['python3', '-m', ...positional.slice(1)];
        } else if (positional[0]?.startsWith('-m') && positional[0].length > 2) {
            delegated = ['python3', '-m', positional[0].slice(2), ...positional.slice(1)];
        }
    }
    return {
        eval: commands.length ? { code: commands.join('\n'), rest: positional } : null,
        delegated,
    };
}

// inspectRuntimeInvocation classifies language runtimes, build tools, and
// delegation runners so both safeBuildPipeSource and interpreterCode share one
// option grammar. Returns null for executables without specialized handling.
function inspectRuntimeInvocation(words, executable) {
    if (/^python(?:\d+(?:\.\d+)*)?$/.test(executable)) {
        let interactive = false;
        for (let i = 1; i < words.length; i += 1) {
            const word = words[i];
            if (word === '--') return { opaque: interactive || words[i + 1] === '-', eval: null, delegated: null };
            if (word === '-') return { opaque: true, eval: null, delegated: null };
            if (!word.startsWith('-')) {
                if (word.startsWith('$')) return { opaque: true, eval: null, delegated: null };
                break;
            }
            if (word.startsWith('--')) {
                if (word.includes('=') || PYTHON_BOOLEAN_LONG_OPTIONS.has(word)) continue;
                if (PYTHON_VALUE_LONG_OPTIONS.has(word)
                    || (words[i + 1] && !words[i + 1].startsWith('-'))) {
                    i += 1;
                }
                continue;
            }
            for (let j = 1; j < word.length; j += 1) {
                const ch = word[j];
                if (ch === 'c') {
                    const attached = j < word.length - 1;
                    return {
                        opaque: true,
                        eval: {
                            code: attached ? word.slice(j + 1) : (words[i + 1] ?? ''),
                            rest: attached ? words.slice(i + 1) : words.slice(i + 2),
                        },
                        delegated: null,
                    };
                }
                if (ch === 'm') {
                    const attached = j < word.length - 1;
                    const mod = attached ? word.slice(j + 1) : (words[i + 1] ?? '');
                    const modArgs = attached ? words.slice(i + 1) : words.slice(i + 2);
                    const baseMod = mod.endsWith('.__main__') ? mod.slice(0, -'.__main__'.length) : mod;
                    if (!mod || mod.startsWith('-') || PYTHON_OPAQUE_MODULES.has(mod) || PYTHON_OPAQUE_MODULES.has(baseMod)) {
                        if (baseMod === 'timeit') {
                            return { opaque: true, eval: { code: modArgs.join(' '), rest: [] }, delegated: null };
                        }
                        if (baseMod === 'pdb') {
                            return { opaque: true, ...inspectPdbArgs(modArgs) };
                        }
                        if (baseMod === 'runpy') {
                            return {
                                opaque: true,
                                eval: null,
                                delegated: modArgs.length ? ['python3', '-m', ...modArgs] : null,
                            };
                        }
                        return { opaque: true, eval: null, delegated: null };
                    }
                    if (PYTHON_DELEGATED_MODULES.has(baseMod)) {
                        return { opaque: interactive, eval: null, delegated: [baseMod, ...modArgs] };
                    }
                    if (mod === 'cProfile' || mod === 'profile' || mod === 'trace') {
                        const isTrace = mod === 'trace';
                        const scanned = scanWrapperArgs(modArgs, isTrace ? PYTHON_TRACE_SPEC : PYTHON_PROFILE_SPEC);
                        if (scanned.opaque) return { opaque: true, eval: null, delegated: null };
                        if (scanned.seenFlags.includes(isTrace ? '--module' : '-m')) {
                            if (!scanned.rest.length) return { opaque: true, eval: null, delegated: null };
                            return { opaque: interactive, eval: null, delegated: ['python3', '-m', ...scanned.rest] };
                        }
                        return { opaque: interactive || scanned.rest[0] === '-', eval: null, delegated: null };
                    }
                    return { opaque: interactive, eval: null, delegated: null };
                }
                if (ch === 'i') {
                    interactive = true;
                    continue;
                }
                if (ch === 'W' || ch === 'X') {
                    if (j === word.length - 1) i += 1;
                    break;
                }
                if (!'bBdEh?IOPqsSuvVx'.includes(ch)) {
                    if (j === word.length - 1 && words[i + 1] && !words[i + 1].startsWith('-')) i += 1;
                    break;
                }
            }
        }
        return { opaque: interactive, eval: null, delegated: null };
    }
    if (executable === 'node' || executable === 'nodejs') {
        let sawInspect = false;
        let interactive = false;
        const evalCodes = [];
        let evalRest = [];
        for (let i = 1; i < words.length; i += 1) {
            const word = words[i];
            if (!sawInspect && !evalCodes.length && word === 'inspect') {
                sawInspect = true;
                continue;
            }
            if (word === '--') {
                if (evalCodes.length) {
                    evalRest = words.slice(i + 1);
                    break;
                }
                const target = words[i + 1] ?? '';
                return {
                    opaque: interactive || target === '-' || /^data:/i.test(target),
                    eval: /^data:/i.test(target) ? { code: target, rest: words.slice(i + 2) } : null,
                    delegated: null,
                };
            }
            if (word === '-' && !evalCodes.length) return { opaque: true, eval: null, delegated: null };
            if (word === '-i' || word === '--interactive') {
                interactive = true;
                continue;
            }
            if (word === '-e' || word === '--eval' || word === '-p' || word === '--print') {
                evalCodes.push(words[i + 1] ?? '');
                i += 1;
                continue;
            }
            if (word.startsWith('--eval=') || word.startsWith('--print=')) {
                evalCodes.push(word.slice(word.indexOf('=') + 1));
                continue;
            }
            if (/^--(?:import|loader|experimental-loader)=data:/i.test(word)) {
                evalCodes.push(word.slice(word.indexOf('=') + 1));
                continue;
            }
            if ((word === '--import' || word === '--loader' || word === '--experimental-loader')
                && /^data:/i.test(words[i + 1] ?? '')) {
                evalCodes.push(words[i + 1]);
                i += 1;
                continue;
            }
            if (!word.startsWith('-')) {
                if (evalCodes.length) {
                    evalRest = words.slice(i);
                    break;
                }
                if (/^data:/i.test(word)) {
                    return { opaque: true, eval: { code: word, rest: words.slice(i + 1) }, delegated: null };
                }
                if (word.startsWith('$')) return { opaque: true, eval: null, delegated: null };
                break;
            }
            if (!word.startsWith('--')) {
                for (let j = 1; j < word.length; j += 1) {
                    const ch = word[j];
                    if (ch === 'e' || ch === 'p') {
                        const tail = word.slice(j + 1);
                        const clusteredFlags = tail.length === 0 || /^[A-Za-z]+$/.test(tail);
                        if (clusteredFlags) {
                            evalCodes.push(words[i + 1] ?? '');
                            i += 1;
                        } else {
                            evalCodes.push(tail);
                        }
                        break;
                    }
                    if (ch === 'i') {
                        interactive = true;
                        continue;
                    }
                    if (ch === 'r' || ch === 'C') {
                        if (j === word.length - 1) i += 1;
                        break;
                    }
                    if (!'chv'.includes(ch)) {
                        if (j === word.length - 1 && words[i + 1] && !words[i + 1].startsWith('-')
                            && words[i + 1] !== 'inspect' && !/^data:/i.test(words[i + 1])) {
                            i += 1;
                        }
                        break;
                    }
                }
                continue;
            }
            if (word.includes('=') || NODE_BOOLEAN_OPTIONS.has(word)) continue;
            if (words[i + 1] && !words[i + 1].startsWith('-')
                && words[i + 1] !== 'inspect' && !/^data:/i.test(words[i + 1])) {
                i += 1;
            }
        }
        if (evalCodes.length) {
            return { opaque: true, eval: { code: evalCodes.join('\n'), rest: evalRest }, delegated: null };
        }
        return { opaque: interactive, eval: null, delegated: null };
    }
    if (executable === 'bun') {
        const evalCodes = [];
        let evalRest = [];
        for (let i = 1; i < words.length; i += 1) {
            const word = words[i];
            if (word === '--') {
                if (evalCodes.length) {
                    evalRest = words.slice(i + 1);
                    break;
                }
                const target = words[i + 1] ?? '';
                return {
                    opaque: target === '-' || /^data:/i.test(target),
                    eval: /^data:/i.test(target) ? { code: target, rest: words.slice(i + 2) } : null,
                    delegated: null,
                };
            }
            if (word === '-' && !evalCodes.length) return { opaque: true, eval: null, delegated: null };
            if (word === '-e' || word === '--eval' || word === '-p' || word === '--print') {
                evalCodes.push(words[i + 1] ?? '');
                i += 1;
                continue;
            }
            if (word.startsWith('--eval=') || word.startsWith('--print=')) {
                evalCodes.push(word.slice(word.indexOf('=') + 1));
                continue;
            }
            if (/^--(?:import|loader|preload|require)=data:/i.test(word)) {
                evalCodes.push(word.slice(word.indexOf('=') + 1));
                continue;
            }
            if ((word === '--import' || word === '--loader' || word === '--preload'
                || word === '--require' || word === '-r')
                && /^data:/i.test(words[i + 1] ?? '')) {
                evalCodes.push(words[i + 1]);
                i += 1;
                continue;
            }
            if (!word.startsWith('-')) {
                if (evalCodes.length) {
                    evalRest = words.slice(i);
                    break;
                }
                if (/^data:/i.test(word)) {
                    return { opaque: true, eval: { code: word, rest: words.slice(i + 1) }, delegated: null };
                }
                if (word.startsWith('$')) return { opaque: true, eval: null, delegated: null };
                if (word === 'eval') {
                    return { opaque: true, eval: { code: words[i + 1] ?? '', rest: words.slice(i + 2) }, delegated: null };
                }
                if (word === 'repl') return { opaque: true, eval: null, delegated: null };
                if (word === 'x') {
                    const scanned = scanWrapperArgs(words.slice(i + 1), NPX_WRAPPER_SPEC);
                    if (scanned.opaque || !scanned.rest.length) {
                        return { opaque: true, eval: scanned.eval, delegated: null };
                    }
                    return { opaque: false, eval: null, delegated: scanned.rest };
                }
                if (word === 'exec') {
                    const execArgs = words.slice(i + 1);
                    const rest = execArgs[0] === '--' ? execArgs.slice(1) : execArgs;
                    return {
                        opaque: true,
                        eval: rest.length ? { code: rest.join(' '), rest: [], shell: true } : null,
                        delegated: null,
                    };
                }
                if (word === 'run') {
                    const runArgs = words.slice(i + 1);
                    const scanned = scanWrapperArgs(runArgs, {
                        rejectFlags: new Set(['-e', '--eval', '-p', '--print']),
                        boolFlags: new Set([
                            '-b', '--bun', '--watch', '--hot', '--silent', '--smol',
                            '--if-present', '--workspaces',
                        ]),
                        boolShortChars: 'b',
                        valueFlags: new Set([
                            '-c', '--config', '--cwd', '-F', '--filter', '-r', '--preload',
                            '--elide-lines',
                        ]),
                    });
                    if (scanned.opaque || !scanned.rest.length) {
                        const preloadEval = scanned.eval || bunPreloadDataEval(runArgs);
                        return { opaque: true, eval: preloadEval, delegated: null };
                    }
                    const runOptionCount = runArgs.length - scanned.rest.length;
                    const preloadEval = bunPreloadDataEval(runArgs, runOptionCount);
                    if (preloadEval) return { opaque: true, eval: preloadEval, delegated: null };
                    const target = scanned.rest[0];
                    if (target === '-' || /^data:/i.test(target)) {
                        return { opaque: true, eval: /^data:/i.test(target) ? { code: target, rest: scanned.rest.slice(1) } : null, delegated: null };
                    }
                    if (shouldDelegateRuntimeTarget(scanned.rest)) {
                        return { opaque: false, eval: null, delegated: scanned.rest };
                    }
                    return { opaque: false, eval: null, delegated: null };
                }
                if (word !== 'test' && word !== 'start' && shouldDelegateRuntimeTarget(words.slice(i))) {
                    return { opaque: false, eval: null, delegated: words.slice(i) };
                }
                break;
            }
            if (!word.startsWith('--')) {
                for (let j = 1; j < word.length; j += 1) {
                    const ch = word[j];
                    if (ch === 'e' || ch === 'p') {
                        const tail = word.slice(j + 1);
                        const clusteredFlags = tail.length === 0 || /^[A-Za-z]+$/.test(tail);
                        if (clusteredFlags) {
                            evalCodes.push(words[i + 1] ?? '');
                            i += 1;
                        } else {
                            evalCodes.push(tail);
                        }
                        break;
                    }
                    if (ch === 'r') {
                        const attached = j < word.length - 1;
                        const raw = attached ? word.slice(j + 1) : (words[i + 1] ?? '');
                        const value = attached && raw.startsWith('=') ? raw.slice(1) : raw;
                        if (/^data:/i.test(value)) {
                            evalCodes.push(value);
                        }
                        if (!attached) i += 1;
                        break;
                    }
                    if ('cduF'.includes(ch)) {
                        if (j === word.length - 1) i += 1;
                        break;
                    }
                    if (!'bvh'.includes(ch)) {
                        const next = words[i + 1];
                        if (j === word.length - 1 && next && !next.startsWith('-')
                            && !BUN_OPAQUE_SUBCOMMANDS.has(next) && !/^data:/i.test(next)
                            && !shouldDelegateRuntimeTarget(words.slice(i + 1))) {
                            i += 1;
                        }
                        break;
                    }
                }
                continue;
            }
            if (word.includes('=') || BUN_BOOLEAN_OPTIONS.has(word)) continue;
            const next = words[i + 1];
            if (BUN_VALUE_OPTIONS.has(word)) {
                if (next) i += 1;
            } else if (next && !next.startsWith('-')
                && !BUN_OPAQUE_SUBCOMMANDS.has(next) && !/^data:/i.test(next)
                && !shouldDelegateRuntimeTarget(words.slice(i + 1))) {
                i += 1;
            }
        }
        if (evalCodes.length) {
            return { opaque: true, eval: { code: evalCodes.join('\n'), rest: evalRest }, delegated: null };
        }
        return { opaque: false, eval: null, delegated: null };
    }
    if (executable === 'ruby') {
        let pathLookup = false;
        const evalCodes = [];
        let evalRest = [];
        for (let i = 1; i < words.length; i += 1) {
            const word = words[i];
            if (word === '--') {
                if (evalCodes.length) {
                    evalRest = words.slice(i + 1);
                    break;
                }
                if (pathLookup) {
                    return words[i + 1]
                        ? { opaque: false, eval: null, delegated: words.slice(i + 1) }
                        : { opaque: true, eval: null, delegated: null };
                }
                return { opaque: words[i + 1] === '-', eval: null, delegated: null };
            }
            if (word === '-' && !evalCodes.length) return { opaque: true, eval: null, delegated: null };
            if (!word.startsWith('-')) {
                if (evalCodes.length) {
                    evalRest = words.slice(i);
                    break;
                }
                if (word.startsWith('$')) return { opaque: true, eval: null, delegated: null };
                if (pathLookup) return { opaque: false, eval: null, delegated: words.slice(i) };
                break;
            }
            if (word.startsWith('--')) {
                if (word.includes('=') || RUBY_BOOLEAN_LONG_OPTIONS.has(word)
                    || /^--(?:enable|disable)-/.test(word)) continue;
                if (words[i + 1] && !words[i + 1].startsWith('-')
                    && !(pathLookup && shouldDelegateRuntimeTarget(words.slice(i + 1)))) {
                    i += 1;
                }
                continue;
            }
            for (let j = 1; j < word.length; j += 1) {
                const ch = word[j];
                if (ch === 'e') {
                    const attached = j < word.length - 1;
                    evalCodes.push(attached ? word.slice(j + 1) : (words[i + 1] ?? ''));
                    if (!attached) i += 1;
                    break;
                }
                if ('CEIr'.includes(ch)) {
                    if (j === word.length - 1) i += 1;
                    break;
                }
                if (ch === '0') {
                    while (j + 1 < word.length && /[0-7]/.test(word[j + 1])) j += 1;
                    continue;
                }
                if (ch === 'W') {
                    if (word[j + 1] === ':') break;
                    if (j + 1 < word.length && /[012]/.test(word[j + 1])) j += 1;
                    continue;
                }
                if (ch === 'T') {
                    while (j + 1 < word.length && /[0-9]/.test(word[j + 1])) j += 1;
                    continue;
                }
                if ('FiKx'.includes(ch)) break;
                if (ch === 'S') {
                    pathLookup = true;
                    continue;
                }
                if (!'acdhlnsSpUvwy'.includes(ch)) {
                    if (j === word.length - 1 && words[i + 1] && !words[i + 1].startsWith('-')
                        && !(pathLookup && shouldDelegateRuntimeTarget(words.slice(i + 1)))) {
                        i += 1;
                    }
                    break;
                }
            }
        }
        if (evalCodes.length) {
            return { opaque: true, eval: { code: evalCodes.join('\n'), rest: evalRest }, delegated: null };
        }
        return { opaque: false, eval: null, delegated: null };
    }
    if (executable === 'php') {
        let sawFile = false;
        let sawOpaque = false;
        const evalCodes = [];
        let evalRest = [];
        for (let i = 1; i < words.length; i += 1) {
            const word = words[i];
            if (word === '--') {
                if (evalCodes.length) {
                    evalRest = words.slice(i + 1);
                    break;
                }
                return { opaque: sawOpaque || !sawFile || words[i + 1] === '-', eval: null, delegated: null };
            }
            if (isPhpStdinFile(word)) {
                sawOpaque = true;
                if (evalCodes.length) {
                    evalRest = words.slice(i);
                    break;
                }
                return { opaque: true, eval: null, delegated: null };
            }
            if (!word.startsWith('-')) {
                if (evalCodes.length) {
                    evalRest = words.slice(i);
                    break;
                }
                if (word.startsWith('$')) return { opaque: true, eval: null, delegated: null };
                break;
            }
            if (word.startsWith('--')) {
                if (word === '--interactive') {
                    sawOpaque = true;
                    continue;
                }
                const evalLong = ['--run', '--process-begin', '--process-code', '--process-end'].find(
                    (flag) => word === flag || word.startsWith(`${flag}=`),
                );
                if (evalLong) {
                    const eq = word.indexOf('=');
                    evalCodes.push(eq >= 0 ? word.slice(eq + 1) : (words[i + 1] ?? ''));
                    if (eq < 0) i += 1;
                    continue;
                }
                if (word === '--file' || word === '--process-file') {
                    sawFile = true;
                    if (isPhpStdinFile(words[i + 1])) sawOpaque = true;
                    i += 1;
                    continue;
                }
                if (word.startsWith('--file=') || word.startsWith('--process-file=')) {
                    sawFile = true;
                    if (isPhpStdinFile(word.slice(word.indexOf('=') + 1))) sawOpaque = true;
                    continue;
                }
                if (word === '--define') {
                    if (isPhpDangerousIni(words[i + 1])) evalCodes.push(words[i + 1]);
                    i += 1;
                    continue;
                }
                if (word.startsWith('--define=')) {
                    const val = word.slice(word.indexOf('=') + 1);
                    if (isPhpDangerousIni(val)) evalCodes.push(val);
                    continue;
                }
                if (word.includes('=') || PHP_BOOLEAN_LONG_OPTIONS.has(word)) continue;
                if (words[i + 1] && !words[i + 1].startsWith('-') && !isPhpStdinFile(words[i + 1])) i += 1;
                continue;
            }
            for (let j = 1; j < word.length; j += 1) {
                const ch = word[j];
                if ('rBRE'.includes(ch)) {
                    const attached = j < word.length - 1;
                    evalCodes.push(attached ? word.slice(j + 1) : (words[i + 1] ?? ''));
                    if (!attached) i += 1;
                    break;
                }
                if (ch === 'a') {
                    sawOpaque = true;
                    continue;
                }
                if ('cdfFzSt'.includes(ch)) {
                    const attached = j < word.length - 1;
                    const val = attached ? word.slice(j + 1) : (words[i + 1] ?? '');
                    if (ch === 'f' || ch === 'F') {
                        sawFile = true;
                        if (isPhpStdinFile(val)) sawOpaque = true;
                    }
                    if (ch === 'd' && isPhpDangerousIni(val)) evalCodes.push(val);
                    if (!attached) i += 1;
                    break;
                }
                if (!'nehilmHsvwqC'.includes(ch)) {
                    if (j === word.length - 1 && words[i + 1] && !words[i + 1].startsWith('-')
                        && !isPhpStdinFile(words[i + 1])) {
                        i += 1;
                    }
                    break;
                }
            }
        }
        if (evalCodes.length) {
            return { opaque: true, eval: { code: evalCodes.join('\n'), rest: evalRest }, delegated: null };
        }
        return { opaque: sawOpaque, eval: null, delegated: null };
    }
    if (executable === 'deno') {
        for (let i = 1; i < words.length; i += 1) {
            const word = words[i];
            if (word === '--') {
                const target = words[i + 1] ?? '';
                return {
                    opaque: target === '-' || /^data:/i.test(target),
                    eval: /^data:/i.test(target) ? { code: target, rest: words.slice(i + 2) } : null,
                    delegated: null,
                };
            }
            if (word === '-') return { opaque: true, eval: null, delegated: null };
            if (word === '--eval' || word.startsWith('--eval=')) {
                const eq = word.indexOf('=');
                return {
                    opaque: true,
                    eval: {
                        code: eq >= 0 ? word.slice(eq + 1) : (words[i + 1] ?? ''),
                        rest: eq >= 0 ? words.slice(i + 1) : words.slice(i + 2),
                    },
                    delegated: null,
                };
            }
            if (word.startsWith('-')) {
                const preloadEval = denoPreloadDataEval(words, i);
                if (preloadEval) return { opaque: true, eval: preloadEval, delegated: null };
                i = stepDenoOption(words, i);
                continue;
            }
            if (/^data:/i.test(word)) {
                return { opaque: true, eval: { code: word, rest: words.slice(i + 1) }, delegated: null };
            }
            if (word.startsWith('$')) return { opaque: true, eval: null, delegated: null };
            if (word === 'eval') {
                let code = null;
                let rest = [];
                for (let j = i + 1; j < words.length; j += 1) {
                    const arg = words[j];
                    if (arg === '--') {
                        code = words[j + 1] ?? null;
                        rest = words.slice(j + 2);
                        break;
                    }
                    if (arg === '-p' || arg === '--print') continue;
                    if (arg.startsWith('-') && arg !== '-') {
                        j = stepDenoOption(words, j);
                        continue;
                    }
                    code = arg;
                    rest = words.slice(j + 1);
                    break;
                }
                return { opaque: true, eval: code !== null ? { code, rest } : null, delegated: null };
            }
            if (word === 'repl' || word === 'jupyter') {
                return { opaque: true, eval: null, delegated: null };
            }
            if (word === 'x') {
                const scanned = scanWrapperArgs(words.slice(i + 1), {
                    boolFlags: new Set(['-y', '--yes', '-q', '--quiet', '-A']),
                    boolShortChars: 'yqA',
                    valueFlags: new Set(['-c', '--config', '--import-map']),
                    allowNoPrefix: true,
                });
                if (scanned.opaque || !scanned.rest.length) return { opaque: true, eval: null, delegated: null };
                return { opaque: false, eval: null, delegated: scanned.rest };
            }
            if (word === 'run') {
                for (let j = i + 1; j < words.length; j += 1) {
                    const arg = words[j];
                    if (arg === '--') {
                        const target = words[j + 1] ?? '';
                        return {
                            opaque: target === '-' || /^data:/i.test(target),
                            eval: /^data:/i.test(target) ? { code: target, rest: words.slice(j + 2) } : null,
                            delegated: null,
                        };
                    }
                    if (arg === '-') return { opaque: true, eval: null, delegated: null };
                    if (arg === '--eval' || arg.startsWith('--eval=')) {
                        const eq = arg.indexOf('=');
                        return {
                            opaque: true,
                            eval: {
                                code: eq >= 0 ? arg.slice(eq + 1) : (words[j + 1] ?? ''),
                                rest: eq >= 0 ? words.slice(j + 1) : words.slice(j + 2),
                            },
                            delegated: null,
                        };
                    }
                    if (/^data:/i.test(arg)) {
                        return { opaque: true, eval: { code: arg, rest: words.slice(j + 1) }, delegated: null };
                    }
                    if (!arg.startsWith('-')) {
                        if (arg.startsWith('$')) return { opaque: true, eval: null, delegated: null };
                        break;
                    }
                    const preloadEval = denoPreloadDataEval(words, j);
                    if (preloadEval) return { opaque: true, eval: preloadEval, delegated: null };
                    j = stepDenoOption(words, j);
                }
            }
            if (word === 'test' || word === 'bench' || word === 'serve') {
                for (let j = i + 1; j < words.length; j += 1) {
                    const arg = words[j];
                    if (arg === '--') break;
                    if (word === 'serve' && (/^data:/i.test(arg) || arg === '-')) {
                        return {
                            opaque: true,
                            eval: /^data:/i.test(arg) ? { code: arg, rest: words.slice(j + 1) } : null,
                            delegated: null,
                        };
                    }
                    if (!arg.startsWith('-')) continue;
                    const preloadEval = denoPreloadDataEval(words, j);
                    if (preloadEval) return { opaque: true, eval: preloadEval, delegated: null };
                    j = stepDenoOption(words, j);
                }
            }
            break;
        }
        return { opaque: false, eval: null, delegated: null };
    }
    if (executable === 'make' || executable === 'gmake') {
        let afterDoubleDash = false;
        let sawOpaque = false;
        const evalCodes = [];
        for (let i = 1; i < words.length; i += 1) {
            const word = words[i];
            if (!afterDoubleDash) {
                if (word === '--') {
                    afterDoubleDash = true;
                    continue;
                }
                if (word === '-' || word === '--file=-' || word === '--makefile=-') {
                    sawOpaque = true;
                    continue;
                }
                if (word === '--eval' || word.startsWith('--eval=')) {
                    const eq = word.indexOf('=');
                    evalCodes.push(eq >= 0 ? word.slice(eq + 1) : (words[i + 1] ?? ''));
                    if (eq < 0) i += 1;
                    continue;
                }
                if (word.startsWith('-') && !word.startsWith('--') && word.length > 1) {
                    for (let j = 1; j < word.length; j += 1) {
                        const ch = word[j];
                        if (ch === 'E') {
                            const attached = j < word.length - 1;
                            evalCodes.push(attached ? word.slice(j + 1) : (words[i + 1] ?? ''));
                            if (!attached) i += 1;
                            break;
                        }
                        if (ch === 'f') {
                            const val = j < word.length - 1 ? word.slice(j + 1) : words[i + 1];
                            if (val === '-') sawOpaque = true;
                            if (j === word.length - 1 && typeof words[i + 1] === 'string') i += 1;
                            break;
                        }
                        if ('CIoWO'.includes(ch)) {
                            if (j === word.length - 1 && typeof words[i + 1] === 'string') i += 1;
                            break;
                        }
                    }
                    continue;
                }
            }
            if (/^[A-Za-z0-9_.-]+\s*!=/.test(word)) {
                evalCodes.push(word.slice(word.indexOf('!=') + 2));
                continue;
            }
            if (/\$[({]/.test(word)) {
                evalCodes.push(word);
                continue;
            }
            if (/^(?:SHELL|\.SHELLFLAGS|MAKESHELL)\s*(?:[:+?]?=|::=)/.test(word)) {
                sawOpaque = true;
            }
        }
        if (evalCodes.length) {
            return { opaque: true, eval: { code: evalCodes.join('\n'), rest: [] }, delegated: null };
        }
        return { opaque: sawOpaque, eval: null, delegated: null };
    }
    if (executable === 'rake') {
        let sawOpaque = false;
        const evalCodes = [];
        let evalRest = [];
        for (let i = 1; i < words.length; i += 1) {
            const word = words[i];
            if (word === '--') {
                evalRest = words.slice(i + 1);
                break;
            }
            if (word === '-') {
                sawOpaque = true;
                continue;
            }
            if (isRakeExecuteLong(word)) {
                const eq = word.indexOf('=');
                evalCodes.push(eq >= 0 ? word.slice(eq + 1) : (words[i + 1] ?? ''));
                if (eq < 0) i += 1;
                continue;
            }
            if (word.startsWith('-') && !word.startsWith('--') && word.length > 1) {
                for (let j = 1; j < word.length; j += 1) {
                    const ch = word[j];
                    if ('eEp'.includes(ch)) {
                        const attached = j < word.length - 1;
                        evalCodes.push(attached ? word.slice(j + 1) : (words[i + 1] ?? ''));
                        if (!attached) i += 1;
                        break;
                    }
                    if ('fIrRDjtTW'.includes(ch)) {
                        if (j === word.length - 1 && typeof words[i + 1] === 'string') i += 1;
                        break;
                    }
                }
            }
        }
        if (evalCodes.length) {
            return { opaque: true, eval: { code: evalCodes.join('\n'), rest: evalRest }, delegated: null };
        }
        return { opaque: sawOpaque, eval: null, delegated: null };
    }
    if (executable === 'swift') {
        for (let i = 1; i < words.length; i += 1) {
            const word = words[i];
            if (word === '--') return { opaque: words[i + 1] === '-', eval: null, delegated: null };
            if (word === '-') return { opaque: true, eval: null, delegated: null };
            if (word === '-e') {
                return { opaque: true, eval: { code: words[i + 1] ?? '', rest: words.slice(i + 2) }, delegated: null };
            }
            if (!word.startsWith('-')) {
                if (word === 'repl' || word.startsWith('$')) return { opaque: true, eval: null, delegated: null };
                break;
            }
            if (word.includes('=') || SWIFT_BOOLEAN_OPTIONS.has(word)) continue;
            const next = words[i + 1];
            if (next && !next.startsWith('-') && next !== 'repl') i += 1;
        }
        return { opaque: false, eval: null, delegated: null };
    }
    if (executable === 'go') {
        for (let i = 1; i < words.length; i += 1) {
            const word = words[i];
            if (word === '--') break;
            if (/^--?(?:exec|toolexec)(?:=|$)/.test(word)) {
                return { opaque: true, eval: null, delegated: null };
            }
        }
        return { opaque: false, eval: null, delegated: null };
    }
    if (executable === 'cmake') {
        for (let i = 1; i < words.length; i += 1) {
            const word = words[i];
            if (word === '--') break;
            if (word === '-P' || word === '-E') return { opaque: true, eval: null, delegated: null };
        }
        return { opaque: false, eval: null, delegated: null };
    }
    if (executable === 'npx' || executable === 'pnpx' || executable === 'bunx') {
        const scanned = scanWrapperArgs(words.slice(1), NPX_WRAPPER_SPEC);
        if (scanned.opaque || !scanned.rest.length) {
            return { opaque: true, eval: scanned.eval, delegated: null };
        }
        return { opaque: false, eval: null, delegated: scanned.rest };
    }
    if (executable === 'npm') {
        const global = scanWrapperArgs(words.slice(1), {
            rejectFlags: new Set(['-c', '--call']),
            boolFlags: new Set([
                '-s', '--silent', '-q', '--quiet', '-d', '-dd', '-ddd', '--verbose',
                '--workspaces', '--ws', '--include-workspace-root', '--if-present',
                '--ignore-scripts', '--prefer-offline', '--prefer-online', '--offline',
                '--json', '--long', '--parseable', '--dry-run', '--legacy-peer-deps',
                '--force', '--global', '-g', '--production', '--prod', '--fund',
                '--audit', '--progress', '--color', '--unicode', '--timing',
                '--foreground-scripts', '--engine-strict', '--yes', '-y',
            ]),
            boolShortChars: 'sqdyg',
            valueFlags: new Set([
                '--prefix', '-C', '--workspace', '-w', '--loglevel', '--registry',
                '--userconfig', '--cache', '--omit', '--include', '--location', '--tag',
            ]),
            optionalBoolValues: NPM_OPTIONAL_BOOL_VALUES,
            allowNoPrefix: true,
        });
        if (global.opaque) return { opaque: true, eval: global.eval, delegated: null };
        const sub = global.rest[0];
        if (sub && sub.includes('$')) return { opaque: true, eval: null, delegated: null };
        if (sub === 'exec' || sub === 'x') {
            const scanned = scanWrapperArgs(global.rest.slice(1), NPX_WRAPPER_SPEC);
            if (scanned.opaque || !scanned.rest.length) {
                return { opaque: true, eval: scanned.eval, delegated: null };
            }
            return { opaque: false, eval: null, delegated: scanned.rest };
        }
        if (sub === 'explore') return { opaque: true, eval: null, delegated: null };
        for (const arg of global.rest.slice(1)) {
            if (arg === '--') break;
            if (/^(?:-c|--call|--script-shell|--shell|--userconfig)(?:=|$)/.test(arg)) {
                return { opaque: true, eval: null, delegated: null };
            }
        }
        return { opaque: false, eval: null, delegated: null };
    }
    if (executable === 'pnpm') {
        const pnpmReject = new Set([
            '-c', '--shell-mode', '--config.shell-mode', '--shell-emulator', '--config.shell-emulator',
        ]);
        const global = scanWrapperArgs(words.slice(1), {
            rejectFlags: pnpmReject,
            shellModeReject: true,
            boolFlags: new Set([
                '-r', '--recursive', '-w', '--workspace-root', '-s', '--silent', '--verbose',
                '--stream', '--parallel', '--aggregate-output', '--frozen-lockfile',
                '--ignore-scripts', '--offline', '--prefer-offline', '--if-present',
                '--color', '--json', '--long', '--parseable', '--prod', '-P', '--dev', '-D',
                '--optional', '--force', '--lockfile-only', '--fix-lockfile',
                '--shamefully-hoist', '--strict-peer-dependencies', '--use-stderr',
                '--report-summary',
            ]),
            boolShortChars: 'rwsPD',
            valueFlags: new Set([
                '-C', '--dir', '-F', '--filter', '--filter-prod',
                '--workspace-concurrency', '--reporter', '--loglevel',
            ]),
            optionalBoolValues: BOOL_LITERAL_VALUES,
            allowNoPrefix: true,
        });
        if (global.opaque) return { opaque: true, eval: global.eval, delegated: null };
        const sub = global.rest[0];
        if (sub && sub.includes('$')) return { opaque: true, eval: null, delegated: null };
        if (sub === 'exec' || sub === 'dlx') {
            const scanned = scanWrapperArgs(global.rest.slice(1), {
                rejectFlags: pnpmReject,
                shellModeReject: true,
                boolFlags: new Set(['-r', '--recursive', '--parallel', '-s', '--silent', '--report-summary']),
                boolShortChars: 'rs',
                valueFlags: new Set(['-p', '--package', '-F', '--filter', '-C', '--dir']),
                optionalBoolValues: BOOL_LITERAL_VALUES,
            });
            if (scanned.opaque || !scanned.rest.length) {
                return { opaque: true, eval: scanned.eval, delegated: null };
            }
            return { opaque: false, eval: null, delegated: scanned.rest };
        }
        if (sub === 'with' && global.rest.length > 2) {
            return { opaque: false, eval: null, delegated: ['pnpm', ...global.rest.slice(2)] };
        }
        if ((sub === 'recursive' || sub === 'multi' || sub === 'm' || sub === 'pm') && global.rest.length > 1) {
            return { opaque: false, eval: null, delegated: ['pnpm', ...global.rest.slice(1)] };
        }
        if (sub && !PNPM_BUILTIN_SUBCOMMANDS.has(sub) && shouldDelegateRuntimeTarget(global.rest)) {
            return { opaque: false, eval: null, delegated: global.rest };
        }
        for (const arg of global.rest.slice(1)) {
            if (arg === '--') break;
            const flag = arg.split('=', 1)[0];
            if (pnpmReject.has(flag) || /^--(?:config\.)?(?:script-shell|userconfig)$/.test(flag)) {
                return { opaque: true, eval: null, delegated: null };
            }
        }
        return { opaque: false, eval: null, delegated: null };
    }
    if (executable === 'yarn') {
        const global = scanWrapperArgs(words.slice(1), {
            boolFlags: new Set([
                '-s', '--silent', '--verbose', '--frozen-lockfile', '--immutable',
                '--immutable-cache', '--check-cache', '--offline', '--prefer-offline',
                '--non-interactive', '--ignore-scripts', '--ignore-engines',
                '--ignore-platform', '--ignore-optional', '--check-files', '--flat',
                '--force', '--har', '--json', '--production', '--prod',
                '--pure-lockfile', '--emoji', '--enable-pnp', '--disable-pnp',
                '--inline-builds',
            ]),
            boolShortChars: 's',
            valueFlags: new Set([
                '--cwd', '--mode', '--modules-folder', '--cache-folder',
                '--network-timeout', '--network-concurrency', '--registry',
            ]),
            optionalBoolValues: BOOL_LITERAL_VALUES,
            allowNoPrefix: true,
        });
        if (global.opaque) return { opaque: true, eval: null, delegated: null };
        const sub = global.rest[0];
        if (sub && sub.includes('$')) return { opaque: true, eval: null, delegated: null };
        if (sub === 'exec' || sub === 'dlx') {
            const scanned = scanWrapperArgs(global.rest.slice(1), {
                boolFlags: new Set(['-q', '--quiet', '-s', '--silent']),
                boolShortChars: 'qs',
                valueFlags: new Set(['-p', '--package']),
            });
            if (scanned.opaque || !scanned.rest.length) return { opaque: true, eval: null, delegated: null };
            return { opaque: false, eval: null, delegated: scanned.rest };
        }
        if (sub === 'workspace' && global.rest.length > 2) {
            return { opaque: false, eval: null, delegated: ['yarn', ...global.rest.slice(2)] };
        }
        if (sub === 'workspaces' && global.rest[1] === 'foreach') {
            const scanned = scanWrapperArgs(global.rest.slice(2), {
                boolFlags: new Set([
                    '-a', '-A', '--all', '-R', '--recursive', '-W', '--worktree',
                    '-v', '--verbose', '-p', '--parallel', '-i', '--interlaced',
                    '-t', '--topological', '--topological-dev', '--no-private',
                ]),
                boolShortChars: 'aARWvpit',
                valueFlags: new Set(['--include', '--exclude', '--from', '-j', '--jobs']),
            });
            if (scanned.opaque || !scanned.rest.length) return { opaque: true, eval: null, delegated: null };
            return { opaque: false, eval: null, delegated: ['yarn', ...scanned.rest] };
        }
        if (sub === 'node') return { opaque: false, eval: null, delegated: ['node', ...global.rest.slice(1)] };
        return { opaque: false, eval: null, delegated: null };
    }
    if (executable === 'uv' || executable === 'uvx') {
        const uvRunSpec = {
            boolFlags: new Set([
                '-q', '--quiet', '-v', '--verbose', '-n', '--no-cache',
                '--all-extras', '--all-groups', '--all-packages',
                '--no-dev', '--only-dev', '--no-default-groups', '--no-editable',
                '--exact', '--no-env-file', '--no-sync', '--no-project',
                '--isolated', '--active', '--frozen', '--locked', '--offline',
                '--no-offline', '--no-index', '--no-sources', '--no-build-isolation',
                '--no-build', '--no-binary', '--no-require-build-hashes',
                '--refresh', '--preview', '--no-preview', '--native-tls',
                '--system-certs', '--managed-python', '--no-managed-python',
                '--no-python-downloads', '--no-progress', '--no-config',
                '-s', '--script', '--gui-script', '-m', '--module', '--lfs',
            ]),
            boolShortChars: 'qvnsm',
            valueFlags: new Set([
                '-w', '--with', '--with-editable', '--with-requirements',
                '-p', '--python', '--python-preference', '--python-platform',
                '--directory', '--project', '--package', '--group', '--only-group',
                '--extra', '--no-group', '--no-extra', '--no-editable-package',
                '--no-sources-package', '--no-build-isolation-package',
                '--no-build-package', '--no-binary-package', '--env-file', '--from',
                '--index', '--default-index', '-i', '--index-url', '--extra-index-url',
                '-f', '--find-links', '-c', '--constraints', '-b', '--build-constraints',
                '--overrides', '--cache-dir', '--config-file', '--allow-insecure-host',
                '--color', '--link-mode', '--index-strategy', '--keyring-provider',
                '--torch-backend',
            ]),
        };
        if (executable === 'uvx') {
            const scanned = scanWrapperArgs(words.slice(1), uvRunSpec);
            if (scanned.opaque || !scanned.rest.length) return { opaque: true, eval: null, delegated: null };
            return { opaque: true, eval: null, delegated: scanned.rest };
        }
        const global = scanWrapperArgs(words.slice(1), {
            boolFlags: new Set([
                '-q', '--quiet', '-v', '--verbose', '-n', '--no-cache',
                '--offline', '--no-offline', '--preview', '--no-preview',
                '--isolated', '--native-tls', '--system-certs',
                '--managed-python', '--no-managed-python', '--no-python-downloads',
                '--no-progress', '--no-config',
            ]),
            boolShortChars: 'qvn',
            valueFlags: new Set([
                '--directory', '--project', '--color', '--cache-dir',
                '--config-file', '--allow-insecure-host', '--python-preference',
            ]),
        });
        if (global.opaque) return { opaque: true, eval: null, delegated: null };
        const sub = global.rest[0];
        if (sub && sub.includes('$')) return { opaque: true, eval: null, delegated: null };
        const runArgs = sub === 'run'
            ? global.rest.slice(1)
            : sub === 'tool' && global.rest[1] === 'run'
                ? global.rest.slice(2)
                : null;
        if (runArgs) {
            const scanned = scanWrapperArgs(runArgs, uvRunSpec);
            if (scanned.opaque || !scanned.rest.length) return { opaque: true, eval: null, delegated: null };
            const moduleMode = scanned.seenFlags.some((flag) => flag === '-m' || flag === '--module'
                || (!flag.startsWith('--') && flag.startsWith('-') && flag.includes('m')));
            if (moduleMode) return { opaque: false, eval: null, delegated: ['python3', '-m', ...scanned.rest] };
            if (sub === 'run' && /\.py$/i.test(scanned.rest[0]) && scanned.rest[0] !== '-') {
                return { opaque: false, eval: null, delegated: null };
            }
            return { opaque: false, eval: null, delegated: scanned.rest };
        }
        return { opaque: false, eval: null, delegated: null };
    }
    if (Object.hasOwn(RUNNER_SPECS, executable)) {
        const spec = RUNNER_SPECS[executable];
        const global = scanWrapperArgs(words.slice(1), spec.global);
        if (global.opaque) return { opaque: true, eval: null, delegated: null };
        if (global.rest[0] && global.rest[0].includes('$')) return { opaque: true, eval: null, delegated: null };
        if (global.rest[0] === 'run') {
            const scanned = scanWrapperArgs(global.rest.slice(1), spec.run);
            if (scanned.opaque || !scanned.rest.length) return { opaque: true, eval: null, delegated: null };
            return { opaque: false, eval: null, delegated: scanned.rest };
        }
        return { opaque: false, eval: null, delegated: null };
    }
    if (executable === 'bundle') {
        const global = scanWrapperArgs(words.slice(1), {
            boolFlags: new Set(['-V', '--verbose', '--no-color']),
            boolShortChars: 'V',
            valueFlags: new Set(),
        });
        if (global.opaque) return { opaque: true, eval: null, delegated: null };
        if (global.rest[0] && global.rest[0].includes('$')) return { opaque: true, eval: null, delegated: null };
        if (['exec', 'exe', 'ex'].includes(global.rest[0])) {
            const scanned = scanWrapperArgs(global.rest.slice(1), {
                boolFlags: new Set(['--keep-file-descriptors', '-q', '--quiet']),
                boolShortChars: 'q',
                valueFlags: new Set(['--gemfile']),
            });
            if (scanned.opaque || !scanned.rest.length) return { opaque: true, eval: null, delegated: null };
            return { opaque: false, eval: null, delegated: scanned.rest };
        }
        return { opaque: false, eval: null, delegated: null };
    }
    if (executable === 'gem') {
        const global = scanWrapperArgs(words.slice(1), {
            boolFlags: new Set(['-q', '--quiet', '-V', '--verbose', '--silent', '--norc']),
            boolShortChars: 'qV',
            valueFlags: new Set(['--config-file']),
        });
        if (global.opaque) return { opaque: true, eval: null, delegated: null };
        if (global.rest[0] && global.rest[0].includes('$')) return { opaque: true, eval: null, delegated: null };
        if (global.rest[0] === 'exec') {
            const scanned = scanWrapperArgs(global.rest.slice(1), {
                boolFlags: new Set(['-q', '--quiet', '-V', '--verbose', '--silent', '--conservative', '--prerelease', '--pre']),
                boolShortChars: 'qV',
                valueFlags: new Set(['-v', '--version', '-g', '--gem', '-s', '--source']),
            });
            if (scanned.opaque || !scanned.rest.length) return { opaque: true, eval: null, delegated: null };
            return { opaque: false, eval: null, delegated: scanned.rest };
        }
        return { opaque: false, eval: null, delegated: null };
    }
    return null;
}

// Language runtimes and build tools are benign pipe sources when running a
// project command or script file, never when evaluating inline code from an
// eval flag (python -c, node -e, ruby -e, php -r/--run, make --eval, bun -e,
// deno eval/repl, rake -e, swift -e), reading code from stdin (-), or
// delegating through a wrapper (npx, uv run, bundle exec, etc.) to an unsafe
// command. Unknown runtime options without '=' fail closed by assuming a
// following non-flag token may be their value.
function safeBuildPipeSource(words, executable, depth = 0) {
    if (depth > 8 || !executable || !SAFE_BUILD_PIPE_EXECUTABLES.has(executable)) return false;
    const inspected = inspectRuntimeInvocation(words, executable);
    if (inspected) {
        if (inspected.opaque) return false;
        if (inspected.delegated) {
            const subWords = inspected.delegated;
            if (!subWords.length) return false;
            const subExec = shellExecutable(subWords[0]);
            if (SAFE_PIPE_EXECUTABLES.has(subExec)) return true;
            return safeBuildPipeSource(subWords, subExec, depth + 1);
        }
        return true;
    }
    const evalOptions = INTERPRETER_EVAL_OPTIONS.get(executable);
    if (evalOptions && evalFlagCode(words, evalOptions)) return false;
    if (words.slice(1).includes('-')) return false;
    return true;
}

// splitLogicalUnits splits a command line on unquoted command separators that
// do not move data into a pipe sink: &&, ||, and ;. A pipeline between two
// separators stays one unit (its internal | is handled by splitPipeSegments).
function splitLogicalUnits(command) {
    const units = [];
    let unit = '';
    let quote = '';
    let escaped = false;
    for (let i = 0; i < command.length; i += 1) {
        const char = command[i];
        const next = command[i + 1];
        if (escaped) { unit += char; escaped = false; continue; }
        if (char === '\\' && quote !== "'") { unit += char; escaped = true; continue; }
        if (quote) { unit += char; if (char === quote) quote = ''; continue; }
        if (char === "'" || char === '"') { unit += char; quote = char; continue; }
        if ((char === '&' && next === '&') || (char === '|' && next === '|')) {
            units.push(unit); unit = ''; i += 1; continue;
        }
        if (char === ';' || char === '\n') { units.push(unit); unit = ''; continue; }
        unit += char;
    }
    units.push(unit);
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
        const unitInSubshell = subshellDepth > 0 || subshellState.opensSubshell;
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

function dynamicLiteralCommitInvocations(command, initialCwd) {
    const commits = [];
    const variable = /\$(?:[A-Za-z_@*]|[1-9])/;
    const variableExecution = (
        /(?:^|[;&\n])[^\S\n]*eval\b[^;&\n]*\$(?:[A-Za-z_][A-Za-z0-9_]*|[@*]|[1-9][0-9]*)/m.test(command)
        || command.split(/[;&\n]/).some((segment) => (
            inOrder(segment, [/\b(?:bash|dash|ksh|sh|zsh)\b/, /-[A-Za-z]*c/, variable])
        ))
        || inOrder(command, [/\bset\s+--/, /[;&\n][^\S\n]*["']?\$[@*]/])
    );
    if (variableExecution) {
        const details = literalCommitDetails(command, initialCwd);
        if (details) {
            details.targetUncertain = true;
            commits.push(details);
        }
    }

    // Where each name last starts a command, found in one pass, so a function
    // is known to be called after its body without rescanning the rest.
    const lastCall = new Map();
    for (const call of command.matchAll(/(?:^|[;&\n}])[^\S\n]*([A-Za-z_][A-Za-z0-9_]*)(?=\s|[;&]|$)/g)) {
        lastCall.set(call[1], call.index + call[0].length - call[1].length);
    }
    let targetChange;
    const definition = new RegExp(SHELL_FUNCTION, 'g');
    for (let match; (match = definition.exec(command));) {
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
    let quote = '';
    let escaped = false;
    let depth = 0;
    let ticks = 0;
    let opensSubshell = false;
    for (const character of String(value || '')) {
        if (escaped) {
            escaped = false;
        } else if (character === '\\' && quote !== "'") {
            escaped = true;
        } else if (quote) {
            if (character === quote) quote = '';
        } else if (character === "'" || character === '"') {
            quote = character;
        } else if (character === '(') {
            depth += 1;
            opensSubshell = true;
        } else if (character === ')') {
            depth -= 1;
        } else if (character === '`') {
            ticks += 1;
        }
    }
    return { delta: depth, opensSubshell, ticks };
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

export function shellExecutable(value) {
    return basename(String(value || '').replace(/^[({]+/, '').replace(/[)}]+$/, ''))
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
        };
    }
    const toks = [...input];
    const assignments = [];
    let cwd = initialCwd;
    let uncertain = false;
    let pathDialectUncertain = false;
    let targetUncertain = false;
    let explicitTargetOption = false;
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

// Recognized eval flags per interpreter: flags that take a code string to
// evaluate. The original set (python/node/perl/ruby/php) is extended with other
// common interpreters an agent could use to wrap a commit.
const INTERPRETER_EVAL_OPTIONS = new Map([
    ['node', ['-e', '--eval', '-p', '--print']],
    ['nodejs', ['-e', '--eval', '-p', '--print']],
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
    // GNU make reads --eval as makefile text, whose recipes run in a shell.
    ['make', ['--eval', '-E']],
    ['gmake', ['--eval', '-E']],
]);

// evalFlagCode collects all code strings passed via recognized eval-style flags
// (and the remaining tokens after options), mirroring Git/POSIX short/long/joined
// option forms. Returns null when no such flag is present.
function evalFlagCode(words, options, { bundledShort = false, attachedShort = '', separateValueShort = '' } = {}) {
    const shortChars = new Set(
        options.filter((candidate) => candidate.length === 2 && candidate.startsWith('-')).map((c) => c[1]),
    );
    const codes = [];
    let rest = [];
    for (let index = 1; index < words.length; index++) {
        const word = words[index];
        if (word === '--') {
            rest = words.slice(index + 1);
            break;
        }
        if (options.includes(word) && typeof words[index + 1] === 'string') {
            codes.push(words[index + 1]);
            index += 1;
            rest = words.slice(index + 1);
            continue;
        }
        const longOption = options.find((candidate) => (
            candidate.startsWith('--') && word.startsWith(`${candidate}=`)
        ));
        if (longOption) {
            codes.push(word.slice(longOption.length + 1));
            rest = words.slice(index + 1);
            continue;
        }
        if (bundledShort && word.startsWith('-') && !word.startsWith('--') && word.length > 2) {
            const chars = word.slice(1);
            let matched = false;
            for (let j = 0; j < chars.length; j += 1) {
                const ch = chars[j];
                if (shortChars.has(ch)) {
                    if (j < chars.length - 1) {
                        codes.push(chars.slice(j + 1));
                    } else if (typeof words[index + 1] === 'string') {
                        codes.push(words[++index]);
                    }
                    rest = words.slice(index + 1);
                    matched = true;
                    break;
                }
                if (separateValueShort.includes(ch)) {
                    if (j === chars.length - 1 && typeof words[index + 1] === 'string' && !words[index + 1].startsWith('-')) {
                        index += 1;
                    }
                    break;
                }
                if (attachedShort.includes(ch)) break;
            }
            if (matched) continue;
        } else {
            const shortOption = options.find((candidate) => (
                candidate.length === 2 && word.startsWith(candidate) && word.length > 2
            ));
            if (shortOption) {
                codes.push(word.slice(shortOption.length));
                rest = words.slice(index + 1);
                continue;
            }
        }
    }
    return codes.length ? { code: codes.join('\n'), rest } : null;
}

// Programs whose -e/-c/-r argument is a pattern or script text, NOT executed
// code. Used to keep the generic eval-flag fallback from false-positiving on
// commands like `grep -e "system git commit"`.
const NON_EXECUTING_EVAL_PROGRAMS = new Set([
    'grep', 'egrep', 'fgrep', 'rg', 'sed', 'ack', 'git', 'find', 'cat', 'echo', 'printf',
]);

function interpretedCommitInvocation(words, initialCwd) {
    const found = interpreterCode(words);
    if (!found) return null;
    return literalCommitDetails(found.code, initialCwd)
        || interpretedArgumentCommitInvocation(found.code, found.rest, initialCwd);
}

const DELEGATION_WRAPPERS = new Set([
    'npx', 'pnpx', 'bunx', 'npm', 'pnpm', 'yarn', 'bun', 'deno',
    'uv', 'uvx', 'poetry', 'pdm', 'rye', 'pipx', 'conda', 'mamba',
    'bundle', 'gem', 'ruby',
]);

// The code an interpreter runs from its command line, with the words after it,
// or null.
export function interpreterCode(words, depth = 0) {
    if (depth > 8 || !words.length) return null;
    const executable = shellExecutable(words[0]);
    const inspected = inspectRuntimeInvocation(words, executable);
    if (inspected) {
        const delegatedEval = inspected.delegated ? interpreterCode(inspected.delegated, depth + 1) : null;
        if (inspected.eval && delegatedEval) {
            return {
                code: `${inspected.eval.code}\n${delegatedEval.code}`,
                rest: [...(inspected.eval.rest || []), ...(delegatedEval.rest || [])],
                ...(inspected.eval.shell || delegatedEval.shell ? { shell: true } : {}),
            };
        }
        if (inspected.eval || delegatedEval) return inspected.eval || delegatedEval;
        if (inspected.opaque && DELEGATION_WRAPPERS.has(executable)) {
            for (let k = 1; k < words.length; k += 1) {
                const target = words[k];
                if (!target || target.startsWith('-')) continue;
                const targetExec = shellExecutable(target);
                if (isDelegatedExecutable(targetExec) || INTERPRETER_EVAL_OPTIONS.has(targetExec)) {
                    const fallback = interpreterCode(words.slice(k), depth + 1);
                    if (fallback) return fallback;
                }
            }
        }
        return null;
    }

    const options = INTERPRETER_EVAL_OPTIONS.get(executable);
    if (options) {
        const found = evalFlagCode(words, options, executable === 'perl'
            ? { bundledShort: true, attachedShort: 'CDdFilMmVx', separateValueShort: 'I' }
            : {});
        if (found) return found;
    }

    // awk family: supports explicit -e/--source scripts (possibly multiple) as
    // well as a first positional program after value-taking options.
    if (['awk', 'gawk', 'mawk', 'nawk'].includes(executable)) {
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

    // Generic fallback: an unrecognized <prog> <eval-flag> <code> whose code
    // executes something. Catches future interpreters (janet, deno --eval,
    // bun -e) without enumerating each. The execution-indicator requirement +
    // non-executing denylist avoids false positives such as `grep -e "git commit"`.
    if (!NON_EXECUTING_EVAL_PROGRAMS.has(executable)) {
        const generic = evalFlagCode(words, ['-e', '-c', '--eval', '--exec', '-p', '--print', '-r']);
        if (generic && /\b(?:argv|child_process|exec|popen|spawn|subprocess|system)\b/.test(generic.code)) return generic;
    }

    return null;
}

// Code that can start a process: a system, exec, spawn or popen call, Python's
// subprocess, Node's child_process, Perl's qx and pipe open, awk's getline,
// and the backtick and %x of Ruby and Perl. print('git push') starts nothing.
const CODE_RUNS_COMMANDS = /\b(?:child_process|exec\w*|getline|open|popen|qx|spawn\w*|subprocess|system)\b|`|%x/;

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

// A shell or interpreter started with no code on its command line and no script
// file reads the code from its input: sh, bash -s, python3 -, node -.
function readsStdinAsCode(tokens) {
    const program = shellExecutable(tokens[0]);
    if (WRAPPED_SHELLS.has(program)) return shellReadsStandardInput(tokens);
    if (!isCodeReader(program) || program === 'make' || program === 'gmake' || OTHER_CODE_READERS.has(program)) return false;
    const args = tokens.slice(1);
    const evalOptions = INTERPRETER_EVAL_OPTIONS.get(program) ?? ['-c'];
    if (args.some((arg) => evalOptions.includes(arg))) return false;
    return !args.some((arg) => arg !== '-' && !arg.startsWith('-'));
}

// The text an echo or printf unit prints, or null. printf, and the echo of zsh
// and sh -e, turn \n and \t into a newline and a tab; a recipe line of a makefile
// needs the tab.
function printedText(tokens) {
    const program = shellExecutable(tokens[0]);
    if (program !== 'echo' && program !== 'printf') return null;
    const end = tokens.findIndex((word, index) => index > 0 && /^[0-9&]*>/.test(word));
    const words = tokens.slice(1, end < 0 ? undefined : end);
    if (program === 'printf' && words.length > 1 && /%s/.test(words[0])) {
        const format = words[0];
        const values = words.slice(1);
        let at = 0;
        let out = '';
        while (at < values.length) {
            let replaced = false;
            out += format.replace(/%%|%s/g, (match) => {
                if (match === '%%') return '%';
                replaced = true;
                return at < values.length ? values[at++] : '';
            });
            if (!replaced) break;
        }
        return out.replace(/\\n/g, '\n').replace(/\\t/g, '\t');
    }
    return (program === 'printf' ? words.join('\n') : words.join(' ')).replace(/\\n/g, '\n').replace(/\\t/g, '\t');
}

// A path as one place on disk, for telling a file the line writes from the file
// it runs: relative to where the unit runs, and no ./ or // in it.
function placeOf(cwd, path) {
    return resolve(cwd, posix.normalize(String(path).replace(/\\/g, '/')));
}

// The script an echo or printf unit writes to a file, or tee writes after one in
// a pipe: the file is not on disk yet for the guard to read, but its text is in
// the line. Returns the places written and the text.
function writtenScript(tokens, source, cwd, pipedText, isPosix = true) {
    const targets = shellExecutable(tokens[0]) === 'tee' && pipedText !== null
        ? tokens.slice(1).filter((word) => !word.startsWith('-'))
        : redirectTargets(source, Infinity, { escape: isPosix });
    const text = pipedText !== null && shellExecutable(tokens[0]) === 'tee' ? pipedText : printedText(tokens);
    const places = targets.filter((target) => target && !target.startsWith('/dev/')).map((target) => placeOf(cwd, target));
    return text !== null && places.length ? { paths: places, text } : null;
}

// What a script that was written earlier in the same line will hold.
function inlineScriptTexts(script, writtenFiles, cwd) {
    if (!writtenFiles.size) return [];
    const paths = script.kind === 'files' ? script.paths : script.kind === 'package' ? ['package.json'] : [];
    return paths.map((path) => writtenFiles.get(placeOf(cwd, path))).filter(Boolean);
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
    return texts;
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
        if (shellPathHasExpansion(path)) {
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

function updatePersistentEnvironment(words, risks) {
    if (!words.length) return true;
    if (words.every(isAssignment)) {
        for (const name of assignmentRiskNames(words)) risks.add(name);
        return true;
    }
    if (['declare', 'export', 'local', 'readonly', 'typeset'].includes(words[0])) {
        const declarations = words.slice(1).flatMap((word) => {
            if (isAssignment(word)) return [word];
            if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(word)) return [`${word}=<declared>`];
            return [];
        });
        for (const name of assignmentRiskNames(declarations)) risks.add(name);
        return true;
    }
    if (words[0] === 'unset') {
        for (const name of words.slice(1).filter((word) => /^[A-Za-z_][A-Za-z0-9_]*$/.test(word))) {
            for (const risk of assignmentRiskNames([`${name}=<unset>`])) risks.add(risk);
        }
        return true;
    }
    return false;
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

function assignmentRiskNames(assignments) {
    const risky = [];
    for (const assignment of assignments) {
        const separator = assignment.indexOf('=');
        const key = assignment.slice(0, separator).toUpperCase();
        if (EDITOR_VARIABLES.has(key) && plainEditor(assignment.slice(separator + 1))) continue;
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
export function shellWords(s, limit = Infinity, { escape = true } = {}) {
    const out = [];
    let word = '';
    let started = false;
    let quote = '';
    let escaped = false;
    for (const c of s) {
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
            started = true;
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
            if (started) {
                out.push(word);
                if (out.length >= limit) return out;
                word = '';
                started = false;
            }
        } else {
            word += c;
            started = true;
        }
    }
    if (escaped) {
        word += '\\';
        started = true;
    }
    if (started) out.push(word);
    return out;
}
