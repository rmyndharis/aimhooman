import { homedir } from 'node:os';
import { isAbsolute, posix as posixPath } from 'node:path';
import { MANAGED_HOOKS } from '../githooks.mjs';
import { globToRegExp } from '../rules.mjs';
import {
    cdpathMayRedirect,
    maskSubstitutions,
    namesAimhooman,
    redirectTargets,
    resolveShellPath,
    shellExecutable,
    shellPathHasExpansion,
    shellPathIsAmbiguous,
    substitutionSpans,
    unescapeNonPosix,
    withoutWrittenOut,
} from './lex.mjs';
import {
    GIT_CONFIG_SUBCOMMANDS,
    assignmentRiskNames,
    extractGitConfigArgs,
    parseGitConfigArgs,
} from './git-classify.mjs';
import {
    DATA_ARGUMENT_PROGRAMS,
    FILE_READERS,
    interpreterCode,
    onlyReads,
    sedWriteTargets,
} from './interpreters.mjs';

// The .git directory as a path, or Git asked where it is.
export const GIT_DIRECTORY = /(?:^|[^\w.-])\.git(?![\w.-])|--(?:absolute-)?git-(?:common-)?(?:dir|path)\b/i;
// A path a search is told to leave out: find -not -path './.git/*', grep --exclude-dir=.git.
export const SKIPPED_PATHS = /\s(?:(?:-not|\\?!)\s+-i?(?:name|path|wholename)\s+\S+|--(?:exclude|ignore)(?:-dir)?(?:=|\s+)\S+|(?:-g|--i?glob)(?:=|\s*)['"]?!\S+)/g;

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
export function directoryAfter(cwd, path) {
    const next = resolveShellPath(cwd, path);
    return next?.length > 4096 ? cwd : next;
}

// Where a cd to an expanded path leads, as far as the command says: "$REPO/.git/hooks" into a .git,
// and "$(realpath .git)/hooks" too, as a substitution prints the path it names or, with dirname,
// the one above. The .git of basename "$URL" .git is no path.
function expandedDirectory(cwd, path, said, ctx = null) {
    const atHome = defaultOf(path).replace(/^\$(?:HOME|\{HOME\})(?=\/|$)/, '~');
    if (atHome !== path && !shellPathHasExpansion(atHome)) return directoryAfter(cwd, atHome);
    const printed = path.replace(/^(?:\$\(|`)[^]*[)`](?!\/\.git\/)/, (all) => {
        const named = !/\bbasename\s/.test(said) && /(?<![\w.-])\.git(?![\w.-])[^\s"'`);|&]*/i.exec(said.replace(SKIPPED_PATHS, ' '));
        return named ? `${named[0]}${'/..'.repeat(said.match(/\bdirname\s/g)?.length ?? 0)}` : all;
    });
    const names = maskSubstitutions(printed, substitutionSpans(printed, true, ctx?.memo)).split('/');
    for (const [at, name] of names.entries()) {
        const kept = name[0] === '.' && ['.git', '.aimhooman', '.config'].find((one) => matchesName(name.toLowerCase(), one, ctx));
        if (kept) return directoryAfter(cwd, [kept, ...names.slice(at + 1)].join('/'));
    }
    return cwd;
}

export function applyDirectoryChange(state, tokens, unwrapped, operator, directoryExecutionUncertain, unitInSubshell, said, ctx = null, posix = true) {
    const directoryTokens = directoryCommandTokens(tokens, posix);
    directoryExecutionUncertain ||= unwrapped.inProgram;
    const rawHead = unescapeNonPosix(String(directoryTokens[0] ?? ''), posix).replace(/^[({]+/, '');
    const head = posix ? rawHead : rawHead.toLowerCase();
    const isCd = head === 'cd' || (!posix && (head === 'chdir' || head === 'set-location' || head === 'sl'));
    if (isCd) {
        // An option can lead elsewhere behind a link; what runs next still runs in that directory.
        const rawWords = directoryTokens.slice(1).map((word) => unescapeNonPosix(word, posix));
        let words = rawWords;
        if (!posix) {
            const cleaned = [];
            for (let idx = 0; idx < rawWords.length; idx += 1) {
                const word = rawWords[idx];
                if (/^\/d$/i.test(word)) continue;
                const psPath = /^-(?:p|pa|pat|path|li|lit|lite|liter|litera|literal|literalp|literalpa|literalpat|literalpath)(?::(.*))?$/i.exec(word);
                if (psPath) {
                    if (psPath[1] !== undefined) cleaned.push(psPath[1]);
                    else if (rawWords[idx + 1] !== undefined) cleaned.push(rawWords[++idx]);
                    continue;
                }
                cleaned.push(word);
            }
            words = cleaned;
        }
        const firstNonOpt = words.findIndex((word) => !/^-[LPeqs@]+$/.test(word));
        const args = firstNonOpt < 0 ? [] : words.slice(firstNonOpt);
        const hasEndOfOptions = args[0] === '--';
        const positionals = hasEndOfOptions ? args.slice(1) : args;
        const path = positionals[0];
        const directoryEnvironmentRisk = assignmentRiskNames(unwrapped.assignments)
            .some((name) => name === 'CDPATH' || name === 'HOME');
        const hasExpansion = shellPathHasExpansion(path);
        if (hasExpansion) {
            state.expandedCwd = true;
            state.cwd = expandedDirectory(state.cwd, positionals.join(' '), said, ctx);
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
    const dirExec = shellExecutable(unescapeNonPosix(directoryTokens[0] ?? '', posix));
    const isPushd = dirExec === 'pushd' || (!posix && dirExec === 'push-location');
    const isPopd = dirExec === 'popd' || (!posix && dirExec === 'pop-location');
    if ((unitInSubshell || unwrapped.targetUncertain) && (isPushd || isPopd)) {
        state.targetUncertain = true;
        if (isPushd
            && directoryTokens.slice(1).some((arg) => {
                const clean = unescapeNonPosix(arg, posix);
                return !clean.startsWith('-') && shellPathHasExpansion(clean);
            })) {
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
        ctx,
        posix,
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

function updateDirectoryStack(tokens, cwd, stack, followingOperator, said, ctx = null, posix = true) {
    const command = directoryCommandTokens(tokens, posix);
    const rawExec = shellExecutable(unescapeNonPosix(command[0] ?? '', posix));
    const executable = !posix && rawExec === 'push-location'
        ? 'pushd'
        : !posix && rawExec === 'pop-location'
            ? 'popd'
            : rawExec;
    if (executable !== 'pushd' && executable !== 'popd') return null;
    const rawArgs = command.slice(1).map((arg) => unescapeNonPosix(arg, posix));
    let args = rawArgs;
    if (!posix && executable === 'pushd') {
        args = [];
        for (let idx = 0; idx < rawArgs.length; idx += 1) {
            const word = rawArgs[idx];
            const psPath = /^-(?:p|pa|pat|path|li|lit|lite|liter|litera|literal|literalp|literalpa|literalpat|literalpath)(?::(.*))?$/i.exec(word);
            if (psPath) {
                if (psPath[1] !== undefined) args.push(psPath[1]);
                else if (rawArgs[idx + 1] !== undefined) args.push(rawArgs[++idx]);
                continue;
            }
            args.push(word);
        }
    }
    const conditionalOnSuccess = followingOperator === '&&' || followingOperator === null;
    // The words of an unquoted $( ) are all of them one path: pushd $(git rev-parse --git-dir).
    const operand = args.findIndex((arg) => !arg.startsWith('-'));
    if (executable === 'pushd' && shellPathHasExpansion(args[operand])) {
        stack.push(cwd);
        return { cwd: expandedDirectory(cwd, args.slice(operand).join(' '), said, ctx), uncertain: true, pathDialectUncertain: false, expanded: true };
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

function directoryCommandTokens(tokens, posix = true) {
    let command = tokens;
    let executable = shellExecutable(unescapeNonPosix(command[0] ?? '', posix));
    while (executable === '-' || executable === 'nocorrect' || executable === 'noglob') {
        command = command.slice(1);
        executable = shellExecutable(unescapeNonPosix(command[0] ?? '', posix));
    }
    if (executable === 'builtin') {
        command = command.slice(1);
        if (command[0] === '--') command = command.slice(1);
    }
    return command;
}

// A literal prefix that addresses Git's index makes the staged snapshot read
// by PreToolUse stale before Git starts.
export function commandMayReplaceIndex(tokens, source) {
    const text = pathText(tokens, source);
    return /(?:^|[\s"'=]|[^\s"']\/)\.git\/index(?:\.lock)?(?:$|[\s"'])/i.test(text)
        || /\bGIT_INDEX_FILE\b/.test(text)
        || /\bgit\s+rev-parse\b[^;&|\n]*\b--git-path(?:=|\s+)index\b/i.test(text);
}

// The same shape, asking the other question a prefix raises: it runs in the repo
// before Git starts, with write access to the hooks.
export function commandMayTouchHooks(tokens, source, cwd = '', isPosix = true, ctx = null) {
    const text = unescapeNonPosix(pathText(tokens, source), isPosix);
    return /(?:^|[\s"'=/])\.git\/h(?!ead\b)/i.test(text)
        || /--git-path\s+hooks\b/i.test(text)
        || /\bhookspath\b/i.test(text)
        || /\bhook\.[^\s"'.=]+\.(?:command|event)\b/i.test(text)
        || /\bprotocol\.(?:ext\.)?allow\b/i.test(text)
        || namesIncludePath(text)
        || /(?:^|[\s"'=/])\.git\/config\b/i.test(text)
        || writesProtectedPath(tokens, source, cwd, isPosix, ctx);
}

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

const COPY_TARGET_DIR_COMMANDS = new Set(['cp', 'install', 'ln']);
const INSTALL_VALUE_OPTIONS = new Set([
    '-S', '--suffix', '-m', '--mode', '-o', '--owner', '-g', '--group', '--strip-program',
]);
const COPY_VALUE_OPTIONS = new Set(['-S', '--suffix', '--sparse', '--no-preserve']);
const LN_VALUE_OPTIONS = new Set(['-S', '--suffix']);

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

export { unescapeNonPosix };

function pathLastSegment(word) {
    const normalized = String(word || '').replace(/\\/g, '/').replace(/\/+$/, '');
    return normalized ? normalized.split('/').at(-1) : '';
}

export function writesProtectedPath(tokens, source, cwd = '', isPosix = true, ctx = null) {
    const executable = shellExecutable(unescapeNonPosix(tokens[0], isPosix));
    const reader = DATA_ARGUMENT_PROGRAMS.has(executable) || onlyReads(tokens);
    const targets = [
        ...redirectTargets(source, { escape: isPosix, memo: ctx?.memo }),
        ...sedWriteTargets(tokens),
    ];
    if (namesHooksPath(cwd, ctx) && (!reader || targets.some((target) => /[$`]/.test(target)))) return true;
    const targetDirCopy = COPY_TARGET_DIR_COMMANDS.has(executable)
        || (!isPosix && ['copy', 'copy-item', 'cpi', 'xcopy'].includes(executable));
    const hasTargetDirFlag = COPY_TARGET_DIR_COMMANDS.has(executable) || executable === 'mv';
    const copyValueOptions = executable === 'install'
        ? INSTALL_VALUE_OPTIONS
        : executable === 'cp'
            ? COPY_VALUE_OPTIONS
            : LN_VALUE_OPTIONS;
    const copyValueShortChars = executable === 'install' ? 'Smog' : 'S';
    const psCopyCommand = !isPosix && ['cp', 'copy', 'copy-item', 'cpi'].includes(executable);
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
            if (cleanWord === '--') {
                afterDoubleDash = true;
                continue;
            }
            if (targetDirCopy && written.length >= 2 && cleanWord.startsWith('-')) {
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
            if (isPatternOption(cleanWord)) {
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
            } else if (hasTargetDirFlag && (cleanWord === '-t' || isTargetDirLong(cleanWord))
                && typeof tokens[i + 1] === 'string') {
                targetDirs.push(tokens[++i]);
            } else if (hasTargetDirFlag && copyValueOptions.has(cleanWord) && typeof tokens[i + 1] === 'string') {
                i += 1;
            } else if (cleanWord.startsWith('--') && cleanWord.includes('=')) {
                const eq = cleanWord.indexOf('=');
                const flag = cleanWord.slice(0, eq);
                const value = cleanWord.slice(eq + 1);
                if (isPatternOption(flag)) continue;
                if (hasTargetDirFlag && isTargetDirLong(flag)) targetDirs.push(value);
                else optionValues.push(value);
            } else if (hasTargetDirFlag && cleanWord.startsWith('-') && !cleanWord.startsWith('--') && cleanWord.length > 2) {
                const chars = cleanWord.slice(1);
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
            } else if (!hasTargetDirFlag && cleanWord.startsWith('-') && !cleanWord.startsWith('--')) {
                for (const val of attachedShortPathValues(executable, cleanWord)) optionValues.push(val);
            } else if (!cleanWord.startsWith('-')) {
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
            if (namesGitInternals(cand, destroys, ctx)) return true;
            if (cwd && (/[*?[]/.test(cand) || /[\\/]\.config(?:[\\/]git)?$/.test(cwd)) && !/[\r\n\t]|^\s|\s$|^[/~$\\]|^[A-Za-z]:/.test(cand)
                && namesGlobalGitConfig(posixPath.join(String(cwd).replace(/\\/g, '/'), String(cand).replace(/\\/g, '/')), destroys, ctx)) return true;
            if (!inGit || /[\r\n\t]|^\s|\s$/.test(cand) || /^[/~\\]/.test(cand)) return false;
            return namesGitInternals(posixPath.join(gitBase, String(cand).replace(/\\/g, '/')), destroys, ctx);
        });
    };
    if ([...paths, ...targets].some(matchesProtected)) return true;
    if (isFind(tokens[0]) && findInGit(tokens, cwd, ctx).harms.some((file) => !file.state)) return true;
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
                if (namesGitInternals(resolvedDest, true, ctx) && !namesGitInternals(resolvedDest, false, ctx)) {
                    for (const src of sources) {
                        const base = pathLastSegment(unescapeNonPosix(src, isPosix));
                        if (base && namesGitInternals(posixPath.join(resolvedDest.replace(/\\/g, '/'), base), false, ctx)) {
                            return true;
                        }
                    }
                }
            }
        }
    }
    return false;
}

const STATE_FILES = ['config.json', 'ignored-notice.json', 'incomplete-notice.json', 'overrides.json', 'precommit-clean.json', 'refused-commits', 'reviews-shown.json'];
const GIT_TREE = [
    ...['', '/hooks', '/aimhooman', '/aimhooman/chained', '/aimhooman/rules'].map((below) => ({ below, type: 'd' })),
    ...[
        '/config', ...MANAGED_HOOKS.flatMap((name) => [`/hooks/${name}`, `/aimhooman/chained/${name}`]),
        ...STATE_FILES.map((name) => `/aimhooman/${name}`), '/aimhooman/rules/\x02.json',
    ].map((below) => ({ below, type: 'f' })),
].map((file) => ({ ...file, name: `.git${file.below}`.split('/').at(-1), state: file.below.startsWith('/aimhooman') }));

const FIND_ANY_FILE = /^(?:\.\/)?(?:\*\/)*\*(\.\*|\.[^*?[\]{}$`/]+)?$/;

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
            let end = at;
            while (end < words.length && !/^\\?;$/.test(words[end]) && !(words[end] === '+' && words[end - 1] === '{}')) end += 1;
            const ran = words.slice(at, end);
            at = end + 1;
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
        if (/^\\?\)$/.test(words[at])) at += 1;
        else whole.push(list());
    }
    return { all: whole };
}

function findHolds(node, file, sure, seen, ctx = null) {
    if (node.all) {
        let value = 'T';
        for (const part of node.all) {
            const one = findHolds(part, file, sure && value === 'T', seen, ctx);
            if (one === 'F') return 'F';
            if (one === 'M') value = 'M';
        }
        return value;
    }
    if (node.any) {
        let value = 'F';
        for (const part of node.any) {
            const one = findHolds(part, file, sure && value === 'F', seen, ctx);
            if (one === 'T') return 'T';
            if (one === 'M') value = 'M';
        }
        return value;
    }
    if (node.each) return node.each.reduce((_, part) => findHolds(part, file, sure, seen, ctx), 'T');
    if (node.not) {
        const one = findHolds(node.not, file, sure, seen, ctx);
        return one === 'M' ? 'M' : one === 'T' ? 'F' : 'T';
    }
    if (node.acts) {
        const reaches = !node.byName || node.byName.some((piece) => piece.includes(file.name) || matchesName(piece, file.name, ctx));
        seen[!reaches ? 'runs' : node.acts === 'shows' ? 'prints' : node.acts] = true;
        return node.acts === 'prints' ? 'T' : 'M';
    }
    if (node.prunes) {
        seen.cut ||= sure;
        return 'T';
    }
    if (node.types !== undefined) return /[$`]/.test(node.types) ? 'M' : node.types.includes(file.type) ? 'T' : 'F';
    if (!node.test) return node.holds;
    if (node.shown === undefined) node.shown = patternsShown(node, ctx);
    if (!node.shown || (node.test !== 'name' && file.path === null)) {
        seen.named = true;
        return 'M';
    }
    let value = 'F';
    for (const pattern of node.shown) {
        let takes;
        if (node.test === 'name') takes = matchesName(pattern, file.name, ctx);
        else {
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

function patternsShown(node, ctx = null) {
    const text = withoutWrittenOut(node.pattern, true, ctx?.writtenOut);
    if (text.includes('\0')) return [];
    node.open = /`|\$[\w{(@*#?!$-]/.test(text);
    let texts = [text];
    const asked = new Set();
    for (const [all, bare, braced, changed] of text.matchAll(/\$(?:([A-Za-z_]\w*)|\{([A-Za-z_]\w*)([^{}]*)\})/g)) {
        if (asked.has(all)) continue;
        asked.add(all);
        const given = valuesShown(bare ?? braced, ctx);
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
    return texts.map((one) => one.replace(/\\(.)/g, '$1').replace(/\*{2,}/g, '*'));
}

const GIVEN_WORD = String.raw`(?:[^\s;&|()<>'"$\x60\\]|'[^'\n]*'|"[^"\\\n]*"|\$\([^()\n]*\)|\x60[^\x60\n]*\x60|\$\{[^{}\n]*\}|\$)*`;
function valuesShown(name, ctx = null) {
    if (!ctx) return null;
    if (ctx.shownInLine.has(name)) return ctx.shownInLine.get(name);
    let values = null;
    if (ctx.shownInLine.size < 64 && !new RegExp(String.raw`(?<![\w$])${name}\+=`).test(ctx.outerLine)) {
        values = [];
        for (const [, value, rest] of ctx.outerLine.matchAll(new RegExp(String.raw`(?<![\w$])${name}=(${GIVEN_WORD})(.?)`, 'g'))) {
            if (rest && !/[\s;&|)]/.test(rest)) {
                values = null;
                break;
            }
            values.push(value);
        }
        for (const [, list] of values ? ctx.outerLine.matchAll(new RegExp(String.raw`\b(?:for|select)\s+${name}\s+in\b([^;\n]*)`, 'g')) : []) {
            values.push(...list.match(new RegExp(GIVEN_WORD.slice(0, -1) + '+', 'g')) ?? []);
        }
        values &&= [...new Set(values.map((value) => value.replace(/["']/g, '')))];
    }
    ctx.shownInLine.set(name, values);
    return values;
}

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

export const isFind = (word) => /^g?find$/.test(shellExecutable(word));
export function findInGit(tokens, cwd = '', ctx = null) {
    const cache = ctx?.findRead;
    const before = cache?.get(tokens);
    if (before?.cwd === cwd) return before.found;
    let found;
    try {
        found = readFind(tokens, cwd, ctx);
    } catch {
        found = { prints: GIT_TREE, harms: tokens.some((word) => /^-(?:delete|exec|execdir|ok|okdir)$/.test(word)) ? GIT_TREE : [] };
    }
    cache?.set(tokens, { cwd, found });
    return found;
}

const samePlace = (path) => path.replace(/^\/private(?=\/(?:tmp|var|etc)(?:\/|$))/, '');

function gitDirectoriesFrom(given, here, base) {
    const drive = /^[a-z]:/.exec(base)?.[0] ?? '';
    const written = (/^~(?:\/|$)/.test(given) ? `${homedir()}${given.slice(1)}` : given).replace(/\\/g, '/').toLowerCase()
        .replace(/^\/([a-z])(?=\/|$)/, (all, letter) => (drive ? `${letter}:` : all));
    const root = samePlace(written);
    const lead = written.endsWith('/') ? written : `${written}/`;
    const repository = base.slice(drive.length).split('/').filter(Boolean);
    if (/[$`*?[\]{}]/.test(root)) {
        if (!/[$`{}]/.test(root) && !/^[.~/]|^[a-z]:|(?:^|\/)\.\.(?:\/|$)/.test(root)) return [];
        return [`${lead}.git`, './.git', ...(base ? [`${base}/.git`] : []), ...repository.slice(-3).map((_, up, last) => `${'../'.repeat(last.length - up)}${last.slice(up).join('/')}/.git`)]
            .map((path) => ({ path, depth: null }));
    }
    const rootDrive = /^[a-z]:/.exec(root)?.[0] ?? '';
    const absolute = root.startsWith('/', rootDrive.length);
    if (absolute && (!base || (drive && !rootDrive))) return [{ path: null, depth: null }];
    if (rootDrive !== (absolute ? drive : '')) return [];
    const hereDrive = /^[a-z]:/.exec(here)?.[0] ?? '';
    if (!absolute && drive && hereDrive && hereDrive !== drive) return [];
    const parts = absolute ? [] : here.slice(hereDrive.length).split('/').filter(Boolean);
    for (const part of root.slice(rootDrive.length).split('/')) {
        if (part === '..') {
            if (!parts.length && !here) return [{ path: null, depth: null }];
            parts.pop();
        } else if (part && part !== '.') parts.push(part);
    }
    if (!base) return parts.length ? [] : [{ path: `${lead}.git`, depth: 1 }];
    if (parts.length > repository.length || parts.some((part, at) => part !== repository[at])) return [];
    const down = repository.slice(parts.length);
    if (down.length > 16) return [{ path: null, depth: null }];
    return Array.from({ length: down.length + 1 }, (_, deep) => ({ path: `${lead}${down.slice(0, deep).map((part) => `${part}/`).join('')}.git`, depth: deep + 1 }));
}

const HOME_TREE = [
    ...['/.aimhooman', '/.aimhooman/hooks', '/.config/git'].map((below) => ({ below, type: 'd' })),
    ...['/.gitconfig', '/.config/git/config', ...MANAGED_HOOKS.map((name) => `/.aimhooman/hooks/${name}`)].map((below) => ({ below, type: 'f' })),
].map((file) => ({ ...file, name: file.below.split('/').at(-1), state: false, home: true }));

function homeFrom(given, cwd) {
    const place = /^[~$/]|^[a-z]:/i.test(given) ? given : `${cwd}/${given}`;
    const names = posixPath.normalize(place.replace(/\\/g, '/')).replace(/(?<=.)\/$/, '').split('/');
    const at = belowHome(names);
    if (at === undefined) return [];
    const root = names.slice(at).map((name) => `/${name.toLowerCase()}`).join('');
    const entries = HOME_TREE.filter(({ below }) => !root || below === root || below.startsWith(`${root}/`));
    return entries.length ? [{ path: names.slice(0, at).join('/').toLowerCase(), depth: at - names.length, entries }] : [];
}

function readFind(tokens, cwd, ctx = null) {
    let from = 1;
    while (/^-[HLPEXdsx]+$/.test(tokens[from] ?? '')) from += 1;
    const args = tokens.slice(from);
    const first = args.findIndex((word) => /^(?:-|\\?[(!]$)/.test(word));
    const words = first < 0 ? [] : args.slice(first);
    const [here, base] = [cwd, ctx?.outerCwd || cwd].map((directory) => samePlace(String(directory || '').replace(/\\/g, '/').replace(/\/+$/, '').toLowerCase()));
    const roots = first < 0 ? args : args.slice(0, first);
    const starts = (roots.length ? roots : ['.']).flatMap((given) => [...gitDirectoriesFrom(given, here, base), ...homeFrom(given, cwd)]);
    if (!starts.length) return { prints: [], harms: [] };
    const tree = findExpression(words);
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
    const prunes = !tokens.some((word) => /^-(?:delete|depth|d)$/.test(word));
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
            const value = findHolds(tree, { ...entry, path: path === null ? null : `${path}${entry.below}` }, true, seen, ctx);
            if (prunes && seen.cut && entry.type === 'd') cut.push(entry.below);
            if (!seen.named) continue;
            if (seen.harms) harms.add(entry);
            if (seen.prints || (printsAll && value !== 'F')) prints.add(entry);
        }
    }
    return { prints: [...prints], harms: [...harms] };
}

export function interpreterCodeTouchesHooks(tokens, cwd = '') {
    const program = interpreterCode(tokens);
    if (!program?.code) return false;
    const code = program.code.replace(/\\/g, '/').replace(NESTED_GIT, '.git/');
    return /(?:^|[\s"'=/(`])\.git\/h(?!ead\b)/i.test(code)
        || /(?:^|[\s"'=/(`])\.git\/config\b/i.test(code)
        || /--git-path\s+hooks\b/i.test(code)
        || /(?:^|[\s"'=/(`])(?:\.gitconfig|\.config\/git\/config|\/etc\/gitconfig|\.aimhooman\/hooks)\b/i.test(code)
        || (insideGitDirectory(cwd) && /(?:^|[\s"'=/(`])(?:hooks|config(?:\.worktree)?)\b/i.test(code));
}

const NESTED_GIT = /\.git\/(?:modules\/[^\s"'`]{1,200}?|worktrees\/[^\s"'`/]+)\/(?=(?:hooks|aimhooman|config)\b)/gi;
const MAY_BE_GIT = /\.git|\.[^/\\.]*[*?[]/i;

export function belowGit(word, ctx = null) {
    const text = String(word || '');
    if (!MAY_BE_GIT.test(text) || /[\r\n\t]|^\s|\s$/.test(text)) return null;
    const segments = posixPath.normalize(text.replace(/\\/g, '/')).replace(NESTED_GIT, '.git/').replace(/\/+$/, '').toLowerCase().split('/');
    const at = segments.findIndex((segment) => segment === '.git' || (segment[0] === '.' && /[*?[]/.test(segment) && !/\s/.test(segment) && globMatches(segment, '.git')));
    if (at >= 0) return at > 0 && /\s$/.test(segments[at - 1]) ? null : segments.slice(at + 1);
    const glued = segments.findIndex((segment) => /^\.git(?:\$[\w{(@*#?!-]|`)/.test(segment));
    return glued < 0 || (glued > 0 && /\s$/.test(segments[glued - 1])) ? null : [segments[glued].slice(4), ...segments.slice(glued + 1)];
}

const EXPANSION_IN_NAME = /\$\([^()]*\)|`[^`]*`|\$\{[^{}]*\}|\$[A-Za-z_]\w*|\$[@*#?!$0-9-]|[$`].*$/g;

export function matchesName(segment, name, ctx = null) {
    const pattern = /[$`]/.test(segment) ? withoutWrittenOut(segment, true, ctx?.writtenOut).replace(EXPANSION_IN_NAME, '*') : segment;
    return pattern === name || (/[*?[]/.test(pattern) && !/\s/.test(pattern) && globMatches(pattern, name));
}

export function lastNameCanBe(word, name) {
    const last = String(word ?? '').replace(/\$\{[^{}]*\}|\$\([^()]*\)|`[^`]*`/g, (all) => all.replaceAll('/', '\0')).split('/').at(-1).toLowerCase();
    return /[$`*?[]/.test(last) && (last[0] === '.' || /^[$`]/.test(last)) && matchesName(last, name);
}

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

const BRACE_ROOM = 1 << 16;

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

export function namesGitInternals(word, destroys, ctx = null) {
    return braceWords(String(word ?? '')).some((one) => {
        const below = belowGit(one, ctx);
        if (!below) return namesGlobalGitConfig(one, destroys, ctx);
        if (!below.length) return destroys;
        return matchesName(below[0], 'hooks', ctx)
            || (below.length === 1 && ['config', 'config.worktree'].some((name) => matchesName(below[0], name, ctx)));
    });
}

const GLOBAL_NAMES = ['.gitconfig', '.config', '.aimhooman'];
const GLOBAL_NAMES_BELOW = new Map([['.aimhooman', ['hooks']], ['.config', ['git']], ['git', ['config']], ['etc', ['gitconfig']]]);
const HOME_DIRECTORY = /^(?:~[\w.-]*|\$HOME|\$\{HOME[^{}]*\}|\/root|\/(?:Users|home)\/[^/]+)$/i;

function belowHome(names) {
    const home = homedir().replace(/\\/g, '/');
    return [1, 3, 2, home.split('/').length].find((count) => {
        const lead = names.slice(0, count).join('/');
        return lead === home || HOME_DIRECTORY.test(lead);
    });
}

const defaultOf = (value) => value.replace(/^\$\{\w+:?[-=]([^{}]*)\}?$/, '$1');

export function homePlace(value) {
    if (!/^[~$/]|^[A-Za-z]:/.test(value)) return null;
    const shown = defaultOf(value.includes('(') ? value : value.replace(/(?<=[^)])\)+$/, ''));
    if (!/^(?:[~/]|\$\{?HOME\b|[A-Za-z]:)/.test(shown)) return null;
    const names = posixPath.normalize(shown.replace(/\\/g, '/')).replace(/(?<=.)\/$/, '').split('/');
    const at = belowHome(names);
    const rest = at && names.slice(at).join('/');
    return rest === '' || rest === '.config' || rest === '.config/git' ? posixPath.join('~', rest) : null;
}

export const EXPANSION_BEFORE_PATH = /\$(?!\{?HOME\b)(?:\{([^{}]*)\}|(\w+)|[@*])(?=["']?\/)/g;

const namesGlobalGitConfig = (word, destroys, ctx = null) => globalTail(word, destroys, ctx) !== null;
const MAY_BE_GLOBAL = /gitconfig|\.aimhooman|\.config|XDG_CONFIG_HOME|\betc[\\/]|\.[^/.]*[*?[]/i;

export function globalTail(word, destroys, ctx = null) {
    if (!MAY_BE_GLOBAL.test(word)) return null;
    const text = String(word || '').replace(/^(?:\$\(|`)[^]*[)`](?=\/)/, '$$_').replace(/(?<=.)\/$/, '');
    if (!text || /[\r\n\t]|^\s|\s$|\s\/|\/\s/.test(text)) return null;
    let above = '';
    const names = posixPath.normalize(text.replace(/\\/g, '/')).split('/');
    const home = belowHome(names);
    const normalized = names.map((name, index) => {
        const glob = /[*?[]/.test(name) && (destroys || /\w/.test(name) || GLOBAL_NAMES_BELOW.has(above))
            && (GLOBAL_NAMES_BELOW.has(above) || index === home || /^[^*?[]{4}/.test(name));
        const named = glob && (GLOBAL_NAMES_BELOW.get(above) ?? GLOBAL_NAMES)
            .find((one) => (one[0] !== '.' || name[0] === '.') && matchesName(name.toLowerCase(), one, ctx));
        above = named || name.toLowerCase();
        return named || name;
    }).join('/');
    if (/(?:^|\/)[^/]*\s~/.test(normalized)) return null;
    if (/^\/etc\/gitconfig$|^\$\{?XDG_CONFIG_HOME\}?\/git\/config$/i.test(normalized)) return '/.gitconfig';
    const found = /(?:^|\/)(\.gitconfig|\.config\/git\/config|\.aimhooman\/hooks(?:\/[^]*)?)$/i.exec(normalized)
        ?? (destroys ? /(?:^|\/)(\.aimhooman|\.config\/git)\/?$/i.exec(normalized) : null);
    return found && `/${found[1]}`;
}

function globMatches(pattern, name) {
    try {
        return globToRegExp(pattern).test(name);
    } catch {
        return true;
    }
}

export function pathText(tokens, source) {
    return `${tokens.join(' ')} ${source}`
        .replace(/\\/g, '/')
        .replace(/\/{2,}/g, '/')
        .replace(/\/(?:\.\/)+/g, '/');
}

export function insideGitDirectory(path) {
    return /(?:^|\/)\.(?:git|aimhooman)(?:\/|$)/i.test(String(path || '').replace(/\\/g, '/'));
}

function namesIncludePath(text) {
    return text.split(/[\s"'=]+/).some((word) => {
        if (/\binclude\.path\b/i.test(word)) return true;
        const at = word.search(/\bincludeif\./i);
        return at >= 0 && /\.path\b/i.test(word.slice(at + 'includeif.'.length));
    });
}

export const AIMHOOMAN_LAUNCHERS = new Set(['bun', 'bunx', 'deno', 'node', 'nodejs', 'npm', 'npx', 'pnpm', 'pnpx', 'yarn']);
export const DIRECTORY_OPTION = /^(?:--cwd|--dir|--directory|--prefix|-C)$/;
export const LOOSENING_WORD = /^(?:allow|review|policy-review|uninstall|override|--profile(?:=.*)?)$/;

export function aimhoomanInvocation(rawTokens, { adjacent = false, posix = true } = {}) {
    const tokens = posix ? rawTokens : rawTokens.map((word) => unescapeNonPosix(word, false));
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
    if (!adjacent && /[$`*?[{]/.test(subcommand)) return { subcommand, profile, dynamic: true };
    if (['allow', 'review', 'policy-review', 'uninstall'].includes(subcommand)
        || (subcommand === 'override' && args.some((arg) => arg === 'remove' || arg === 'reset'))
        || (subcommand === 'init' && profile !== null)) {
        return { subcommand, profile };
    }
    return null;
}

export function namesAimhoomanState(word, ctx = null) {
    const below = belowGit(word, ctx);
    return Boolean(below?.length) && matchesName(below[0], 'aimhooman', ctx);
}

export function gitConfigStateRisk(verbArgs, cwd = '', ctx = null, posix = true) {
    const inGit = insideGitDirectory(cwd);
    const gitBase = inGit ? String(cwd).replace(/\\/g, '/') : '';
    return parseGitConfigArgs(verbArgs, posix).fileTargets.some((target) => {
        if (namesAimhoomanState(target, ctx)) return true;
        const text = String(target || '');
        if (!inGit || !text || /[\r\n\t]|^\s|\s$/.test(text) || /^[/~\\$]/.test(text)) return false;
        return namesAimhoomanState(posixPath.join(gitBase, text.replace(/\\/g, '/')), ctx);
    });
}

function patternWords(executable, tokens) {
    if (executable !== 'find') {
        return PATH_DESTROYERS.has(executable) ? () => false
            : (at) => PATTERN_LONG_OPTIONS.has(tokens[at].includes('=') ? tokens[at].split('=', 1)[0] : tokens[at - 1]);
    }
    const acts = tokens.some((word) => /^-(?:delete|exec|execdir|ok|okdir)$/.test(word));
    return (at) => FIND_PATTERN_OPTIONS.has(tokens[at - 1])
        && (!acts || tokens[at - 2] === '!' || tokens[at - 2] === '-not' || tokens[at + 1] === '-prune');
}

export function mayChangeAimhoomanState(tokens, source, cwd, isPosix = true, ctx = null) {
    const inState = namesAimhoomanState(cwd, ctx);
    const inGit = insideGitDirectory(cwd);
    const gitBase = inGit ? String(cwd).replace(/\\/g, '/') : '';
    const namesSingle = (word) => {
        if (namesAimhoomanState(word, ctx)) return true;
        const text = String(word || '');
        if (!inGit || !text || /[\r\n\t]|^\s|\s$/.test(text) || /^[/~\\$]/.test(text)) return false;
        return namesAimhoomanState(posixPath.join(gitBase, text.replace(/\\/g, '/')), ctx);
    };
    const names = (word) => {
        if (namesSingle(word)) return true;
        if (isPosix) return false;
        const unescaped = unescapeNonPosix(word, false);
        return unescaped !== word && namesSingle(unescaped);
    };
    const targets = [
        ...redirectTargets(source, { escape: isPosix, memo: ctx?.memo }),
        ...sedWriteTargets(tokens),
    ];
    const executable = shellExecutable(unescapeNonPosix(tokens[0], isPosix));
    const reader = FILE_READERS.has(executable);
    if (inState && (!reader || targets.length)) return true;
    if (isFind(tokens[0]) && findInGit(tokens, cwd, ctx).harms.some((file) => file.state)) return true;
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
    if (!reader && (COPY_TARGET_DIR_COMMANDS.has(executable)
        || ['mv', 'copy', 'move', 'copy-item', 'cpi', 'move-item', 'mi'].includes(executable))) {
        const namesGitDir = (word) => {
            const raw = unescapeNonPosix(word, isPosix);
            const resolved = inGit && raw && !/[\r\n\t]|^\s|\s$/.test(raw) && !/^[/~\\$]/.test(raw)
                ? posixPath.join(gitBase, raw.replace(/\\/g, '/'))
                : raw;
            return namesGitInternals(resolved, true, ctx) && !namesGitInternals(resolved, false, ctx);
        };
        if (argPaths.some(namesGitDir)
            && argPaths.some((word) => {
                const base = pathLastSegment(unescapeNonPosix(word, isPosix));
                return base && namesAimhoomanState(`.git/${base}`, ctx);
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

function namesHooksPath(word, ctx = null) {
    const below = belowGit(word, ctx);
    return Boolean(below?.length) && matchesName(below[0], 'hooks', ctx);
}

const HOOK_CONFIG_KEYS = ['core.hookspath', 'include.path', 'includeif.x.path', 'hook.x.command', 'hook.x.event', 'protocol.allow', 'protocol.ext.allow'];

export function gitConfigHookRisk(verbArgs, tokens, source, cwd = '', isPosix = true, ctx = null) {
    const parsed = parseGitConfigArgs(verbArgs, isPosix);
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
        ...redirectTargets(source, { escape: isPosix, memo: ctx?.memo }),
    ].some((target) => {
        const cleanTarget = unescapeNonPosix(target, isPosix);
        return namesHooksPath(cleanTarget, ctx)
            || (inGit && !/[\r\n\t]|^\s|\s$/.test(cleanTarget) && !/^[/~\\$]/.test(cleanTarget)
                && namesHooksPath(posixPath.join(gitBase, cleanTarget.replace(/\\/g, '/')), ctx));
    });
    const key = withoutWrittenOut(String(configPositionals[GIT_CONFIG_SUBCOMMANDS.has(subcommand) ? 1 : 0] ?? ''), false, ctx?.writtenOut).toLowerCase();
    const expandsTo = (names) => /[$`]/.test(key) && names.some((name) => matchesName(key, name, ctx));
    const touches = isEdit || touchesProtectedSection || writesHooksDir || commandMayTouchHooks(tokens, source, cwd, isPosix, ctx)
        || expandsTo(HOOK_CONFIG_KEYS);
    const isUnset = parsed.leadingUnsetFlag || subcommand === 'unset';
    const unsettingNonHooksPath = isUnset && !isEdit && !touchesProtectedSection && !writesHooksDir
        && !/\bhookspath\b/i.test(pathText(tokens, source)) && !expandsTo(['core.hookspath']);
    return { touches, tampers: touches && !unsettingNonHooksPath };
}
