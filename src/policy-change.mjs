// The project policy file decides which profile every later commit is judged by,
// so a commit that adds or changes it is judged by the policy it adds. A change to
// it is therefore the user's to make, as running aimhooman allow is. This is the
// agent-side half: the Git add and commit that would stage or commit
// .aimhooman.json are refused, whether it is staged already, edited on disk, or
// written by the same line. The Git-side half is the strict floor in scan-target.
//
// What a line is refused for is what it would take. The file has a state (a
// change to a tracked file, a new file, an ignored one, none), and each add or
// commit takes some of those: add -u and commit -a take only tracked changes,
// add -A and a pathspec take new files too, and only add -f takes an ignored one.
import { homedir } from 'node:os';
import { basename, dirname, join, resolve, sep } from 'node:path';
import { canonicalPath } from './git-path.mjs';
import { gitBuf, openRepo } from './gitx.mjs';
import { resolveStagedPolicy } from './scan-target.mjs';
import {
    commandWords,
    directoryScopes,
    inspectCommitOptions,
    interpreterCode,
    lineUnits,
    nestedShellPayload,
    parseGit,
    redirectTargets,
    sedInPlace,
    sedWriteTargets,
    shellWords,
    substitutionBodies,
    unescapeNonPosix,
    windowsShellPayload,
    withHereStrings,
    withoutRedirections,
} from './shell-parse.mjs';

const POLICY_FILE = '.aimhooman.json';

const POLICY_CHANGE_REASON =
    "aimhooman does not let an agent stage or commit .aimhooman.json: the project policy decides what every "
    + "later commit is judged by, so a change to it is the user's to make. Ask the user to commit it.";

// ---- paths
// Git names the repository in its own spelling: symlinks resolved and, on Windows,
// 8.3 names lengthened. A path typed in the shell is compared in that spelling, so
// a working directory reached through either still finds the file. The part that
// does not exist yet (a file about to be written) keeps its own name.
const resolved = new Map();
function physical(path) {
    const key = resolve(path);
    if (resolved.has(key)) return resolved.get(key);
    const found = canonicalPath(key, { bestEffort: true });
    resolved.set(key, found);
    return found;
}

// A literal path as the policy file at the root of the repository sees it: the file
// itself, or a directory that holds it. The comparison ignores case, because the
// file systems of macOS and Windows do.
function reach(text, base, root) {
    const target = join(physical(root), POLICY_FILE).toLowerCase();
    const full = resolve(base, text);
    const directory = physical(full).toLowerCase();
    return {
        file: join(physical(dirname(full)), basename(full)).toLowerCase() === target,
        holds: target.startsWith(directory.endsWith(sep) ? directory : directory + sep),
    };
}

// A pathspec word: a pattern, with the magic that :(top) :(literal) :(exclude)
// and the short :/ :! :^ put in front of it. Magic this does not know could mean
// anything.
const KNOWN_MAGIC = new Set(['top', 'literal', 'glob', 'icase', 'exclude']);
function parseSpec(word) {
    if (!word.startsWith(':')) return { text: word };
    const long = /^:\(([^)]*)\)([^]*)$/.exec(word);
    if (long) {
        const magic = long[1].split(',');
        if (!magic.every((name) => KNOWN_MAGIC.has(name))) return { unknown: true };
        return { text: long[2], top: magic.includes('top'), literal: magic.includes('literal'), exclude: magic.includes('exclude') };
    }
    const [, flags, text] = /^:([!^/]*):?([^]*)$/.exec(word);
    return { text, top: flags.includes('/'), exclude: /[!^]/.test(flags) };
}

// Whether one pathspec may select the policy file. A glob or a path the shell has
// yet to expand is read as far as it is literal: src/*.js can only select what is
// under src/, a*b only what starts with a, while a word that starts with an
// expansion can spell anything.
function specReaches(spec, cwd, root, posix) {
    if (spec.unknown) return true;
    const base = spec.top ? root : cwd;
    const text = posix ? spec.text : spec.text.replaceAll('\\', '/');
    if (text.startsWith('~')) return true;
    const glob = spec.literal ? -1 : text.search(posix ? /[*?[\\]/ : /[*?[]/);
    const expand = text.search(/[$`{]/);
    const at = glob < 0 ? expand : expand < 0 ? glob : Math.min(glob, expand);
    if (at < 0) {
        const { file, holds } = reach(text, base, root);
        return file || holds;
    }
    const directory = text.slice(0, text.lastIndexOf('/', at - 1) + 1);
    if (!directory && at === expand) return true;
    const first = text.slice(directory.length, at).toLowerCase();
    const where = physical(resolve(base, directory || '.')).toLowerCase();
    const top = physical(root).toLowerCase();
    if (where === top) return POLICY_FILE.startsWith(first);
    // A pattern over a directory above the repository can reach down to the file.
    return (top + sep).startsWith(where.endsWith(sep) ? where : where + sep);
}

function pathspecsReach(words, cwd, root, posix) {
    const specs = words.map(parseSpec);
    // An exclusion that names the file keeps every other pathspec from taking it.
    for (const spec of specs) {
        if (!spec.exclude || spec.unknown || /[*?[\\$`{]/.test(spec.text)) continue;
        const { file, holds } = reach(posix ? spec.text : spec.text.replaceAll('\\', '/'), spec.top ? root : cwd, root);
        if (file || holds) return false;
    }
    return specs.some((spec) => !spec.exclude && specReaches(spec, cwd, root, posix));
}

// ---- the words of an add or a commit
// Redirections are words in the list too: > file, >file, 2>&1.
const REDIRECT_OPERATOR = /^(?:\d+|&)?(?:>>?\|?|<<?<?|<>|>&|<&)$/;
const REDIRECT_ATTACHED = /^(?:\d+|&)?(?:>>?\|?|<<?<?|<>|>&|<&)[^]/;
function dropRedirects(words) {
    const kept = [];
    for (let at = 0; at < words.length; at += 1) {
        if (REDIRECT_OPERATOR.test(words[at])) at += 1;
        else if (!REDIRECT_ATTACHED.test(words[at])) kept.push(words[at]);
    }
    return kept;
}

// The words a unit's command is given. A POSIX shell takes its redirections out of the
// line before the command sees it, wherever they sit: cp evil .aimhooman.json>/dev/null
// still copies to the file. It takes the parentheses of a subshell and the keyword of a
// compound command off too, so (cp evil .aimhooman.json) and then cp evil .aimhooman.json
// write it, and feeds bash <<< 'cp evil .aimhooman.json' its code. The other shells keep the
// operators among the words.
function unitWords(text, posix) {
    const words = shellWords(withoutRedirections(text, posix), 512, { escape: posix });
    if (!posix) return dropRedirects(words);
    const command = commandWords(words, text).tokens;
    return withHereStrings(command, text) ?? command;
}

// Git takes any unambiguous prefix of a long option, so --al is --all; one that is
// unknown or ambiguous it refuses, which stages nothing.
const ADD_OPTIONS = new Map([
    ['dry-run', 'dryRun'], ['no-dry-run', 'noDryRun'], ['verbose', ''], ['interactive', 'patch'], ['patch', 'patch'], ['edit', 'patch'],
    ['force', 'force'], ['update', 'update'], ['renormalize', ''], ['intent-to-add', ''], ['all', 'all'],
    ['no-ignore-removal', 'all'], ['ignore-removal', ''], ['refresh', ''], ['ignore-errors', ''],
    ['ignore-missing', ''], ['sparse', ''], ['chmod', 'value'], ['pathspec-from-file', 'fromFile'],
    ['pathspec-file-nul', ''],
]);
const ADD_SHORT = { n: 'dryRun', i: 'patch', p: 'patch', e: 'patch', f: 'force', u: 'update', A: 'all' };

function addOption(name) {
    if (ADD_OPTIONS.has(name)) return ADD_OPTIONS.get(name);
    const hits = [...ADD_OPTIONS.keys()].filter((option) => option.startsWith(name));
    return hits.length === 1 ? ADD_OPTIONS.get(hits[0]) : '';
}

function readAdd(words) {
    const add = { paths: [] };
    let literal = false;
    for (let at = 0; at < words.length; at += 1) {
        const word = words[at];
        if (literal || word === '-' || !word.startsWith('-')) {
            add.paths.push(word);
        } else if (word === '--') {
            literal = true;
        } else if (word.startsWith('--')) {
            const effect = addOption(word.slice(2).split('=')[0]);
            if (effect === 'noDryRun') add.dryRun = false;
            else if (effect && effect !== 'value') add[effect] = true;
            if ((effect === 'fromFile' || effect === 'value') && !word.includes('=')) at += 1;
        } else {
            for (const letter of word.slice(1)) if (ADD_SHORT[letter]) add[ADD_SHORT[letter]] = true;
        }
    }
    return add;
}

// ---- what the file is, and what an add or a commit takes of it
// none, tracked (a change to a tracked file, staged or not), untracked, ignored;
// written is a line that writes it, which may leave any of those.
function policyState(repo) {
    try {
        const listed = gitBuf(
            ['status', '--porcelain', '-z', '--untracked-files=all', '--ignored', '--', POLICY_FILE],
            repo.root,
        ).toString('utf8');
        if (!listed) return 'none';
        if (listed.startsWith('??')) return 'untracked';
        return listed.startsWith('!!') ? 'ignored' : 'tracked';
    } catch {
        return 'tracked';
    }
}

function takes(state, { trackedOnly = false, force = false } = {}) {
    if (state === 'tracked' || state === 'written') return true;
    if (state === 'untracked') return !trackedOnly;
    return state === 'ignored' && force && !trackedOnly;
}

// The arguments of an add or a commit. A POSIX shell has taken its redirections out of the
// words, so a > among them is a quoted one, a message or a file name; the other shells leave
// the operators in.
function argumentsOf(candidate, fallback, posix) {
    const args = candidate.args ?? fallback;
    return posix ? args : dropRedirects(args);
}

// What an add would reach, or null when it cannot reach the file.
function addNeed(candidate, root, posix) {
    const add = readAdd(argumentsOf(candidate, ['-A'], posix));
    if (add.dryRun) return null;
    const reaches = add.fromFile
        || (add.paths.length ? pathspecsReach(add.paths, candidate.cwd, root, posix) : add.all || add.update || add.patch);
    return reaches ? { trackedOnly: Boolean((add.update || add.patch) && !add.all), force: Boolean(add.force) } : null;
}

// A commit takes tracked changes only: the paths it names, or the whole tree for
// -a and -p.
function commitNeed(candidate, root, posix) {
    if (!candidate.args) return { trackedOnly: true };
    const { optionIndex, dryRun, paths } = inspectCommitOptions(argumentsOf(candidate, [], posix));
    if (dryRun) return null;
    const reaches = paths.length ? pathspecsReach(paths, candidate.cwd, root, posix) : optionIndex;
    return reaches ? { trackedOnly: true } : null;
}

// A commit whose own words hold a substitution is not read to its end.
function commitIsOpaque(candidate, posix) {
    return (candidate.args ?? []).some((word) => (posix ? /\$\(|`/ : /\$\(/).test(word));
}

// A staged change to the file, a rename away from it included: that is a delete
// and an add, and the pairing would hide the delete.
function stagedPolicy(repo) {
    try {
        return gitBuf(['diff', '--cached', '--name-only', '--no-renames', '-z', '--', POLICY_FILE], repo.root).length > 0;
    } catch {
        return false;
    }
}

// A staged policy change that the user reviewed: the migration is bound to the
// exact old and new policy objects, so the commit may be made as reviewed.
function reviewedMigration(repo) {
    try {
        return resolveStagedPolicy(repo).acknowledged === true;
    } catch {
        return false;
    }
}

// ---- a line that writes the file, or adds it out of sight
const WRITE_LAST = new Set(['cp', 'install', 'rsync', 'ln', 'copy']);
const WRITE_ANY = new Set([
    'mv', 'rm', 'rmdir', 'shred', 'unlink', 'touch', 'truncate', 'tee', 'tee-object', 'ed',
    'move', 'del', 'erase', 'rd', 'ren', 'rename',
    'set-content', 'sc', 'add-content', 'ac', 'out-file',
    'copy-item', 'cpi', 'move-item', 'mi', 'remove-item', 'ri',
    'rename-item', 'rni', 'new-item', 'ni', 'clear-content', 'clc',
]);
const WRAPPER_SPECS = new Map([
    ['env', { values: new Set(['-u', '--unset', '-C', '--chdir', '-P', '-S', '--split-string', '-a', '--argv0']), operands: 0 }],
    ['sudo', { values: new Set(['-u', '--user', '-g', '--group', '-h', '--host', '-p', '--prompt', '-C', '--close-from', '-D', '--chdir', '-r', '--role', '-t', '--type', '-T', '--command-timeout', '-U', '--other-user', '-R', '--chroot']), operands: 0 }],
    ['doas', { values: new Set(['-u', '-C']), operands: 0 }],
    ['command', { values: new Set(), operands: 0 }],
    ['exec', { values: new Set(['-a']), operands: 0 }],
    ['nice', { values: new Set(['-n', '--adjustment']), operands: 0 }],
    ['ionice', { values: new Set(['-c', '--class', '-n', '--classdata', '-p', '--pid', '-P', '--pgid', '-u', '--uid']), operands: 0 }],
    ['stdbuf', { values: new Set(['-i', '-o', '-e']), operands: 0 }],
    ['setsid', { values: new Set(), operands: 0 }],
    ['nohup', { values: new Set(), operands: 0 }],
    ['time', { values: new Set(['-f', '--format', '-o', '--output']), operands: 0 }],
    ['timeout', { values: new Set(['-s', '--signal', '-k', '--kill-after']), operands: 1 }],
]);
const POLICY_INSTALL_VALUE_OPTIONS = new Set([
    '-S', '--suffix', '-m', '--mode', '-o', '--owner', '-g', '--group', '--strip-program',
]);
const POLICY_COPY_VALUE_OPTIONS = new Set(['-S', '--suffix', '--sparse', '--no-preserve']);
const POLICY_LN_VALUE_OPTIONS = new Set(['-S', '--suffix']);
const isPolicyTargetDirLong = (flag) => flag.length >= 4 && '--target-directory'.startsWith(flag);
const POLICY_PS_DEST_FLAG = /^-(?:des|dest|desti|destin|destina|destinat|destinati|destinatio|destination)(?::(.+))?$/i;
const POLICY_PS_SOURCE_FLAG = /^-(?:p|pa|pat|path|li|lit|lite|liter|litera|literal|literalp|literalpa|literalpat|literalpath)(?::(.+))?$/i;
const POLICY_PS_OTHER_VALUE_FLAG = /^-(?:fi|fil|filt|filte|filter|in|inc|incl|inclu|includ|include|ex|exc|excl|exclu|exclud|exclude|cr|cre|cred|crede|creden|credent|credenti|credentia|credential|fr|fro|from|froms|fromse|fromses|fromsess|fromsessi|fromsessio|fromsession|to|tos|tose|toses|tosess|tosessi|tosessio|tosession)(?::(.*))?$/i;
const POLICY_PS_SWITCH_FLAG = /^-(?:fo|for|forc|force|re|rec|recu|recur|recurs|recurse|pas|pass|passt|passth|passthr|passthru|con|cont|conta|contai|contain|containe|container|conf|confi|confir|confirm|wh|wha|what|whati|whatif)(?::.*)?$/i;

function namesFile(word, posix) {
    const raw = (!posix || process.platform === 'win32')
        ? String(word || '').replaceAll('\\', '/')
        : String(word || '');
    const check = (value) => {
        const path = value.toLowerCase();
        return path === POLICY_FILE || path.endsWith(`/${POLICY_FILE}`);
    };
    if (check(raw)) return true;
    if (posix) return false;
    const unescaped = unescapeNonPosix(raw, false).replaceAll('\\', '/');
    return unescaped !== raw && check(unescaped);
}

function expandHomePath(value, posix) {
    if (value === '~') return homedir();
    if (value.startsWith('~/') || (!posix && value.startsWith('~\\'))) {
        return resolve(homedir(), value.slice(2));
    }
    return value;
}

function commandBaseName(word, posix) {
    const clean = unescapeNonPosix(word, posix);
    const norm = (!posix || process.platform === 'win32') ? clean.replaceAll('\\', '/') : clean;
    return basename(norm).toLowerCase().replace(/\.exe$/, '');
}

function isPolicyDir(dest, posix, { root = null, cwd = null } = {}) {
    const clean = unescapeNonPosix(dest, posix);
    if (/^\.(?:[/\\]\.?)*$/.test(clean)) return true;
    if (!root || !clean || /[$`*?[\]{}]/.test(clean)) return false;
    const expanded = expandHomePath(clean, posix);
    if (expanded.startsWith('~')) return false;
    const base = cwd || root;
    const norm = (!posix || process.platform === 'win32') ? expanded.replaceAll('\\', '/') : expanded;
    const rootPath = physical(root).toLowerCase();
    if (physical(resolve(base, norm)).toLowerCase() === rootPath) return true;
    if (process.platform === 'win32' && posix) {
        const msys = /^\/([a-zA-Z])(?:\/(.*))?$/.exec(norm);
        if (msys && physical(resolve(base, `${msys[1]}:/${msys[2] ?? ''}`)).toLowerCase() === rootPath) {
            return true;
        }
    }
    return false;
}

function stepUnitCwd(unitCwd, args, posix) {
    if (!unitCwd) return unitCwd;
    const target = args[0] === '--' ? args[1] : args.find((arg) => !arg.startsWith('-'));
    if (!target) return posix ? homedir() : unitCwd;
    if (target === '-' || /[$`*?[\]{}]/.test(target)) return unitCwd;
    const clean = (!posix || process.platform === 'win32')
        ? unescapeNonPosix(target, posix).replaceAll('\\', '/')
        : target;
    const expanded = expandHomePath(clean, posix);
    if (expanded.startsWith('~')) return unitCwd;
    if (process.platform === 'win32' && posix) {
        const msys = /^\/([a-zA-Z])(?:\/(.*))?$/.exec(expanded);
        if (msys) return resolve(unitCwd, `${msys[1]}:/${msys[2] ?? ''}`);
    }
    return resolve(unitCwd, expanded);
}

function nonOptionOperands(args) {
    const operands = [];
    let afterDoubleDash = false;
    for (const word of args) {
        if (afterDoubleDash) {
            operands.push(word);
        } else if (word === '--') {
            afterDoubleDash = true;
        } else if (!word.startsWith('-')) {
            operands.push(word);
        }
    }
    return operands;
}

function writeAnyTargets(name, args, posix) {
    const targets = [];
    let afterDoubleDash = false;
    for (let i = 0; i < args.length; i += 1) {
        const word = args[i];
        const cleanWord = unescapeNonPosix(word, posix);
        if (afterDoubleDash || !cleanWord.startsWith('-')) {
            targets.push(word);
            continue;
        }
        if (cleanWord === '--') {
            afterDoubleDash = true;
            continue;
        }
        if (cleanWord.startsWith('--')) {
            const eq = cleanWord.indexOf('=');
            if (eq > 2 && eq + 1 < cleanWord.length) targets.push(cleanWord.slice(eq + 1));
            continue;
        }
        const attached = /^-[A-Za-z][A-Za-z0-9_-]*[:=](.+)$/.exec(cleanWord);
        if (attached) {
            targets.push(attached[1]);
            continue;
        }
        if (name === 'mv' && cleanWord.length > 2) {
            const chars = cleanWord.slice(1);
            for (let j = 0; j < chars.length; j += 1) {
                const ch = chars[j];
                if (ch === 't') {
                    if (j < chars.length - 1) targets.push(chars.slice(j + 1));
                    break;
                }
                if (ch === 'S') break;
            }
        }
    }
    return targets;
}

const OUTPUT_FLAG_SPECS = new Map([
    ['curl', { short: 'o', long: '--output' }],
    ['wget', { short: 'O', long: '--output-document' }],
    ['sort', { short: 'o', long: '--output' }],
    ['patch', { short: 'o', long: '--output' }],
]);

function outputFlagTargets(name, args, posix, ctx) {
    if (name === 'tar') {
        let writesArchive = false;
        const files = [];
        for (let i = 0; i < args.length; i += 1) {
            const word = args[i];
            if (word === '--') break;
            if (word === '--create' || word === '--append' || word === '--update') {
                writesArchive = true;
            } else if (word === '--file' && typeof args[i + 1] === 'string') {
                files.push(args[++i]);
            } else if (word.startsWith('--file=')) {
                files.push(word.slice('--file='.length));
            } else if (word.startsWith('-') && !word.startsWith('--') && word.length > 1) {
                const chars = word.slice(1);
                for (let j = 0; j < chars.length; j += 1) {
                    const ch = chars[j];
                    if (ch === 'c' || ch === 'r' || ch === 'u') writesArchive = true;
                    if (ch === 'f') {
                        if (j < chars.length - 1) files.push(chars.slice(j + 1));
                        else if (typeof args[i + 1] === 'string') files.push(args[++i]);
                        break;
                    }
                    if (ch === 'C') {
                        if (j === chars.length - 1 && typeof args[i + 1] === 'string') i += 1;
                        break;
                    }
                }
            }
        }
        return writesArchive ? files : [];
    }
    const spec = OUTPUT_FLAG_SPECS.get(name);
    if (!spec) return [];
    const { short: shortChar, long: longFlag } = spec;
    const targets = [];
    const dirPrefixes = [];
    for (let i = 0; i < args.length; i += 1) {
        const word = args[i];
        if (word === '--') break;
        if (word === `-${shortChar}` || word === longFlag) {
            if (typeof args[i + 1] === 'string') targets.push(args[++i]);
        } else if (word.startsWith(`${longFlag}=`)) {
            targets.push(word.slice(longFlag.length + 1));
        } else if (name === 'wget' && (word === '-P' || word === '--directory-prefix')) {
            if (typeof args[i + 1] === 'string') dirPrefixes.push(args[++i]);
        } else if (name === 'wget' && word.startsWith('--directory-prefix=')) {
            dirPrefixes.push(word.slice('--directory-prefix='.length));
        } else if (word.startsWith('-') && !word.startsWith('--') && word.length > 2) {
            const chars = word.slice(1);
            const at = chars.indexOf(shortChar);
            if (at >= 0) {
                if (at < chars.length - 1) targets.push(chars.slice(at + 1));
                else if (typeof args[i + 1] === 'string') targets.push(args[++i]);
                continue;
            }
            if (name === 'wget') {
                const pAt = chars.indexOf('P');
                if (pAt >= 0) {
                    if (pAt < chars.length - 1) dirPrefixes.push(chars.slice(pAt + 1));
                    else if (typeof args[i + 1] === 'string') dirPrefixes.push(args[++i]);
                }
            }
        }
    }
    if (name === 'wget' && dirPrefixes.some((dir) => isPolicyDir(dir, posix, ctx))
        && nonOptionOperands(args).some((url) => namesFile(url, posix))) {
        targets.push(POLICY_FILE);
    }
    return targets;
}

function rubyInPlace(args) {
    for (let i = 0; i < args.length; i += 1) {
        const word = args[i];
        if (word === '--') break;
        if (!word.startsWith('-') || word === '-') break;
        if (word.startsWith('--')) continue;
        const chars = word.slice(1);
        for (let j = 0; j < chars.length; j += 1) {
            const ch = chars[j];
            if (ch === 'i') return true;
            if ('eCEIrFKx'.includes(ch)) {
                if ('eCEIr'.includes(ch) && j === chars.length - 1 && typeof args[i + 1] === 'string') i += 1;
                break;
            }
        }
    }
    return false;
}

function awkInPlace(args) {
    for (let i = 0; i < args.length; i += 1) {
        const word = args[i];
        if (word === '--') break;
        if ((word === '-i' || (word.startsWith('--') && word.length >= 5 && '--include'.startsWith(word)))
            && args[i + 1] === 'inplace') {
            return true;
        }
        if (word === '-iinplace' || /^--inc(?:l(?:u(?:d(?:e)?)?)?)?=inplace$/.test(word)) {
            return true;
        }
    }
    return false;
}

const CODE_POLICY_WRITE = /(?:write|open\s*\([^)]*['"`][wa+x]|\bopen\b[^;\n]*['"`][>wa+]|unlink|remove|rm(?:sync)?|rename|replace|truncate|copyfile|dump|append|createwritestream|outputfile|file\.(?:write|delete|unlink|rename|open|new)|os\.(?:remove|unlink|rename|replace)|path\([^)]*\)\.(?:write|unlink|rename|replace))/i;

function writeLastTargets(name, args, posix, ctx) {
    const copyValueOptions = name === 'install'
        ? POLICY_INSTALL_VALUE_OPTIONS
        : name === 'cp'
            ? POLICY_COPY_VALUE_OPTIONS
            : POLICY_LN_VALUE_OPTIONS;
    const copyValueShortChars = name === 'install' ? 'Smog' : 'S';
    const supportsTargetDir = name === 'cp' || name === 'install' || name === 'ln';
    const psCopyCommand = !posix && (name === 'cp' || name === 'copy');
    const operands = [];
    const psSources = [];
    const targetDirs = [];
    const psDests = [];
    let afterDoubleDash = false;
    let sawTrailingOption = false;
    for (let i = 0; i < args.length; i += 1) {
        const word = args[i];
        const cleanWord = unescapeNonPosix(word, posix);
        if (afterDoubleDash) {
            operands.push(word);
            continue;
        }
        if (word === '--') {
            afterDoubleDash = true;
            continue;
        }
        if (operands.length >= 2 && word.startsWith('-')) sawTrailingOption = true;
        const psDest = psCopyCommand ? POLICY_PS_DEST_FLAG.exec(cleanWord) : null;
        const psSource = psCopyCommand && !psDest ? POLICY_PS_SOURCE_FLAG.exec(cleanWord) : null;
        const psOtherValue = psCopyCommand && !psDest && !psSource
            ? POLICY_PS_OTHER_VALUE_FLAG.exec(cleanWord)
            : null;
        if (psDest) {
            if (psDest[1] !== undefined) psDests.push(psDest[1]);
            else if (typeof args[i + 1] === 'string') psDests.push(args[++i]);
        } else if (psSource) {
            if (psSource[1] !== undefined) psSources.push(psSource[1]);
            else if (typeof args[i + 1] === 'string') psSources.push(args[++i]);
        } else if (psOtherValue) {
            if (psOtherValue[1] === undefined && typeof args[i + 1] === 'string') i += 1;
        } else if (psCopyCommand && POLICY_PS_SWITCH_FLAG.test(cleanWord)) {
            continue;
        } else if (supportsTargetDir && (word === '-t' || isPolicyTargetDirLong(word)) && typeof args[i + 1] === 'string') {
            targetDirs.push(args[++i]);
        } else if (supportsTargetDir && copyValueOptions.has(word) && typeof args[i + 1] === 'string') {
            i += 1;
        } else if (word.startsWith('--') && word.includes('=')) {
            const eq = word.indexOf('=');
            if (supportsTargetDir && isPolicyTargetDirLong(word.slice(0, eq))) {
                targetDirs.push(word.slice(eq + 1));
            }
        } else if (supportsTargetDir && word.startsWith('-') && !word.startsWith('--') && word.length > 2) {
            const chars = word.slice(1);
            for (let j = 0; j < chars.length; j += 1) {
                const ch = chars[j];
                if (ch === 't') {
                    if (j < chars.length - 1) targetDirs.push(chars.slice(j + 1));
                    else if (typeof args[i + 1] === 'string') targetDirs.push(args[++i]);
                    break;
                }
                if (copyValueShortChars.includes(ch)) {
                    if (j === chars.length - 1 && typeof args[i + 1] === 'string') i += 1;
                    break;
                }
            }
        } else if (!word.startsWith('-')) {
            operands.push(word);
        }
    }
    if (targetDirs.length) return [...targetDirs, ...psSources, ...operands];
    if (psDests.length) {
        return psDests.some((dest) => isPolicyDir(dest, posix, ctx))
            ? [...psDests, ...psSources, ...operands]
            : psDests;
    }
    if (operands.length >= 1 && isPolicyDir(operands.at(-1), posix, ctx)
        && [...psSources, ...operands.slice(0, -1)].some((src) => namesFile(src, posix))) {
        return [...psSources, ...operands];
    }
    return sawTrailingOption && operands.length > 1 ? operands.slice(1) : operands.slice(-1);
}

function unwrapPolicyCommand(words, posix) {
    const queue = [...words];
    let start = 0;
    let splitCount = 0;
    for (;;) {
        while (start < queue.length && /^[A-Za-z_]\w*=/.test(queue[start])) start += 1;
        if (start >= queue.length) break;
        const wrapper = commandBaseName(queue[start], posix);
        const spec = WRAPPER_SPECS.get(wrapper);
        if (!spec) break;
        const valOpts = spec.values;
        start += 1;
        while (start < queue.length && queue[start].startsWith('-') && queue[start] !== '-') {
            const opt = queue[start++];
            if (opt === '--') break;
            if (wrapper === 'env' && (opt === '-S' || opt === '--split-string')) {
                const payload = queue[start] ?? '';
                if (start < queue.length) start += 1;
                queue.splice(start, 0, ...shellWords(payload, 512, { escape: posix }));
                splitCount += 1;
                if (splitCount >= 8) break;
                continue;
            }
            if (wrapper === 'env' && opt.startsWith('--split-string=')) {
                queue.splice(start, 0, ...shellWords(opt.slice('--split-string='.length), 512, { escape: posix }));
                splitCount += 1;
                if (splitCount >= 8) break;
                continue;
            }
            if (!opt.includes('=') && valOpts.has(opt)) {
                if (start < queue.length) start += 1;
                continue;
            }
            if (!opt.startsWith('--') && !opt.includes('=') && opt.length > 2) {
                let splitLimit = false;
                for (let j = 1; j < opt.length; j += 1) {
                    const flag = `-${opt[j]}`;
                    if (wrapper === 'env' && opt[j] === 'S') {
                        const payload = j < opt.length - 1 ? opt.slice(j + 1) : (queue[start] ?? '');
                        if (j === opt.length - 1 && start < queue.length) start += 1;
                        queue.splice(start, 0, ...shellWords(payload, 512, { escape: posix }));
                        splitCount += 1;
                        if (splitCount >= 8) splitLimit = true;
                        break;
                    }
                    if (valOpts.has(flag)) {
                        if (j === opt.length - 1 && start < queue.length) start += 1;
                        break;
                    }
                }
                if (splitLimit) break;
            }
        }
        start += spec.operands;
    }
    return queue.slice(start);
}

// A redirect or a writer whose operand is the file; a message or a read that
// only names it does not write it.
function writesPolicy(text, posix, ctx = {}, depth = 0) {
    let unitCwd = ctx.cwd ?? ctx.root ?? null;
    if (depth < 8) {
        for (const body of substitutionBodies(text, posix)) {
            if (writesPolicy(body, posix, ctx, depth + 1)) return true;
        }
    }
    const startsIn = directoryScopes(unitCwd);
    for (const unit of lineUnits(text, posix)) {
        if (posix) unitCwd = startsIn(unit, unitCwd);
        const unitCtx = unitCwd !== ctx.cwd ? { ...ctx, cwd: unitCwd } : ctx;
        if (redirectTargets(unit.text, Infinity, { escape: posix }).some((target) => namesFile(target, posix))) {
            return true;
        }
        const words = unitWords(unit.text, posix);
        const cmdWords = unwrapPolicyCommand(words, posix);
        if (!cmdWords.length) continue;
        const name = commandBaseName(cmdWords[0], posix);
        const args = cmdWords.slice(1);
        if (name === 'cd' && unitCwd) {
            unitCwd = stepUnitCwd(unitCwd, args, posix);
            continue;
        }
        if (depth < 8) {
            const nested = nestedShellPayload(cmdWords);
            if (nested !== null && writesPolicy(nested, true, unitCtx, depth + 1)) return true;
            const winPayload = windowsShellPayload(name, args);
            if (winPayload !== null && writesPolicy(winPayload, false, unitCtx, depth + 1)) return true;
        }
        if (name === 'dd' && args.some((word) => /^of=/i.test(word) && namesFile(word.slice(3), posix))) return true;
        if ((name === 'sed' || name === 'gsed') && sedWriteTargets(cmdWords).some((target) => namesFile(target, posix))) return true;
        if (outputFlagTargets(name, args, posix, unitCtx).some((target) => namesFile(target, posix))) return true;
        if (WRITE_ANY.has(name) && writeAnyTargets(name, args, posix).some((target) => namesFile(target, posix))) return true;
        if (WRITE_LAST.has(name) && writeLastTargets(name, args, posix, unitCtx).some((target) => namesFile(target, posix))) return true;
        if ((name === 'sed' || name === 'gsed') && sedInPlace(cmdWords)
            && nonOptionOperands(args).some((word) => namesFile(word, posix))) {
            return true;
        }
        if (name === 'perl' && args.some((word) => /^(?:-[A-Za-z]*i|--in-place)/.test(word))
            && nonOptionOperands(args).some((word) => namesFile(word, posix))) {
            return true;
        }
        if (name === 'ruby' && rubyInPlace(args)
            && nonOptionOperands(args).some((word) => namesFile(word, posix))) {
            return true;
        }
        if ((name === 'awk' || name === 'gawk' || name === 'mawk' || name === 'nawk') && awkInPlace(args)
            && nonOptionOperands(args).some((word) => namesFile(word, posix))) {
            return true;
        }
        const program = interpreterCode(cmdWords);
        if (program?.code) {
            const code = program.code.replaceAll('\\', '/');
            if (/\.aimhooman\.json\b/i.test(code)) {
                const isAwk = ['awk', 'gawk', 'mawk', 'nawk'].includes(name);
                if (isAwk ? />/.test(code) : CODE_POLICY_WRITE.test(code)) return true;
            }
        }
    }
    return /\bof=(?:\S*[/\\])?\.aimhooman\.json/i.test(text);
}

// Commands staged or committed inside a nested Windows shell (powershell -Command,
// cmd /c) launched from a POSIX tool: parseGit omits plain adds there so benign
// `powershell -Command "git add README.md"` is not stamped targetUncertain.
function windowsPayloadCommands(text, posix, cwd, depth = 0) {
    if (depth >= 8) return [];
    const found = substitutionBodies(text, posix).flatMap((body) => windowsPayloadCommands(body, posix, cwd, depth + 1));
    let unitCwd = cwd;
    const startsIn = directoryScopes(cwd);
    for (const unit of lineUnits(text, posix)) {
        if (posix) unitCwd = startsIn(unit, unitCwd);
        const words = unitWords(unit.text, posix);
        const cmdWords = unwrapPolicyCommand(words, posix);
        if (!cmdWords.length) continue;
        const name = commandBaseName(cmdWords[0], posix);
        const args = cmdWords.slice(1);
        if (name === 'cd' && unitCwd) {
            unitCwd = stepUnitCwd(unitCwd, args, posix);
            continue;
        }
        const nested = nestedShellPayload(cmdWords);
        if (nested !== null) {
            found.push(...windowsPayloadCommands(nested, true, unitCwd, depth + 1));
            continue;
        }
        const winPayload = windowsShellPayload(name, args);
        if (winPayload !== null) {
            const ran = parseGit(winPayload, unitCwd, { posix: false });
            for (const candidate of ran.commands) {
                if (candidate.verb === 'add' || candidate.verb === 'commit') {
                    found.push({ ...candidate, posix: false });
                }
            }
            found.push(...windowsPayloadCommands(winPayload, false, unitCwd, depth + 1));
        }
    }
    return found;
}

// find -exec git add {} \; and git add inside a substitution leave no add to read:
// the paths come from find or from the substitution.
const GIT_GLOBALS = String.raw`(?:\s+(?:-[Cc]\s+\S+|--?[\w-]+(?:=\S*)?)){0,8}`;
const FIND_ADD = new RegExp(String.raw`-(?:exec|execdir|ok|okdir)\s+(?:\S*[/\\])?git(?:\.exe)?${GIT_GLOBALS}\s+add\b`, 'i');
const SUBSTITUTED_ADD = new RegExp(String.raw`(?:\$\(|<\(|>\(|\x60)\s*(?:\S*[/\\])?git(?:\.exe)?${GIT_GLOBALS}\s+add\b`, 'i');

function hiddenAdd(text) {
    if (!/-(?:exec|ok)|\$\(|<\(|>\(|`/i.test(text)) return null;
    const hit = FIND_ADD.exec(text) ?? SUBSTITUTED_ADD.exec(text);
    if (!hit) return null;
    const rest = text.slice(hit.index + hit[0].length).split(/[;&|\n]/, 1)[0];
    return { force: /(?:^|\s)(?:-[A-Za-z]*f[A-Za-z]*|--f(?:o(?:r(?:c(?:e)?)?)?)?)(?:[\s=]|$)/.test(rest) };
}

// The reason an agent may not run this line, or null. posix is false for the
// PowerShell and cmd tools, where a backslash separates directories.
export function policyChangeReason(parsed, command, { posix = true } = {}) {
    const text = String(command ?? '');
    const startCwd = parsed.initialCwd || (() => {
        try { return process.cwd(); } catch { return ''; }
    })();
    const initialCwd = startCwd || parsed.commands[0]?.cwd || '';
    const winCommands = /\b(?:powershell|pwsh|cmd)(?:\.exe)?\b/i.test(text)
        ? windowsPayloadCommands(text, posix, initialCwd)
        : [];
    const adds = [
        ...parsed.commands.filter((candidate) => candidate.verb === 'add'),
        ...winCommands.filter((candidate) => candidate.verb === 'add'),
    ];
    const commits = [
        ...parsed.commands.filter((candidate) => candidate.verb === 'commit'),
        ...winCommands.filter((candidate) => candidate.verb === 'commit'),
    ];
    const hidden = hiddenAdd(text);
    // The opaque flag of a PowerShell or cmd line is set for every line of the tool.
    const mayCommit = commits.length > 0 || Boolean(parsed.commit)
        || (posix && Boolean(parsed.opaqueCommitHiding) && /\bgit\b/i.test(text));
    if (!adds.length && !mayCommit && !hidden) return null;

    resolved.clear();
    // One look at each directory and each repository: a line can hold hundreds of adds.
    const repos = new Map();
    const places = new Map();
    const repoAt = (cwd) => {
        if (!places.has(cwd)) {
            let found = null;
            try {
                const repo = openRepo(cwd);
                if (!repos.has(repo.root)) repos.set(repo.root, repo);
                found = repos.get(repo.root);
            } catch { /* not a repository */ }
            places.set(cwd, found);
        }
        return places.get(cwd);
    };
    let here = null;
    try { here = repoAt(process.cwd()); } catch { /* a working directory that is gone */ }
    const states = new Map();
    const stateOf = (repo, fallbackCwd) => {
        if (!states.has(repo.root)) {
            const writes = writesPolicy(text, posix, { root: repo.root, cwd: initialCwd || fallbackCwd || repo.root });
            states.set(repo.root, writes ? 'written' : policyState(repo));
        }
        return states.get(repo.root);
    };

    if (mayCommit) {
        for (const repo of new Set([here, ...commits.map((candidate) => repoAt(candidate.cwd))])) {
            if (repo && stagedPolicy(repo) && !reviewedMigration(repo)) return POLICY_CHANGE_REASON;
        }
    }
    const forced = Boolean(hidden?.force)
        || adds.some((candidate) => readAdd(argumentsOf(candidate, [], candidate.posix ?? posix)).force);
    for (const candidate of [...adds, ...commits]) {
        const repo = repoAt(candidate.cwd);
        if (!repo) continue;
        const candidatePosix = candidate.posix ?? posix;
        const need = candidate.verb === 'add'
            ? addNeed(candidate, repo.root, candidatePosix)
            : commitNeed(candidate, repo.root, candidatePosix);
        if (need && takes(stateOf(repo, candidate.cwd), need)) return POLICY_CHANGE_REASON;
        if (candidate.verb === 'commit' && commitIsOpaque(candidate, candidatePosix)
            && takes(stateOf(repo, candidate.cwd), { force: forced })) {
            return POLICY_CHANGE_REASON;
        }
    }
    if (hidden) {
        for (const repo of new Set([here, ...adds.map((candidate) => repoAt(candidate.cwd))])) {
            if (repo && takes(stateOf(repo, repo.root), { force: hidden.force })) return POLICY_CHANGE_REASON;
        }
    }
    return null;
}
