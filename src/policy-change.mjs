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
import { lstatSync } from 'node:fs';
import { homedir } from 'node:os';
import { basename, dirname, join, resolve, sep } from 'node:path';
import { canonicalPath } from './git-path.mjs';
import { gitBuf, openRepo } from './gitx.mjs';
import { resolveStagedPolicy } from './scan-target.mjs';
import {
    codePieces,
    commandWords,
    directoryScopes,
    gitSubcommandAt,
    gitWrites,
    inspectCommitOptions,
    interpreterCode,
    lastNameCanBe,
    lineUnits,
    nestedShellPayload,
    normalizeShellLine,
    redirectTargets,
    sedInPlace,
    sedWriteTargets,
    shellWords,
    substitutionBodies,
    unescapeNonPosix,
    valuesWrittenIn,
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
function parseSpec(word, literalPathspecs = false) {
    if (literalPathspecs || !word.startsWith(':')) return { text: word, ...(literalPathspecs ? { literal: true } : {}) };
    const long = /^:\(([^)]*)\)([^]*)$/.exec(word);
    if (long) {
        const magic = long[1].split(',');
        if (!magic.every((name) => KNOWN_MAGIC.has(name))) return { unknown: true };
        return {
            text: long[2],
            top: magic.includes('top'),
            literal: magic.includes('literal'),
            glob: magic.includes('glob'),
            icase: magic.includes('icase'),
            exclude: magic.includes('exclude'),
        };
    }
    const [, flags, text] = /^:([!^/]*):?([^]*)$/.exec(word);
    return { text, top: flags.includes('/'), exclude: /[!^]/.test(flags) };
}

// Whether an exclusion pathspec lexically excludes .aimhooman.json at repo root.
// Never resolves symlinks, never collapses missing/symlink parents across ..,
// rejects a trailing slash on the regular file, and respects case unless :(icase).
function lexicalExclusionReaches(spec, cwd, root, posix) {
    if (spec.unknown || (!spec.literal && /[*?[\\$`{]/.test(spec.text))) return false;
    const raw = posix ? spec.text : spec.text.replaceAll('\\', '/');
    if (raw.startsWith('~') || raw.startsWith('/')) return false;
    if (!raw) return Boolean(spec.top);
    const top = resolve(root);
    const base = resolve(spec.top ? root : cwd);
    let stack;
    if (base === top) {
        stack = [];
    } else if (base.startsWith(top + sep)) {
        stack = base.slice(top.length + 1).split(sep);
        let check = top;
        for (const seg of stack) {
            check = join(check, seg);
            try {
                if (!lstatSync(check).isDirectory()) return false;
            } catch {
                return false;
            }
        }
    } else {
        const physTop = physical(top);
        const physBase = physical(base);
        if (physBase === physTop) stack = [];
        else if (physBase.startsWith(physTop + sep)) stack = physBase.slice(physTop.length + 1).split(sep);
        else return false;
    }
    let hadSlashAfterSegment = false;
    for (const seg of raw.split('/')) {
        if (seg === '' || seg === '.') {
            if (stack.length > 0) hadSlashAfterSegment = true;
            continue;
        }
        hadSlashAfterSegment = false;
        if (seg === '..') {
            if (stack.length === 0) return false;
            try {
                if (!lstatSync(join(top, ...stack)).isDirectory()) return false;
            } catch {
                return false;
            }
            stack.pop();
            continue;
        }
        stack.push(seg);
    }
    if (stack.length === 0) return true;
    if (stack.length > 1) return false;
    const name = stack[0];
    const matches = spec.icase ? name.toLowerCase() === POLICY_FILE : name === POLICY_FILE;
    return matches && !hadSlashAfterSegment;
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
    const expand = text.search(posix ? /[$`{]/ : /[${]/);
    if (text.includes('$') || (posix && text.includes('`'))) return true;
    const at = glob < 0 ? expand : expand < 0 ? glob : Math.min(glob, expand);
    if (at < 0) {
        const { file, holds } = reach(text, base, root);
        return file || holds;
    }
    const directory = text.slice(0, text.lastIndexOf('/', at - 1) + 1);
    if (at === expand && (!directory || text.slice(expand).includes('..'))) return true;
    const tail = text.slice(at);
    if (/(?:^|\/)\.\.(?:$|\/)/.test(tail)) {
        const after = tail.replace(/^.*(?:^|\/)\.\.(?:\/|$)/, '');
        if (!after) return true;
        const afterGlob = spec.literal ? -1 : after.search(posix ? /[*?[\\]/ : /[*?[]/);
        const afterExpand = after.search(/[$`{]/);
        const afterAt = afterGlob < 0 ? afterExpand : afterExpand < 0 ? afterGlob : Math.min(afterGlob, afterExpand);
        if (afterAt < 0) {
            const clean = after
                .replace(/(?:^|\/)\.(?=\/|$)/g, '')
                .replace(/\/+/g, '/')
                .replace(/^\/+|\/+$/g, '')
                .toLowerCase();
            return clean === '' || clean === POLICY_FILE || clean.endsWith(`/${POLICY_FILE}`);
        }
        const afterDir = after.slice(0, after.lastIndexOf('/', afterAt - 1) + 1);
        if (!afterDir) return POLICY_FILE.startsWith(after.slice(0, afterAt).toLowerCase());
        return true;
    }
    const first = text.slice(directory.length, at).toLowerCase();
    const where = physical(resolve(base, directory || '.')).toLowerCase();
    const top = physical(root).toLowerCase();
    if (where === top) return POLICY_FILE.startsWith(first);
    // A pattern over a directory above the repository can reach down to the file.
    return (top + sep).startsWith(where.endsWith(sep) ? where : where + sep);
}

function pathspecsReach(words, cwd, root, posix, { literalPathspecs = false } = {}) {
    const specs = words.map((word) => parseSpec(word, literalPathspecs));
    const exclusions = specs.filter((spec) => spec.exclude);
    const inclusions = specs.filter((spec) => !spec.exclude);
    // An exclusion that lexically names the file keeps every inclusion from taking it.
    if (exclusions.some((spec) => lexicalExclusionReaches(spec, cwd, root, posix))) return false;
    // Git treats an exclude-only pathspec list as matching the entire repository minus the exclusions.
    if (inclusions.length === 0) return exclusions.length > 0;
    return inclusions.some((spec) => specReaches(spec, cwd, root, posix));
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
    ['ignore-missing', ''], ['sparse', ''], ['chmod', 'chmod'], ['pathspec-from-file', 'fromFile'],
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
            if ((effect === 'fromFile' || effect === 'value' || effect === 'chmod') && !word.includes('=')) at += 1;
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
    return posix ? args : dropRedirects(args).map((word) => unescapeNonPosix(word, false));
}

// What an add would reach, or null when it cannot reach the file.
function addNeed(candidate, root, posix) {
    const add = readAdd(argumentsOf(candidate, ['-A'], posix));
    if (add.dryRun) return null;
    const specOptions = { literalPathspecs: Boolean(candidate.literalPathspecs) };
    const reaches = add.fromFile
        || (add.paths.length ? pathspecsReach(add.paths, candidate.cwd, root, posix, specOptions) : add.all || add.update || add.patch);
    return reaches
        ? { trackedOnly: Boolean((add.update || add.patch) && !add.all), force: Boolean(add.force), chmod: Boolean(add.chmod) }
        : null;
}

// What a commit takes: what is staged, unless it names its paths, and of the tracked changes
// those paths, or the whole tree for -a and -p.
function commitTakes(candidate, root, posix) {
    const anything = { index: true, need: { trackedOnly: true } };
    if (!candidate.args) return anything;
    const args = argumentsOf(candidate, [], posix);
    // A substitution or an expansion outside quotes is cut at its blanks here, and can stand for any word, -a too.
    if (args.some((word) => /\$(?:\((?![^]*\))|\{(?![^]*\}))/.test(word) || (posix && word.split('`').length % 2 === 0))) return anything;
    const { optionIndex, dryRun, paths } = inspectCommitOptions(args, { posix });
    if (dryRun) return { index: false, need: null };
    const specOptions = { literalPathspecs: Boolean(candidate.literalPathspecs) };
    const reaches = paths.length ? pathspecsReach(paths, candidate.cwd, root, posix, specOptions) : optionIndex;
    return {
        // A path the shell still expands can turn out to be none.
        index: optionIndex || paths.every((path) => (posix ? /[$`]/ : /\$/).test(path)),
        need: reaches ? { trackedOnly: true } : null,
    };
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
    'mv', 'rm', 'rmdir', 'shred', 'unlink', 'touch', 'truncate', 'tee', 'tee-object', 'ed', 'ex',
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

function namesPolicyFile(word, posix) {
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
        && nonOptionOperands(args).some((url) => namesPolicyFile(url, posix))) {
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

const CODE_POLICY_WRITE = /(?:write|open\s*\([^)]*['"`][wa+x]|\bopen\b[^;\n]*['"`][>wa+]|unlink|remove|rm(?:sync)?|rename|replace|truncate|copyfile|(?:cp|link|symlink)(?:sync)?\s*\(|shutil\.(?:copy(?:2|file)?|move)|dump|append|createwritestream|outputfile|file\.(?:write|delete|unlink|rename|open|new)|os\.(?:remove|unlink|rename|replace|link|symlink)|path\([^)]*\)\.(?:write|unlink|rename|replace))/i;

function patchTargets(args, posix, ctx) {
    const valueOpts = new Set([
        '-B', '--prefix', '-d', '--directory', '-D', '--ifdef', '-F', '--fuzz',
        '-g', '--get', '-i', '--input', '-o', '--output', '-p', '--strip',
        '-r', '--reject-file', '-V', '--version-control', '-Y', '--basename-prefix',
        '-z', '--suffix', '--quoting-style',
    ]);
    const shortValChars = 'BdDFgioprVYz';
    const positionals = [];
    let dryRun = false;
    let hasOutputFlag = false;
    let dirPrefix = '';
    let afterDoubleDash = false;
    for (let i = 0; i < args.length; i += 1) {
        const word = args[i];
        if (afterDoubleDash) {
            positionals.push(word);
            continue;
        }
        if (word === '--') {
            afterDoubleDash = true;
            continue;
        }
        if (word === '--dry-run' || word === '--check' || word === '-C') {
            dryRun = true;
            continue;
        }
        if (word === '-o' || word === '--output' || word.startsWith('--output=')) {
            hasOutputFlag = true;
        }
        if (word === '-d' || word === '--directory') {
            dirPrefix = args[i + 1] ?? '';
            if (typeof args[i + 1] === 'string') i += 1;
            continue;
        }
        if (word.startsWith('--directory=')) {
            dirPrefix = word.slice('--directory='.length);
            continue;
        }
        if (word.startsWith('--')) {
            const name = word.split('=', 1)[0];
            if (!word.includes('=') && valueOpts.has(name) && typeof args[i + 1] === 'string') i += 1;
            continue;
        }
        if (word.startsWith('-') && word.length > 1) {
            const chars = word.slice(1);
            for (let j = 0; j < chars.length; j += 1) {
                const ch = chars[j];
                if (ch === 'C') dryRun = true;
                if (ch === 'o') hasOutputFlag = true;
                if (shortValChars.includes(ch)) {
                    if (ch === 'd') {
                        dirPrefix = j < chars.length - 1 ? chars.slice(j + 1) : (args[i + 1] ?? '');
                    }
                    if (j === chars.length - 1 && typeof args[i + 1] === 'string') i += 1;
                    break;
                }
            }
            continue;
        }
        positionals.push(word);
    }
    if (dryRun || hasOutputFlag) return [];
    if (!positionals.length) {
        return !dirPrefix || isPolicyDir(dirPrefix, posix, ctx) ? [POLICY_FILE] : [];
    }
    const target = dirPrefix ? join(dirPrefix, positionals[0]) : positionals[0];
    return [target];
}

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
        && [...psSources, ...operands.slice(0, -1)].some((src) => namesPolicyFile(src, posix))) {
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

// How code names the policy file: as a path, or in a string of several words, which is text
// or a line the code gives a shell and is read as that line. A path with a blank in it starts
// with a directory. A name outside every string of its line is taken as a path. A string
// between three quotes runs over lines, and the quotes inside it are text.
function policyNamesIn(code) {
    const names = (text) => /\.aimhooman\.json\b/i.test(text.replaceAll('\\', '/'));
    let asPath = false;
    const texts = [];
    for (const [string, text] of codePieces(code)) {
        const body = text.trim();
        if (!names(body)) continue;
        if (string && /\s/.test(body) && !/^\S*[/\\]/.test(body)) texts.push(body);
        else asPath = true;
    }
    return { asPath, texts };
}

// A redirect or a writer whose operand is the file; a message or a read that
// only names it does not write it. A glob that matches the file is the file. So is a word the
// line does not show, in a text that spells the file's name and has its values written out:
// set -- .aimhooman.json; echo x > "$1".
function writesPolicy(text, posix, ctx = {}, depth = 0) {
    let unitCwd = ctx.cwd ?? ctx.root ?? null;
    const spelled = ctx.spelled ?? (ctx.shown !== false && /aimhooman\.json/i.test(text));
    if (ctx.spelled === undefined) ctx = { ...ctx, spelled };
    const namesFile = (word) => namesPolicyFile(word, posix)
        || (posix && (spelled || !/[$`]/.test(String(word ?? ''))) && lastNameCanBe(word, POLICY_FILE));
    if (depth < 8) {
        for (const body of substitutionBodies(text, posix)) {
            if (writesPolicy(body, posix, ctx, depth + 1)) return true;
        }
    }
    const startsIn = directoryScopes(unitCwd);
    for (const unit of lineUnits(text, posix)) {
        if (posix) unitCwd = startsIn(unit, unitCwd);
        const unitCtx = unitCwd !== ctx.cwd ? { ...ctx, cwd: unitCwd } : ctx;
        if (redirectTargets(unit.text, { escape: posix }).some((target) => namesFile(target, posix))) {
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
            const nested = nestedShellPayload(cmdWords, posix);
            if (nested !== null && writesPolicy(nested, true, unitCtx, depth + 1)) return true;
            const winPayload = windowsShellPayload(name, args, posix);
            if (winPayload !== null && writesPolicy(winPayload, false, unitCtx, depth + 1)) return true;
        }
        if (name === 'dd' && args.some((word) => /^of=/i.test(word) && namesFile(word.slice(3), posix))) return true;
        if ((name === 'sed' || name === 'gsed') && sedWriteTargets(cmdWords).some((target) => namesFile(target, posix))) return true;
        const gitAt = name === 'git' ? gitSubcommandAt(args) : args.length;
        const gitVerbName = gitAt < args.length ? unescapeNonPosix(args[gitAt], posix) : null;
        const gitVerbArgs = gitAt < args.length ? args.slice(gitAt + 1) : [];
        if (gitVerbName && gitWrites(gitVerbName, gitVerbArgs, posix).some((target) => namesFile(target, posix))) return true;
        if (outputFlagTargets(name, args, posix, unitCtx).some((target) => namesFile(target, posix))) return true;
        if (name === 'patch' && patchTargets(args, posix, unitCtx).some((target) => namesFile(target, posix))) return true;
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
                if (['awk', 'gawk', 'mawk', 'nawk'].includes(name)) {
                    if (/>/.test(code)) return true;
                    continue;
                }
                const named = policyNamesIn(program.code);
                if (named.asPath && CODE_POLICY_WRITE.test(code)) return true;
                if (depth < 8 && named.texts.some((line) => writesPolicy(line, true, unitCtx, depth + 1))) return true;
            }
        }
    }
    return false;
}

function trackedInIndex(repo) {
    try {
        return gitBuf(['ls-files', '-z', '--', POLICY_FILE], repo.root).length > 0;
    } catch {
        return true;
    }
}

function resolveLongOption(table, rawName) {
    if (!rawName) return '';
    if (table.has(rawName)) return table.get(rawName);
    const hits = [...table.keys()].filter((option) => option.startsWith(rawName));
    return hits.length === 1 ? table.get(hits[0]) : '';
}

function optionTable(entries, plain = []) {
    return new Map([
        ...plain.map((name) => [name, '']),
        ...entries,
    ]);
}

const RM_OPTIONS = optionTable([
    ['dry-run', 'dryRun'], ['no-dry-run', 'noDryRun'], ['pathspec-from-file', 'fromFile'],
], [
    'cached', 'force', 'ignore-unmatch', 'no-cached', 'no-force', 'no-ignore-unmatch',
    'no-pathspec-file-nul', 'no-pathspec-from-file', 'no-quiet', 'no-sparse',
    'pathspec-file-nul', 'quiet', 'sparse',
]);

const MV_OPTIONS = optionTable([
    ['dry-run', 'dryRun'], ['no-dry-run', 'noDryRun'],
], [
    'force', 'no-force', 'no-sparse', 'no-verbose', 'sparse', 'verbose',
]);

const UPDATE_INDEX_OPTIONS = optionTable([
    ['stdin', 'stdin'], ['index-info', 'indexInfo'], ['again', 'again'],
    ['cacheinfo', 'cacheinfo'], ['chmod', 'value'], ['index-version', 'value'],
], [
    'add', 'assume-unchanged', 'clear-resolve-undo', 'force-remove', 'force-untracked-cache',
    'force-write-index', 'fsmonitor', 'fsmonitor-valid', 'ignore-missing',
    'ignore-skip-worktree-entries', 'ignore-submodules', 'info-only', 'no-add',
    'no-assume-unchanged', 'no-force-remove', 'no-force-untracked-cache', 'no-force-write-index',
    'no-fsmonitor', 'no-fsmonitor-valid', 'no-ignore-missing', 'no-ignore-skip-worktree-entries',
    'no-ignore-submodules', 'no-index-version', 'no-info-only', 'no-remove', 'no-replace',
    'no-show-index-version', 'no-skip-worktree', 'no-split-index', 'no-test-untracked-cache',
    'no-unmerged', 'no-untracked-cache', 'no-verbose', 'really-refresh', 'refresh', 'remove',
    'replace', 'show-index-version', 'skip-worktree', 'split-index', 'test-untracked-cache',
    'unmerged', 'unresolve', 'untracked-cache', 'verbose',
]);

const APPLY_OPTIONS = optionTable([
    ['cached', 'cached'], ['no-cached', 'noCached'],
    ['index', 'index'], ['no-index', 'noIndex'],
    ['3way', 'threeWay'], ['no-3way', 'noThreeWay'],
    ['intent-to-add', 'intentToAdd'], ['no-intent-to-add', 'noIntentToAdd'],
    ['check', 'check'], ['no-check', 'noCheck'],
    ['include', 'include'], ['exclude', 'exclude'],
    ['whitespace', 'value'], ['directory', 'value'], ['build-fake-ancestor', 'value'],
], [
    'add', 'allow-empty', 'allow-overlap', 'apply', 'ignore-space-change', 'ignore-whitespace',
    'inaccurate-eof', 'no-add', 'no-allow-empty', 'no-allow-overlap', 'no-apply',
    'no-build-fake-ancestor', 'no-directory', 'no-ignore-space-change', 'no-ignore-whitespace',
    'no-inaccurate-eof', 'no-numstat', 'no-quiet', 'no-recount', 'no-reject',
    'no-reverse', 'no-stat', 'no-summary', 'no-unidiff-zero', 'no-unsafe-paths', 'no-verbose',
    'no-whitespace', 'numstat', 'ours', 'quiet', 'recount', 'reject', 'reverse', 'stat',
    'summary', 'theirs', 'unidiff-zero', 'union', 'unsafe-paths', 'verbose',
]);

const CHECKOUT_OPTIONS = optionTable([
    ['pathspec-from-file', 'fromFile'], ['orphan', 'branchValue'],
    ['patch', 'patch'], ['no-patch', 'noPatch'],
    ['conflict', 'value'], ['unified', 'value'], ['inter-hunk-context', 'value'],
], [
    'auto-advance', 'detach', 'force', 'guess', 'ignore-other-worktrees',
    'ignore-skip-worktree-bits', 'merge', 'no-auto-advance', 'no-conflict', 'no-detach',
    'no-force', 'no-guess', 'no-ignore-other-worktrees', 'no-ignore-skip-worktree-bits',
    'no-merge', 'no-orphan', 'no-overlay', 'no-overwrite-ignore',
    'no-pathspec-file-nul', 'no-pathspec-from-file', 'no-progress', 'no-quiet',
    'no-recurse-submodules', 'no-track', 'ours', 'overlay', 'overwrite-ignore',
    'pathspec-file-nul', 'progress', 'quiet', 'recurse-submodules', 'theirs', 'track',
]);

const RESTORE_OPTIONS = optionTable([
    ['staged', 'staged'], ['source', 'source'], ['pathspec-from-file', 'fromFile'],
    ['patch', 'patch'], ['no-patch', 'noPatch'],
    ['conflict', 'value'], ['unified', 'value'], ['inter-hunk-context', 'value'],
], [
    'ignore-skip-worktree-bits', 'ignore-unmerged', 'merge', 'no-conflict',
    'no-ignore-skip-worktree-bits', 'no-ignore-unmerged', 'no-merge', 'no-overlay',
    'no-pathspec-file-nul', 'no-pathspec-from-file', 'no-progress', 'no-quiet',
    'no-recurse-submodules', 'no-source', 'no-staged', 'no-worktree', 'ours', 'overlay',
    'pathspec-file-nul', 'progress', 'quiet', 'recurse-submodules', 'theirs', 'worktree',
]);

const RESET_OPTIONS = optionTable([
    ['pathspec-from-file', 'fromFile'],
    ['patch', 'patch'], ['no-patch', 'noPatch'],
    ['soft', 'mode'], ['mixed', 'mode'], ['hard', 'mode'], ['merge', 'mode'], ['keep', 'mode'],
    ['unified', 'value'], ['inter-hunk-context', 'value'],
], [
    'auto-advance', 'intent-to-add', 'no-auto-advance', 'no-intent-to-add',
    'no-pathspec-file-nul', 'no-pathspec-from-file', 'no-quiet', 'no-recurse-submodules',
    'no-refresh', 'pathspec-file-nul', 'quiet', 'recurse-submodules', 'refresh',
]);

const READ_TREE_OPTIONS = optionTable([
    ['dry-run', 'dryRun'], ['no-dry-run', 'noDryRun'],
    ['index-output', 'indexOutput'], ['prefix', 'value'], ['exclude-per-directory', 'value'],
], [
    'aggressive', 'debug-unpack', 'empty', 'i', 'm', 'no-recurse-submodules', 'no-sparse-checkout',
    'quiet', 'recurse-submodules', 'reset', 'trivial', 'u', 'v',
]);

function rmModifiesPolicy(candidate, repo, posix, stateOf) {
    const args = argumentsOf(candidate, [], posix);
    const paths = [];
    let dryRun = false;
    let fromFile = false;
    let literal = false;
    for (let i = 0; i < args.length; i += 1) {
        const word = args[i];
        if (literal || word === '-' || !word.startsWith('-')) {
            paths.push(word);
        } else if (word === '--') {
            literal = true;
        } else if (word.startsWith('--')) {
            const effect = resolveLongOption(RM_OPTIONS, word.slice(2).split('=', 1)[0]);
            if (effect === 'dryRun') dryRun = true;
            else if (effect === 'noDryRun') dryRun = false;
            else if (effect === 'fromFile') {
                fromFile = true;
                if (!word.includes('=') && typeof args[i + 1] === 'string') i += 1;
            }
        } else if (word.slice(1).includes('n')) {
            dryRun = true;
        }
    }
    if (dryRun) return false;
    const specOptions = { literalPathspecs: Boolean(candidate.literalPathspecs) };
    if (!fromFile && (!paths.length || !pathspecsReach(paths, candidate.cwd, repo.root, posix, specOptions))) return false;
    return trackedInIndex(repo) || stateOf(repo, candidate.cwd) === 'written';
}

function mvModifiesPolicy(candidate, repo, posix, stateOf) {
    const args = argumentsOf(candidate, [], posix);
    const operands = [];
    let dryRun = false;
    let literal = false;
    for (const word of args) {
        if (literal || word === '-' || !word.startsWith('-')) {
            operands.push(word);
        } else if (word === '--') {
            literal = true;
        } else if (word.startsWith('--')) {
            const effect = resolveLongOption(MV_OPTIONS, word.slice(2).split('=', 1)[0]);
            if (effect === 'dryRun') dryRun = true;
            else if (effect === 'noDryRun') dryRun = false;
        } else if (word.slice(1).includes('n')) {
            dryRun = true;
        }
    }
    if (dryRun || operands.length < 2) return false;
    const srcs = operands.slice(0, -1);
    const dst = operands.at(-1);
    // git mv accepts literal paths rather than pathspec magic.
    const dstSpec = { text: dst, literal: true };
    const dstReachesFile = reach(posix ? dst : dst.replaceAll('\\', '/'), candidate.cwd, repo.root).file
        || (/[$`*?[\]{}]/.test(dst) && specReaches(dstSpec, candidate.cwd, repo.root, posix))
        || (isPolicyDir(dst, posix, { root: repo.root, cwd: candidate.cwd })
            && srcs.some((src) => namesPolicyFile(src, posix) || /[$`*?[\]{}]/.test(src)));
    if (dstReachesFile) return true;
    return pathspecsReach(srcs, candidate.cwd, repo.root, posix, { literalPathspecs: true })
        && (trackedInIndex(repo) || stateOf(repo, candidate.cwd) === 'written');
}

function updateIndexModifiesPolicy(candidate, repo, posix, stateOf) {
    const args = argumentsOf(candidate, [], posix);
    const paths = [];
    let again = false;
    let literal = false;
    for (let i = 0; i < args.length; i += 1) {
        const word = args[i];
        if (literal || word === '-' || !word.startsWith('-')) {
            paths.push(word);
        } else if (word === '--') {
            literal = true;
        } else if (word.startsWith('--')) {
            const eq = word.indexOf('=');
            const effect = resolveLongOption(UPDATE_INDEX_OPTIONS, eq < 0 ? word.slice(2) : word.slice(2, eq));
            if (effect === 'stdin' || effect === 'indexInfo') {
                return true;
            }
            if (effect === 'again') {
                again = true;
            } else if (effect === 'cacheinfo') {
                const spec = eq >= 0 ? word.slice(eq + 1) : (args[++i] ?? '');
                let target = '';
                if (spec.includes(',')) {
                    target = spec.split(',').slice(2).join(',');
                } else {
                    i += 1;
                    target = args[++i] ?? '';
                }
                const normTarget = posix ? target : target.replaceAll('\\', '/');
                if (!normTarget || /[$`]/.test(normTarget) || reach(normTarget, repo.root, repo.root).file) return true;
            } else if (effect === 'value' && eq < 0 && typeof args[i + 1] === 'string') {
                i += 1;
            }
        } else if (word.slice(1).includes('g')) {
            again = true;
        }
    }
    if (again) {
        const state = stateOf(repo, candidate.cwd);
        if (state === 'tracked' || state === 'written') return true;
    }
    return paths.length > 0 && pathspecsReach(paths, candidate.cwd, repo.root, posix, { literalPathspecs: true });
}

function parseApplyFlags(args) {
    let cached = false;
    let index = false;
    let threeWay = false;
    let intentToAdd = false;
    let checkOnly = false;
    const filters = [];
    for (let i = 0; i < args.length; i += 1) {
        const word = args[i];
        if (word === '--') break;
        if (word === '-p' || word === '-C') {
            if (typeof args[i + 1] === 'string') i += 1;
            continue;
        }
        if (word.startsWith('--')) {
            const eq = word.indexOf('=');
            const val = eq < 0 ? null : word.slice(eq + 1);
            const effect = resolveLongOption(APPLY_OPTIONS, eq < 0 ? word.slice(2) : word.slice(2, eq));
            if (effect === 'cached') cached = true;
            else if (effect === 'noCached') cached = false;
            else if (effect === 'index') index = true;
            else if (effect === 'noIndex') index = false;
            else if (effect === 'threeWay') threeWay = true;
            else if (effect === 'noThreeWay') threeWay = false;
            else if (effect === 'intentToAdd') intentToAdd = true;
            else if (effect === 'noIntentToAdd') intentToAdd = false;
            else if (effect === 'check') checkOnly = true;
            else if (effect === 'noCheck') checkOnly = false;
            else if (effect === 'include') filters.push({ kind: 'include', pat: val ?? (args[++i] ?? '') });
            else if (effect === 'exclude') filters.push({ kind: 'exclude', pat: val ?? (args[++i] ?? '') });
            else if (effect === 'value' && val === null && typeof args[i + 1] === 'string') {
                i += 1;
            }
        } else if (word.startsWith('-') && word.length > 1) {
            for (const ch of word.slice(1)) {
                if (ch === 'p' || ch === 'C') break;
                if (ch === '3') threeWay = true;
                else if (ch === 'N') intentToAdd = true;
            }
        }
    }
    return { cached, index, threeWay, intentToAdd, checkOnly, filters };
}

function applyFiltersReachPolicy(filters, root, posix) {
    const applyIncludeSpec = (pat) => ({
        text: pat,
        top: true,
        literal: false,
        icase: false,
        exclude: false,
    });
    let hasInclude = false;
    // git apply evaluates --include and --exclude in command-line order; first match wins.
    for (const filter of filters) {
        if (filter.kind === 'include') {
            hasInclude = true;
            if (!root || specReaches(applyIncludeSpec(filter.pat), root, root, posix)) return true;
        } else if ((posix ? filter.pat : filter.pat.replaceAll('\\', '/')) === POLICY_FILE) {
            return false;
        }
    }
    return !hasInclude;
}

function applyModifiesPolicy(candidate, repo, posix) {
    const args = argumentsOf(candidate, [], posix);
    const { cached, index, intentToAdd, checkOnly, filters } = parseApplyFlags(args);
    if ((!cached && !index && !intentToAdd) || checkOnly) return false;
    return applyFiltersReachPolicy(filters, repo.root, posix);
}

function readTreeModifiesPolicy(candidate, posix) {
    const args = argumentsOf(candidate, [], posix);
    let dryRun = false;
    let separateIndex = false;
    for (let i = 0; i < args.length; i += 1) {
        const word = args[i];
        if (word === '--') break;
        if (word.startsWith('--')) {
            const eq = word.indexOf('=');
            const effect = resolveLongOption(READ_TREE_OPTIONS, eq < 0 ? word.slice(2) : word.slice(2, eq));
            if (effect === 'dryRun') dryRun = true;
            else if (effect === 'noDryRun') dryRun = false;
            else if (effect === 'indexOutput') {
                separateIndex = true;
                if (eq < 0 && typeof args[i + 1] === 'string') i += 1;
            } else if (effect === 'value' && eq < 0 && typeof args[i + 1] === 'string') {
                i += 1;
            }
        } else if (word.startsWith('-') && word.length > 1) {
            if (word.slice(1).includes('n')) dryRun = true;
        }
    }
    return !dryRun && !separateIndex;
}

function checkoutModifiesPolicy(candidate, repo, posix) {
    const args = argumentsOf(candidate, [], posix);
    const before = [];
    const after = [];
    let sawDashDash = false;
    let fromFile = false;
    let branchMode = false;
    let patch = false;
    for (let i = 0; i < args.length; i += 1) {
        const word = args[i];
        if (sawDashDash) {
            after.push(word);
            continue;
        }
        if (word === '--') {
            sawDashDash = true;
            continue;
        }
        if (word === '-') {
            before.push(word);
            continue;
        }
        if (word.startsWith('--')) {
            const effect = resolveLongOption(CHECKOUT_OPTIONS, word.slice(2).split('=', 1)[0]);
            if (effect === 'fromFile') {
                fromFile = true;
                if (!word.includes('=') && typeof args[i + 1] === 'string') i += 1;
            } else if (effect === 'branchValue') {
                branchMode = true;
                if (!word.includes('=') && typeof args[i + 1] === 'string') i += 1;
            } else if (effect === 'patch') {
                patch = true;
            } else if (effect === 'noPatch') {
                patch = false;
            } else if (effect === 'value' && !word.includes('=') && typeof args[i + 1] === 'string') {
                i += 1;
            }
            continue;
        }
        if (word.startsWith('-')) {
            if (word === '-b' || word === '-B') {
                branchMode = true;
                if (typeof args[i + 1] === 'string') i += 1;
            } else if (word === '-U' && typeof args[i + 1] === 'string') {
                i += 1;
            } else if (word.slice(1).includes('p')) {
                patch = true;
            }
            continue;
        }
        before.push(word);
    }
    const specOptions = { literalPathspecs: Boolean(candidate.literalPathspecs) };
    if (sawDashDash) {
        if (before.length === 0) return false;
        return fromFile || (patch && after.length === 0) || pathspecsReach(after, candidate.cwd, repo.root, posix, specOptions);
    }
    if (branchMode) return false;
    if (fromFile && before.length > 0) return true;
    if (patch && before.length === 1) return true;
    return before.length >= 2 && pathspecsReach(before.slice(1), candidate.cwd, repo.root, posix, specOptions);
}

function restoreModifiesPolicy(candidate, repo, posix) {
    const args = argumentsOf(candidate, [], posix);
    const paths = [];
    let staged = false;
    let hasSource = false;
    let fromFile = false;
    let patch = false;
    let literal = false;
    for (let i = 0; i < args.length; i += 1) {
        const word = args[i];
        if (literal || word === '-' || !word.startsWith('-')) {
            paths.push(word);
        } else if (word === '--') {
            literal = true;
        } else if (word.startsWith('--')) {
            const effect = resolveLongOption(RESTORE_OPTIONS, word.slice(2).split('=', 1)[0]);
            if (effect === 'staged') staged = true;
            else if (effect === 'source') {
                hasSource = true;
                if (!word.includes('=') && typeof args[i + 1] === 'string') i += 1;
            } else if (effect === 'fromFile') {
                fromFile = true;
                if (!word.includes('=') && typeof args[i + 1] === 'string') i += 1;
            } else if (effect === 'patch') {
                patch = true;
            } else if (effect === 'noPatch') {
                patch = false;
            } else if (effect === 'value' && !word.includes('=') && typeof args[i + 1] === 'string') {
                i += 1;
            }
        } else {
            const chars = word.slice(1);
            for (let j = 0; j < chars.length; j += 1) {
                const ch = chars[j];
                if (ch === 'S') staged = true;
                else if (ch === 'p') patch = true;
                else if (ch === 's') {
                    hasSource = true;
                    if (j === chars.length - 1 && typeof args[i + 1] === 'string') i += 1;
                    break;
                } else if (ch === 'U') {
                    if (j === chars.length - 1 && typeof args[i + 1] === 'string') i += 1;
                    break;
                }
            }
        }
    }
    if (!staged || !hasSource) return false;
    const specOptions = { literalPathspecs: Boolean(candidate.literalPathspecs) };
    return fromFile
        || (patch && paths.length === 0)
        || (paths.length > 0 && pathspecsReach(paths, candidate.cwd, repo.root, posix, specOptions));
}

function resetModifiesPolicy(candidate, repo, posix) {
    const args = argumentsOf(candidate, [], posix);
    const before = [];
    const after = [];
    let sawDashDash = false;
    let fromFile = false;
    let hasMode = false;
    let patch = false;
    for (let i = 0; i < args.length; i += 1) {
        const word = args[i];
        if (sawDashDash) {
            after.push(word);
            continue;
        }
        if (word === '--') {
            sawDashDash = true;
            continue;
        }
        if (word === '-') {
            before.push(word);
            continue;
        }
        if (word.startsWith('--')) {
            const effect = resolveLongOption(RESET_OPTIONS, word.slice(2).split('=', 1)[0]);
            if (effect === 'fromFile') {
                fromFile = true;
                if (!word.includes('=') && typeof args[i + 1] === 'string') i += 1;
            } else if (effect === 'mode') {
                hasMode = true;
            } else if (effect === 'patch') {
                patch = true;
            } else if (effect === 'noPatch') {
                patch = false;
            } else if (effect === 'value' && !word.includes('=') && typeof args[i + 1] === 'string') {
                i += 1;
            }
            continue;
        }
        if (word.startsWith('-')) {
            if (word === '-U' && typeof args[i + 1] === 'string') i += 1;
            else if (word.slice(1).includes('p')) patch = true;
            continue;
        }
        before.push(word);
    }
    const specOptions = { literalPathspecs: Boolean(candidate.literalPathspecs) };
    if (sawDashDash) {
        if (before.length === 0) return false;
        return fromFile || after.length === 0 || pathspecsReach(after, candidate.cwd, repo.root, posix, specOptions);
    }
    if (hasMode) return false;
    if (fromFile && before.length > 0) return true;
    if (patch && before.length === 1) return true;
    return before.length >= 2 && pathspecsReach(before.slice(1), candidate.cwd, repo.root, posix, specOptions);
}

const INDEX_VERBS = new Set(['add', 'rm', 'mv', 'update-index', 'read-tree', 'apply', 'checkout', 'restore', 'reset']);

// The reason an agent may not run this line, or null. posix is false for the PowerShell and cmd
// tools, where a backslash separates directories; scripts are the texts the line runs, parsed.
export function policyChangeReason(parsed, command, { posix = true, scripts = [] } = {}) {
    const text = String(command ?? '');
    const startCwd = parsed.initialCwd || (() => {
        try { return process.cwd(); } catch { return ''; }
    })();
    const initialCwd = startCwd || parsed.commands[0]?.cwd || '';
    const ran = [parsed, ...scripts.map((script) => script.parsed)]
        .flatMap((run) => [...run.commands, ...(run.nestedMutations ?? []), ...(run.started ?? [])]);
    const indexOps = ran.filter((candidate) => INDEX_VERBS.has(candidate.verb));
    const commits = ran.filter((candidate) => candidate.verb === 'commit');
    // Code that was not read may commit, and so may a Git command nothing names yet. The opaque
    // flag of a PowerShell or cmd line is set for every line of the tool.
    const mayCommit = (Boolean(parsed.commit) && !commits.length)
        || (posix && Boolean(parsed.opaqueCommitHiding) && !parsed.shapeOnly && /\bgit\b/i.test(text));
    if (!indexOps.length && !commits.length && !mayCommit) return null;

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
    // A name the text gives a value is read as that value too: F=.aimhooman.json and > "$F". What
    // a trim leaves of a value that holds the file's name can be the name: > "${F#x}". A word that
    // is still not shown then is asked about in that text, not in the text as it was written.
    const asWritten = (code, cwd) => {
        const written = valuesWrittenIn(code, (value) => (/\.aimhooman\.json/i.test(value) ? POLICY_FILE : value));
        return written && written !== code
            ? [{ text: code, posix: true, cwd, shown: false }, { text: written, posix: true, cwd }]
            : [{ text: code, posix: true, cwd }];
    };
    const writers = [
        ...(posix ? asWritten(text, initialCwd) : [{ text, posix, cwd: initialCwd }]),
        ...scripts.flatMap((script) => (
            script.posix === false
                ? [{ text: script.text, posix: false, cwd: script.cwd }]
                : asWritten(normalizeShellLine(script.text), script.cwd)
        )),
    ];
    const states = new Map();
    const stateOf = (repo, fallbackCwd) => {
        if (!states.has(repo.root)) {
            const written = writers.some((code) => (
                writesPolicy(code.text, code.posix, { root: repo.root, cwd: code.cwd || fallbackCwd || repo.root, shown: code.shown })
            ));
            states.set(repo.root, written ? 'written' : policyState(repo));
        }
        return states.get(repo.root);
    };

    const takesStaged = new Set(mayCommit ? [here] : []);
    for (const candidate of [...indexOps, ...commits]) {
        const repo = repoAt(candidate.cwd);
        if (!repo) continue;
        const dialect = candidate.posix ?? posix;
        if (candidate.verb === 'add') {
            const need = addNeed(candidate, repo.root, dialect);
            if (need && (takes(stateOf(repo, candidate.cwd), need) || (need.chmod && trackedInIndex(repo)))) {
                return POLICY_CHANGE_REASON;
            }
        } else if (candidate.verb === 'commit') {
            const { index, need } = commitTakes(candidate, repo.root, dialect);
            if (index) takesStaged.add(repo);
            if (need && takes(stateOf(repo, candidate.cwd), need)) return POLICY_CHANGE_REASON;
        } else if (candidate.verb === 'rm') {
            if (rmModifiesPolicy(candidate, repo, dialect, stateOf)) return POLICY_CHANGE_REASON;
        } else if (candidate.verb === 'mv') {
            if (mvModifiesPolicy(candidate, repo, dialect, stateOf)) return POLICY_CHANGE_REASON;
        } else if (candidate.verb === 'update-index') {
            if (updateIndexModifiesPolicy(candidate, repo, dialect, stateOf)) return POLICY_CHANGE_REASON;
        } else if (candidate.verb === 'read-tree') {
            if (readTreeModifiesPolicy(candidate, dialect)) return POLICY_CHANGE_REASON;
        } else if (candidate.verb === 'apply') {
            if (applyModifiesPolicy(candidate, repo, dialect)) return POLICY_CHANGE_REASON;
        } else if (candidate.verb === 'checkout') {
            if (checkoutModifiesPolicy(candidate, repo, dialect)) return POLICY_CHANGE_REASON;
        } else if (candidate.verb === 'restore') {
            if (restoreModifiesPolicy(candidate, repo, dialect)) return POLICY_CHANGE_REASON;
        } else if (candidate.verb === 'reset') {
            if (resetModifiesPolicy(candidate, repo, dialect)) return POLICY_CHANGE_REASON;
        }
    }
    for (const repo of takesStaged) {
        if (repo && stagedPolicy(repo) && !reviewedMigration(repo)) return POLICY_CHANGE_REASON;
    }
    return null;
}
