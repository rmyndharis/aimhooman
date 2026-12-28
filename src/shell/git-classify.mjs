import { pathCommandReachable } from '../githooks.mjs';
import { gitShips } from '../gitx.mjs';
import {
    COMMAND_SUBSTITUTION,
    inOrder,
    isAssignment,
    quoteShellWord,
    shellExecutable,
    shellPathHasExpansion,
    shellWords,
    unescapeNonPosix,
    unique,
    withoutWrittenOut,
} from './lex.mjs';

// The guard's own notes among the commands of a line: a script it is to read, an
// aimhooman command, a write into its state. They are not Git, and a line that
// holds only these has no Git command in it.
export const NOTE_VERBS = new Set(['aimhooman', 'aimhooman-state', 'aimhooman-hooks', 'script']);

export function hasGitCandidate(commands) {
    return commands.some((candidate) => !NOTE_VERBS.has(candidate.verb));
}

// What a nested parse hands back to the line around it: Git that skips or
// repoints the hooks, a command Git runs from a setting, aimhooman commands that
// loosen the policy, and scripts, which are read. Git run with its hooks is no
// reason to refuse.
export function runsBeyondTheLine(candidate) {
    return skipsGitHooks(candidate)
        || Boolean(candidate.runsConfigCommand)
        || Boolean(candidate.configRisk)
        || NOTE_VERBS.has(candidate.verb);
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

export function raisesPolicyTransitionRisk(verb, args = []) {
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

export function gitCommandMayBypassRefGuard(verb, args = [], posix = true) {
    if (verb !== 'push') return false;
    // Git takes any unique prefix: --rece, --e.
    return args.some((rawArg) => {
        const name = unescapeNonPosix(rawArg, posix).split('=', 1)[0];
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

export function gitIndexMutationRisk(verb, args = [], posix = true) {
    if (GIT_INDEX_MUTATION_COMMANDS.has(verb)) return true;
    const cleanArgs = posix ? args : args.map((arg) => unescapeNonPosix(arg, false));
    if (verb === 'apply') {
        return cleanArgs.some((arg) => {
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
        return cleanArgs.some((arg) => arg === '--staged' || arg === '-S'
            || (/^-[^-]/.test(arg) && arg.slice(1).includes('S')));
    }
    if (verb === 'stash') {
        const subcommand = cleanArgs.find((arg) => !arg.startsWith('-')) || 'push';
        return !['list', 'show'].includes(subcommand);
    }
    if (verb === 'submodule') {
        return cleanArgs.find((arg) => !arg.startsWith('-')) === 'add';
    }
    return false;
}

const GIT_CONFIG_MUTATING_SUBCOMMANDS = new Set(['set', 'unset', 'rename-section', 'remove-section', 'edit']);
export const GIT_CONFIG_READONLY_SUBCOMMANDS = new Set(['list', 'get']);
export const GIT_CONFIG_SUBCOMMANDS = new Set([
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

export function parseGitConfigArgs(rawArgs, posix = true) {
    const args = posix ? rawArgs : rawArgs.map((arg) => unescapeNonPosix(arg, false));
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

export function extractGitConfigArgs(tokens) {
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

export function gitConfigMayMutate(args, posix = true) {
    const parsed = parseGitConfigArgs(args, posix);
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
export const GIT_GLOBAL_VALUE_OPTIONS = new Set(['--namespace', '--shallow-file', '--attr-source', '--super-prefix']);
export const GIT_GLOBAL_OPTIONS = new Set([
    ...GIT_GLOBAL_VALUE_OPTIONS,
    '-p', '--paginate', '-P', '--no-pager', '--bare', '--no-replace-objects', '--no-lazy-fetch',
    '--no-optional-locks', '--no-advice', '--literal-pathspecs', '--no-literal-pathspecs', '--glob-pathspecs',
    '--noglob-pathspecs', '--icase-pathspecs', '--exec-path', '--html-path', '--man-path',
    '--info-path', '--list-cmds', '-v', '--version', '-h', '--help',
]);

const KNOWN_GIT_VERBS = new Set([
    ...GIT_SYNONYMS.keys(), ...SAFE_NON_COMMIT_GIT, ...GIT_REF_MUTATION_COMMANDS, ...GIT_POLICY_TRANSITION_COMMANDS,
]);

export function isGitExecutable(value) {
    const executable = String(value || '').replace(/\\/g, '/').split('/').at(-1).toLowerCase();
    return executable === 'git' || executable === 'git.exe';
}

export function canResolveGitAlias(value) {
    return /^(?:git|git\.exe)$/i.test(String(value || ''));
}

// Git's dashed programs (libexec/git-core/git-commit) run the same command as
// `git commit`, so they are read in that form.
export function dashedGitInvocation(tokens) {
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
    if (!extensionsOnPath.found.has(name)) {
        const hit = pathCommandReachable(`git-${name}`, path);
        extensionsOnPath.found.set(name, hit);
    }
    return extensionsOnPath.found.get(name);
}

// A word the shell still expands can become an option. An unquoted $X or a
// backtick splits into words wherever it stands, and the quotes are gone by
// now; a brace expansion yields one only where it starts the word or follows
// a dash ({--no-verify,}). @{u}, HEAD@{1} and {x} in a message cannot. A glob
// becomes the names of matching files, and --no-ver*, -* or * can match one
// named --no-verify; after --name= it only matches more of the same option.
export function mayExpandToOption(word, posix = true) {
    return (posix ? /[$`]/ : /\$/).test(word) || globOrBraceMayBeOption(word);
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
export const REWRITTEN_NAME = /\$\{(?:!([A-Za-z_]\w*)|\([^)]*\)([A-Za-z_]\w*)|([A-Za-z_]\w*)(?:\[[^\]]*\])?(?![}\w]|:?[-=+?]))/g;

export function hookSkipOptions(verb, args, ctxOrOptions = null, options = null) {
    if (!['push', 'merge', 'pull'].includes(verb)) return { noVerify: false, uncertain: false, expanded: false, guessed: false };
    const isCtx = Boolean(ctxOrOptions && typeof ctxOrOptions === 'object' && ('writtenOut' in ctxOrOptions || 'memo' in ctxOrOptions));
    const ctx = isCtx ? ctxOrOptions : null;
    const { posix = true } = options ?? (isCtx ? {} : (ctxOrOptions ?? {}));
    let noVerify = false;
    let uncertain = false;
    let expanded = false;
    for (let i = 0; i < args.length; i += 1) {
        const raw = args[i];
        const arg = posix ? raw : unescapeNonPosix(raw, false);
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
        uncertain ||= /[$`].*--/.test(raw)
            || globOrBraceMayBeOption(arg)
            || (arg.startsWith('-') && /[$`]/.test(withoutWrittenOut(arg.split('=', 1)[0], false, ctx?.writtenOut)));
        expanded ||= /[$`]/.test(raw);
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
export function commandWordExpands(word, posix = true) {
    if (/^[A-Za-z_][A-Za-z0-9_]*\[[^\]$`]*\]\+?=/.test(word)) return false;
    const slash = word.lastIndexOf('/');
    if (slash >= 0 && !/[$`*?[\]{}()=\\]/.test(word.slice(slash + 1))) return false;
    const dynamicPattern = posix ? /^=|[$`*?]/.test(word) : /^=|[$*?]/.test(word);
    return dynamicPattern || inOrder(word, [/\[/, /\]/]) || inOrder(word, [/\{/, /,|\.\./, /\}/]);
}

export function skipsGitHooks(candidate) {
    return candidate.noVerify || candidate.bypassHooks || candidate.hooksPathOverride;
}

// Subcommands that make or move commits and refs, or skip the hooks.
export const EXPANDED_GIT_VERBS = new Set([
    'am', 'cherry-pick', 'commit', 'merge', 'notes', 'pull', 'push', 'rebase', 'replace',
    'reset', 'revert', 'symbolic-ref', 'update-ref',
]);

// The commands among those a line's words would run, if read as Git, that change
// the hooks, the guard's state or its policy, or skip the hooks. They are refused
// wherever they appear, whatever program the words turn out to start.
export function guardTamperNotes(ran, withAdmin = false) {
    return ran.commands.filter((candidate) => (
        candidate.verb === 'aimhooman-hooks' || candidate.verb === 'aimhooman-state'
        || (withAdmin && candidate.verb === 'aimhooman')
        || (skipsGitHooks(candidate) && candidate.verb !== 'unknown' && !candidate.dynamic)
    ));
}

// A key the shell still has to expand ($'...', $VAR, {a..b}, or a PowerShell
// backtick escape) can turn into any key once the command runs, including the
// ones below, so it is treated as one of them.
export function dynamicConfigKey(value) {
    const key = String(value).split('=', 1)[0];
    return shellPathHasExpansion(key) || key.includes('`');
}

export function hookAffectingConfig(value) {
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
export function hooksPathOverrideConfig(value) {
    const key = String(value).split('=', 1)[0];
    return dynamicConfigKey(value)
        || runsUnseenCommand(key)
        || /^(?:core\.hookspath|include\.path|includeif\..+\.path)$/i.test(key);
}

export function unseenConfigKey(value) {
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

export function aliasAffectingConfig(value) {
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

export function inspectCommitOptions(args, { posix = true } = {}) {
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
        const raw = args[i];
        const arg = posix ? raw : unescapeNonPosix(raw, false);
        if (arg === '--') {
            return {
                noVerify,
                futureIndex: futureIndex || i + 1 < args.length,
                optionIndex,
                dryRun,
                paths: [...paths, ...(posix ? args.slice(i + 1) : args.slice(i + 1).map((word) => unescapeNonPosix(word, false)))],
                editorRisk: editorOverride ?? !messageSource,
                uncertain,
                substituted,
            };
        }
        // An option word the shell still expands (--{no-verify,}, --$X) can
        // become --no-verify as well.
        if (arg.startsWith('-') && mayExpandToOption(arg, posix)) {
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
        uncertain ||= mayExpandToOption(arg, posix);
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
function optionValues(rawArgs, [short, long, shortest, attachedOnly = false], posix = true) {
    const args = posix ? rawArgs : rawArgs.map((arg) => unescapeNonPosix(arg, false));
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
export function gitWrites(verb, rawArgs, posix = true) {
    const args = posix ? rawArgs : rawArgs.map((arg) => unescapeNonPosix(arg, false));
    const paths = [['', '--output', 8], GIT_WRITE_OPTIONS[verb]].flatMap((option) => (option ? optionValues(args, option, true) : []));
    const operands = args.filter((arg) => !arg.startsWith('-'));
    if (verb === 'merge-file') paths.push(...operands);
    if (verb === 'bundle' && operands[0] === 'create') paths.push(...operands.slice(1, 2));
    // Outside a work tree, so also inside .git, a patch changes what lies below this directory.
    if (verb === 'apply') paths.push('.');
    if (verb === 'restore') {
        let hasSource = false;
        let staged = false;
        let worktree = false;
        let afterDashDash = false;
        const targets = [];
        for (let i = 0; i < args.length; i += 1) {
            const arg = args[i];
            if (afterDashDash) {
                targets.push(arg);
                continue;
            }
            if (arg === '--') {
                afterDashDash = true;
                continue;
            }
            if (arg === '-s' || arg === '--source') {
                hasSource = true;
                i += 1;
            } else if (arg.startsWith('--source=')) {
                hasSource = true;
            } else if (arg === '-S' || arg === '--staged') {
                staged = true;
            } else if (arg === '-W' || arg === '--worktree') {
                worktree = true;
            } else if (arg.startsWith('--')) {
                const name = arg.split('=', 1)[0];
                if (name.length >= 4 && '--source'.startsWith(name)) {
                    hasSource = true;
                    if (!arg.includes('=')) i += 1;
                } else if (name.length >= 4 && '--staged'.startsWith(name)) {
                    staged = true;
                } else if (name.length >= 4 && '--worktree'.startsWith(name)) {
                    worktree = true;
                } else if (!arg.includes('=') && ['--conflict', '--unified', '--inter-hunk-context', '--pathspec-from-file'].includes(name)) {
                    i += 1;
                }
            } else if (arg.startsWith('-') && arg.length > 1) {
                const chars = arg.slice(1);
                for (let j = 0; j < chars.length; j += 1) {
                    const ch = chars[j];
                    if (ch === 'S') staged = true;
                    else if (ch === 'W') worktree = true;
                    else if (ch === 's') {
                        hasSource = true;
                        if (j === chars.length - 1) i += 1;
                        break;
                    } else if (ch === 'U') {
                        if (j === chars.length - 1) i += 1;
                        break;
                    }
                }
            } else {
                targets.push(arg);
            }
        }
        if (hasSource && (!staged || worktree)) paths.push(...targets);
    }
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
export function gitRunPayload(verb, rawArgs, posix = true) {
    const args = posix ? rawArgs : rawArgs.map((arg) => unescapeNonPosix(arg, false));
    const runs = URL_VERBS.has(verb)
        ? args.filter((arg) => arg.startsWith('ext::')).flatMap(extCommands)
        : [];
    for (const spec of GIT_RUN_OPTIONS[verb] ?? []) {
        for (const value of optionValues(args, spec, true)) runs.push(value);
    }
    if (verb === 'clone') {
        for (const value of optionValues(args, ['c', '--config', 3], true).flatMap(configCommands)) runs.push(value);
    }
    if (verb === 'config') {
        const positionals = parseGitConfigArgs(args, true).positionals;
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

export function commandConfigKey(key) {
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
export function extCommands(text) {
    const at = String(text).indexOf('ext::');
    return at < 0 ? [] : [String(text).slice(at + 'ext::'.length)];
}

// The commands a key=value setting hands Git to run.
export function configCommands(setting) {
    const text = String(setting);
    const at = text.indexOf('=');
    const value = at >= 0 && commandConfigKey(text.slice(0, at)) ? [helperCommand(text.slice(at + 1))] : [];
    return [...value, ...extCommands(text)];
}

// Variables whose value Git runs as a command, and config passed through the
// environment. <unset> and <declared> stand for values the line never shows.
export const COMMAND_ENVIRONMENT = new Set([
    'EDITOR', 'GIT_ASKPASS', 'GIT_EDITOR', 'GIT_EXTERNAL_DIFF', 'GIT_PAGER', 'GIT_PROXY_COMMAND',
    'GIT_SEQUENCE_EDITOR', 'GIT_SSH', 'GIT_SSH_COMMAND', 'PAGER', 'SSH_ASKPASS', 'VISUAL',
]);

export function environmentCommands(assignments) {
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

export function updatePersistentEnvironment(words, risks, ifsCopy, posix = true, outAssignments = null) {
    if (!words.length) return true;
    const record = (assignments) => {
        if (outAssignments) outAssignments.push(...assignments);
        for (const name of assignmentRiskNames(assignments, ifsCopy)) risks.add(name);
    };
    if (words.every(isAssignment)) {
        record(words);
        return true;
    }
    if (['declare', 'export', 'local', 'readonly', 'typeset'].includes(words[0])) {
        const declarations = words.slice(1).flatMap((word) => {
            if (isAssignment(word)) return [word];
            if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(word)) return [`${word}=<declared>`];
            return [];
        });
        record(declarations);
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
    if (!posix) {
        const clean = words.map((word) => unescapeNonPosix(word, false));
        const head = clean[0] ?? '';
        const lowerHead = head.toLowerCase();
        // PowerShell: $env:NAME = VALUE or $env:NAME=VALUE
        const psEnv = /^\$env:([A-Za-z_][A-Za-z0-9_]*)(?:=(.*))?$/i.exec(head);
        if (psEnv) {
            const val = psEnv[2] !== undefined
                ? psEnv[2]
                : (clean[1] === '=' ? clean.slice(2).join(' ') : '<declared>');
            record([`${psEnv[1]}=${val}`]);
            return true;
        }
        // PowerShell: Set-Item / si / New-Item / ni Env:NAME VALUE
        if (['set-item', 'si', 'new-item', 'ni'].includes(lowerHead)) {
            let envName = null;
            let envVal = null;
            for (let i = 1; i < clean.length; i += 1) {
                const token = clean[i];
                const envTarget = /^(?:env:|env:\\)([A-Za-z_][A-Za-z0-9_]*)$/i.exec(token);
                if (envTarget) {
                    envName = envTarget[1];
                } else if (/^-(?:p|pa|pat|path|li|lit|literalpath):(?:env:|env:\\)([A-Za-z_][A-Za-z0-9_]*)$/i.test(token)) {
                    envName = token.slice(token.indexOf(':') + 1).replace(/^env:\\?/i, '');
                } else if (/^-(?:v|va|val|valu|value):(.*)$/i.test(token)) {
                    envVal = token.slice(token.indexOf(':') + 1);
                } else if (/^-(?:v|va|val|valu|value)$/i.test(token) && clean[i + 1] !== undefined) {
                    envVal = clean[++i];
                } else if (envName && envVal === null && !token.startsWith('-')) {
                    envVal = token;
                }
            }
            if (envName) {
                record([`${envName}=${envVal ?? '<declared>'}`]);
                return true;
            }
        }
        // cmd: set [/a|/p] NAME=VALUE, or fish: set -x / -gx / --export NAME VALUE
        if (lowerHead === 'set' && clean.length >= 2) {
            let idx = 1;
            let fishExport = false;
            while (idx < clean.length && /^[-/]/.test(clean[idx])) {
                const flag = clean[idx].toLowerCase();
                if (flag === '/a' || flag === '/p') {
                    idx += 1;
                    continue;
                }
                if (flag === '--export' || (flag.startsWith('-') && !flag.startsWith('--') && flag.includes('x'))) {
                    fishExport = true;
                }
                idx += 1;
            }
            const rest = clean.slice(idx);
            if (rest.length && isAssignment(rest[0])) {
                const eq = rest[0].indexOf('=');
                const val = [rest[0].slice(eq + 1), ...rest.slice(1)].join(' ');
                record([`${rest[0].slice(0, eq)}=${val}`]);
                return true;
            }
            if (fishExport && rest.length >= 1 && /^[A-Za-z_][A-Za-z0-9_]*$/.test(rest[0])) {
                record([`${rest[0]}=${rest.slice(1).join(' ') || '<declared>'}`]);
                return true;
            }
        }
        // cmd: setx NAME VALUE
        if (lowerHead === 'setx' && clean.length >= 2) {
            const positionals = [];
            for (let i = 1; i < clean.length; i += 1) {
                const tok = clean[i];
                if (/^\/[sup]$/i.test(tok)) { i += 1; continue; }
                if (/^\/[mfk]$/i.test(tok)) continue;
                positionals.push(tok);
            }
            if (positionals.length >= 1 && /^[A-Za-z_][A-Za-z0-9_]*$/.test(positionals[0])) {
                record([`${positionals[0]}=${positionals[1] ?? '<declared>'}`]);
                return true;
            }
        }
    }
    return false;
}

// An assignment that can inject arbitrary Git config can set core.hooksPath, so
// it can remove every managed hook. Named at the key level so both the
// assignment list and the already-computed risk names can ask the same question.
export function gitConfigEnvName(key) {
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
export function inEnvironment(candidate, names) {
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
export function takesHooksAway(assignment) {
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

export function hasCrossTargetEnvironmentRisk(names, executable) {
    return names.some((name) => (
        CROSS_TARGET_ASSIGNMENTS.has(name)
        || name.startsWith('DYLD_')
        || (name === 'PATH' && canResolveGitAlias(executable))
    ));
}

// ifsCopy tells whether a name holds a copy of IFS and nothing else.
export function assignmentRiskNames(assignments, ifsCopy = () => false) {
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
