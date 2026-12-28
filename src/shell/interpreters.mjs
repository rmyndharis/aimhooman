import { posix as posixPath, resolve } from 'node:path';
import {
    READ_ONLY_SHELL_COMMANDS,
    SHELL_CONTROL_WORDS,
    createLexMemo,
    inputRedirectTargets,
    isAssignment,
    isBraceGroupToken,
    isNoclobber,
    namesAimhooman,
    quoteShellWord,
    quoting,
    redirectTargets,
    resolveShellPath,
    shellExecutable,
    shellPathHasExpansion,
    shellPathIsAmbiguous,
    shellUnits,
    shellWords,
    stripShellComments,
    substitutesInQuotes,
    takeHereStrings,
    unescapeNonPosix,
    unique,
    withoutRedirections,
} from './lex.mjs';
import {
    COMMAND_ENVIRONMENT,
    GIT_GLOBAL_OPTIONS,
    GIT_GLOBAL_VALUE_OPTIONS,
    assignmentRiskNames,
    commandConfigKey,
    extCommands,
    gitConfigMayMutate,
    gitReadOnlyRefCommand,
    gitRunPayload,
    hookAffectingConfig,
    isGitExecutable,
    unseenConfigKey,
} from './git-classify.mjs';

export const WRAPPED_SHELLS = new Set(['ash', 'bash', 'dash', 'ksh', 'mksh', 'sh', 'zsh']);
export const WINDOWS_SHELLS = new Set(['cmd', 'powershell', 'pwsh']);

// Programs that print, search or describe text: a git among their words is
// data, as in echo git push --no-verify or grep -r 'git commit' src.
export const NON_EXECUTING_COMMANDS = new Set([
    ...READ_ONLY_SHELL_COMMANDS,
    'ack', 'ag', 'apropos', 'cat', 'cmp', 'column', 'cut', 'diff', 'egrep', 'fgrep', 'fold',
    'grep', 'head', 'help', 'info', 'jq', 'less', 'man', 'more', 'nl', 'rg', 'sort', 'tail',
    'tee', 'tr', 'type', 'uniq', 'wc', 'whatis', 'whereis', 'which', 'yq',
]);

// Programs that run their command on another machine or in a container, a
// repository this guard does not answer for.
export const REMOTE_COMMAND_DRIVERS = new Set([
    'colima', 'docker', 'kubectl', 'lima', 'limactl', 'mosh', 'multipass', 'nerdctl', 'podman',
    'ssh', 'vagrant',
]);

// Programs that change nothing in the files they name, so they change the
// guard's state only through a redirect.
export const FILE_READERS = new Set([
    ...READ_ONLY_SHELL_COMMANDS,
    'cd', 'popd', 'pushd',
    'ack', 'ag', 'cat', 'cmp', 'diff', 'du', 'egrep', 'fgrep', 'file', 'grep', 'head',
    'hexdump', 'jq', 'less', 'ls', 'md5', 'md5sum', 'more', 'od', 'rg', 'sha1sum',
    'sha256sum', 'shasum', 'stat', 'tail', 'tree', 'wc',
]);

// Programs whose arguments are data, never a path they write: the readers that
// change nothing in the files they name, the programs that act on another
// machine or a container, gh, and a few that print, signal or open what they are
// given. Git is not here: its words can be an option that skips a hook.
export const DATA_ARGUMENT_PROGRAMS = new Set([
    ...FILE_READERS,
    ...REMOTE_COMMAND_DRIVERS,
    'basename', 'date', 'dirname', 'gh', 'hostname', 'id', 'kill', 'killall', 'open', 'pgrep',
    'pkill', 'printenv', 'readlink', 'realpath', 'seq', 'sleep', 'type', 'uname', 'uptime',
    'which', 'whereis', 'whoami',
]);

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

// These wrappers can evaluate command text, change cwd, or enter another
// filesystem namespace before Git starts. Their target cannot be authenticated
// from the caller's repository, even when a literal `git commit` is visible.
const UNCERTAIN_TARGET_INDIRECT_EXECUTORS = new Set([
    'busybox', 'bwrap', 'call', 'chroot', 'cmd', 'find', 'firejail',
    'gdb', 'iex', 'invoke-expression', 'nsenter', 'parallel', 'powershell',
    'pwsh', 'runuser', 'script', 'start', 'start-process', 'su', 'sudo',
    'systemd-run', 'unshare', 'watch', 'wsl', 'xargs',
]);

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

// Programs whose -e/-c/-r argument is a pattern or script text, NOT executed
// code. Used to keep the generic eval-flag fallback from false-positiving on
// commands like `grep -e "system git commit"`.
const NON_EXECUTING_EVAL_PROGRAMS = new Set([
    'grep', 'egrep', 'fgrep', 'rg', 'sed', 'ack', 'git', 'find', 'cat', 'echo', 'printf',
]);

// Code that can start a process: a system, exec, spawn or popen call, alone or as the end of
// a longer name (shell_exec, proc_open, posix_spawn), Python's subprocess, Node's child_process,
// Perl's qx and pipe open, awk's getline, PHP's passthru, a Command that is called or asked for
// one of its own (Deno's Command(...), Rust's Command::new), the Process of Swift and others,
// Ruby's Open3, Elixir's System.cmd, AppleScript's do shell script and the do script of its
// Terminal, and the backtick and %x of Ruby and Perl.
// print('git push') starts nothing, and neither does the word Command in a text.
export const CODE_RUNS_COMMANDS = /(?<![A-Za-z0-9])(?:child_process|exec\w*|getline|open|passthru|popen|qx|spawn\w*|subprocess|system\d?)\b|\bCommand(?:::|\()|\b(?:Deno\.run|Open3|Process\w*|System\.cmd|os:cmd|do (?:shell )?script|doShellScript|doScript)\b|`|%x/;

// Programs that run a script as node does, and take it from their input where none is named.
const SCRIPT_RUNNERS = new Set(['babel-node', 'ts-node', 'tsx']);

// The word before a whole shell line: su -c, npx --call, nix-shell --run, yarn exec.
export const SHELL_LINE_OPTION = /^(?:-\w*c|--call|--cmd|--command|--run|exec)$/;

// Programs whose code is shell commands outright, such as a make recipe.
export const SHELL_CODE_PROGRAMS = new Set(['gmake', 'make']);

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

// Whether that operand is the input: none, or -.
export const INPUT_NAME = /^(?:-|\/dev\/(?:stdin|fd\/0)|\/proc\/self\/fd\/0)$/;

// The two that run a file in this shell. The guard opens it, as it does a script fed to a shell.
export const SOURCES_A_FILE = new Set(['source', '.']);

export const STDIN_RELAYS = new Set(['awk', 'cat', 'grep', 'head', 'sed', 'tail', 'tee', 'tr']);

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
export const PIPE_SINKS_THAT_ONLY_STORE = new Set([...SAFE_PIPE_EXECUTABLES, 'read', 'tee']);

// SAFE_BUILD_PIPE_EXECUTABLES are build, test, lint and language-toolchain
// commands permitted as a benign pipe SOURCE.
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
// hooks.
const GIT_READONLY_PIPE_SUBCOMMANDS = new Set([
    'annotate', 'blame', 'branch', 'cat-file', 'check-attr', 'check-ignore',
    'check-mailmap', 'check-ref-format', 'cherry', 'config', 'count-objects',
    'describe', 'diff', 'diff-files', 'diff-index', 'diff-tree', 'for-each-ref',
    'fsck', 'grep', 'help', 'log', 'ls-files', 'ls-remote', 'ls-tree', 'merge-base',
    'name-rev', 'notes', 'reflog', 'remote', 'rev-list', 'rev-parse', 'shortlog',
    'show', 'show-branch', 'show-ref', 'stash', 'status', 'var',
    'verify-commit', 'verify-pack', 'verify-tag', 'version', 'whatchanged',
]);

const PIPE_INTO_READ_LOOP = new Set(['while', 'until', 'for', 'if', 'case', 'select', 'read', '!']);
const PLAIN_PAGERS = new Set(['', ':', 'cat', 'less', 'more', 'true']);

// Programs xargs can run on the words it is fed with nothing to fear: they read,
// print or measure the names they get and write no file.
const XARGS_DATA_PROGRAMS = new Set([
    'basename', 'cat', 'dirname', 'echo', 'egrep', 'fgrep', 'grep', 'head', 'ls', 'readlink',
    'realpath', 'rg', 'stat', 'tail', 'wc',
]);

// xargs options that take the next word as their value.
const XARGS_VALUE_OPTIONS = new Set([
    '-a', '-d', '-E', '-I', '-J', '-L', '-n', '-P', '-R', '-S', '-s', '--arg-file', '--delimiter',
    '--max-args', '--max-chars', '--max-lines', '--max-procs', '--process-slot-var',
]);

const POWERSHELL_BOOL_FLAGS = new Set([
    'noprofile', 'nop', 'nologo', 'nol', 'noninteractive', 'noni', 'noexit', 'noe',
    'sta', 'mta', 'login', 'l', 'interactive', 'i', 'version', 'v', 'help', 'h', '?',
]);
const POWERSHELL_BOOL_FULL = [
    'noprofile', 'nologo', 'noninteractive', 'noexit', 'login', 'interactive',
];
const POWERSHELL_VALUE_FLAGS = new Set([
    'executionpolicy', 'ep', 'windowstyle', 'w', 'inputformat', 'if', 'outputformat', 'of',
    'workingdirectory', 'wd', 'configurationname', 'settingsfile', 'custompipename',
]);
const POWERSHELL_VALUE_FULL = [
    'executionpolicy', 'windowstyle', 'inputformat', 'outputformat',
    'workingdirectory', 'configurationname', 'settingsfile', 'custompipename',
];

function isPowerShellBoolFlag(flag) {
    if (POWERSHELL_BOOL_FLAGS.has(flag)) return true;
    return flag.length >= 4 && POWERSHELL_BOOL_FULL.filter((full) => full.startsWith(flag)).length === 1;
}

function isPowerShellValueFlag(flag) {
    if (POWERSHELL_VALUE_FLAGS.has(flag)) return true;
    return flag.length >= 3 && POWERSHELL_VALUE_FULL.filter((full) => full.startsWith(flag)).length === 1;
}

function joinShellWords(words) {
    return words.map((word) => (/\s/.test(word) ? `"${word}"` : word)).join(' ');
}

function parsePowerShellArgs(args, posix = true) {
    for (let at = 0; at < args.length; at += 1) {
        const raw = args[at];
        const arg = unescapeNonPosix(raw, posix);
        const cmdMatch = /^[-/](?:c|co|com|comm|comma|comman|command)(?::(.*))?$/i.exec(arg);
        if (cmdMatch) {
            if (cmdMatch[1] !== undefined) {
                const payload = [cmdMatch[1], ...args.slice(at + 1).map((word) => (/\s/.test(word) ? `"${word}"` : word))]
                    .filter(Boolean).join(' ');
                if (!payload || payload === '-') return { kind: 'stdin' };
                return { kind: 'command', payload };
            }
            if (at + 1 >= args.length) return { kind: 'stdin' };
            if (at + 2 === args.length) {
                const single = args[at + 1];
                return unescapeNonPosix(single, posix) === '-' ? { kind: 'stdin' } : { kind: 'command', payload: single };
            }
            return { kind: 'command', payload: joinShellWords(args.slice(at + 1)) };
        }
        const encMatch = POWERSHELL_ENCODED_FLAG.exec(arg);
        if (encMatch) {
            const b64 = encMatch[1] !== undefined ? encMatch[1] : unescapeNonPosix(args[at + 1] ?? '', posix);
            const decoded = decodePowerShellEncodedCommand(b64);
            return decoded !== null ? { kind: 'encoded', payload: decoded } : { kind: 'undecodable' };
        }
        const fileMatch = /^[-/](?:f|fi|fil|file)(?::(.*))?$/i.exec(arg);
        if (fileMatch) {
            const target = fileMatch[1] !== undefined ? fileMatch[1] : unescapeNonPosix(args[at + 1] ?? '', posix);
            if (!target || target === '-') return { kind: 'stdin' };
            return { kind: 'file', file: target };
        }
        if (/^[-/]/.test(arg) && arg !== '-') {
            const colon = arg.indexOf(':');
            const flag = (colon >= 0 ? arg.slice(1, colon) : arg.slice(1)).toLowerCase();
            if (/^(?:v|ve|ver|vers|versi|versio|version|h|he|hel|help|\?)$/.test(flag)) {
                return { kind: 'info' };
            }
            if (isPowerShellBoolFlag(flag)) continue;
            if (isPowerShellValueFlag(flag)) {
                if (colon < 0) at += 1;
                continue;
            }
            return { kind: 'unknown' };
        }
        if (arg === '-') return { kind: 'stdin' };
        const payload = at + 1 === args.length ? raw : joinShellWords(args.slice(at));
        return { kind: 'command', payload };
    }
    return { kind: 'stdin' };
}

function isSedLongFlag(name, full, minLength) {
    return name.length >= minLength && full.startsWith(name);
}

export function collectSedScripts(tokens, bsdSeparateDashI) {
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

export function sedWriteTargets(tokens) {
    return inspectSedInvocation(tokens).targets;
}

export function sedInPlace(tokens) {
    return inspectSedInvocation(tokens).sawInPlace;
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

export function nestedShellPayload(rawTokens, posix = true) {
    if (!rawTokens.length) return null;
    const tokens = posix ? rawTokens : rawTokens.map((word) => unescapeNonPosix(word, false));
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

export function nestedShellStartupTargetUncertain(rawTokens, posix = true) {
    const tokens = posix ? rawTokens : rawTokens.map((word) => unescapeNonPosix(word, false));
    const executable = shellExecutable(tokens[0]);
    if (['csh', 'elvish', 'fish', 'nu', 'tcsh'].includes(executable)) return true;
    return scanPosixShellOptions(tokens).startupUncertain;
}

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

// The code an interpreter runs from its command line, with the words after it,
// or null. Without guess, only that of an interpreter the tables know.
export function interpreterCode(rawWords, guess = true, posix = true) {
    const words = posix ? rawWords : rawWords.map((word) => unescapeNonPosix(word, false));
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

export function interpretedCommitInvocation(words, initialCwd) {
    const found = interpreterCode(words);
    if (!found) return null;
    return literalCommitDetails(found.code, initialCwd)
        || interpretedArgumentCommitInvocation(found.code, found.rest, initialCwd);
}

function interpretedArgumentCommitInvocation(code, args, initialCwd) {
    if (!/\b(?:argv|child_process|exec|popen|spawn|subprocess|system)\b/.test(code)) return null;
    return literalCommitDetails(args.join(' '), initialCwd);
}

export function literalCommitDetails(value, initialCwd) {
    const fragments = String(value || '')
        .split(/[\s'"`,;()[\]{}]+/)
        .filter(Boolean);
    return indirectCommitDetails(['literal', ...fragments], initialCwd, true);
}

export function indirectCommitDetails(words, initialCwd, allowImplicitGit = false) {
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

export function possibleGitCommit(words) {
    const fragments = words.flatMap((word) => word.split(/\s+/).filter(Boolean));
    const git = fragments.findIndex((word) => isGitExecutable(word.replace(/^\(+/, '')));
    return git >= 0 && fragments.slice(git + 1).includes('commit');
}

export function indirectCommitInvocation(words, initialCwd, posix = true) {
    if (!words.length) return false;
    const executable = shellExecutable(unescapeNonPosix(words[0], posix));
    const dynamicExecutable = /[$`]/.test(unescapeNonPosix(words[0], posix));
    if (!dynamicExecutable && !INDIRECT_EXECUTORS.has(executable)) return null;
    const targetUncertain = UNCERTAIN_TARGET_INDIRECT_EXECUTORS.has(executable)
        || dynamicExecutable;
    const winPayload = WINDOWS_SHELLS.has(executable) ? windowsShellPayload(executable, words.slice(1), posix) : null;
    const details = indirectCommitDetails(words, initialCwd, targetUncertain)
        || literalCommitDetails(words.slice(1).join(' '), initialCwd)
        || (winPayload ? literalCommitDetails(winPayload, initialCwd) : null);
    if (details && targetUncertain) details.targetUncertain = true;
    return details;
}

// The command that a runner such as npx, uv run or caffeinate starts, where a shell or an
// interpreter is that command: npx node -, uv run python -. brew install node runs none.
export function runnersCommand(program, args) {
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
export function runsItsInput(tokens, posix = true) {
    const program = shellExecutable(unescapeNonPosix(tokens[0] ?? '', posix));
    if (['iex', 'invoke-expression', 'icm', 'invoke-command'].includes(program)) return true;
    const words = tokens.slice(1);
    if (!posix && program === 'source' && words.length === 0) return true;
    if (program === 'cmd') {
        const clean = words.map((word) => unescapeNonPosix(word, posix));
        if (clean.some((word) => word === '/?')) return false;
        const idx = clean.findIndex((word) => /^\/([ck])(?:$|[^/])/i.test(word));
        if (idx < 0) return true;
        const flag = clean[idx];
        const letter = flag[1].toLowerCase();
        const attached = flag.slice(2).trim();
        if (letter === 'k' && !attached && idx === clean.length - 1) return true;
        return false;
    }
    if (program === 'powershell' || program === 'pwsh') {
        return parsePowerShellArgs(words, posix).kind === 'stdin';
    }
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
    if (/^(?:csh|elvish|fish|nu|tcsh)$/.test(program)) return bare && !words.some((word) => /^-\w*c|^--?command/i.test(word));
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
export function commandEscapes(text) {
    return text
        .replace(/^[^\S\n]*~?![^\S\n]*/gm, '')
        .replace(/\be?syscmd\(`?([^()]*?)'?\)/g, ' $1 ');
}

export function isCodeReader(program) {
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

function readsInput(operand) {
    return operand === undefined || INPUT_NAME.test(operand);
}

// A shell or interpreter started with no code on its command line and no script
// file reads the code from its input: sh, bash -s, python3 -, node -.
export function readsStdinAsCode(tokens) {
    if (['xargs', 'parallel'].includes(shellExecutable(tokens[0]))) return !takesInputAsData(tokens);
    if (!isCodeReader(shellExecutable(tokens[0]))) return false;
    // node --check x.js names a script, though --check might take a value.
    const script = scriptOperand(tokens);
    return script !== null && readsInput(script.operand ?? script.skipped);
}

// Whether xargs or parallel is told to take its words from a file: -a, --arg-file, ::::.
export function readsWordsFromFile(tokens) {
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
export function takesInputAsData(tokens) {
    const program = shellExecutable(tokens[0]);
    return PIPE_SINKS_THAT_ONLY_STORE.has(program) || DATA_ARGUMENT_PROGRAMS.has(program) || textFilterIsData(program, tokens.slice(1));
}

// A command that is fed a text, as the command that holds it in its words: bash -s a <<<X runs
// bash -c X bash a, python3 - a <<<X runs python3 -c X a, and xargs rm <<<X runs rm X. What
// another program does with a text it may do with an argument or a command line. null when that
// cannot be told.
export function wordsWithInput(tokens, text) {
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

// The files a shell is fed as its script, sh < r.sh or cat r.sh | sh: the text
// sh r.sh would run, found through the redirect or the pipe instead of a word.
export function stdinScript(tokens, source, pipedFiles, posix, memo = null) {
    if (!posix || !shellReadsStandardInput(tokens)) return null;
    const program = shellExecutable(tokens[0]);
    const redirected = inputRedirectTargets(source, { memo });
    if (redirected.length) return { kind: 'files', paths: redirected, label: `${program} < ${redirected[0]}` };
    return pipedFiles?.length ? { kind: 'files', paths: pipedFiles, label: `cat ${pipedFiles[0]} | ${program}` } : null;
}

// The words of a command with the text its here-strings hand it, where the command line
// would hold that text: bash <<< 'ls' is bash -c ls. As they are when the text is data, and
// null when nothing tells what reads it.
export function withHereStrings(words, source, memo = null) {
    const { texts } = takeHereStrings(source, memo);
    return texts.length && words.length && !takesInputAsData(words) ? wordsWithInput(words, texts.join('\n')) : words;
}

// A printf format as printf writes it: \\ is one backslash, so \\\n ends a line that goes on,
// \n and \t are a line break and a tab, and \147 or \x67 is the letter g.
function printfEscapes(format) {
    let out = '';
    for (let at = 0; at < format.length; at += 1) {
        let decoded = null;
        if (format[at] === '\\') {
            const next = format[at + 1];
            const plain = { n: '\n', t: '\t', "'": "'", '"': '"', '?': '?', '\\': '\\' }[next];
            if (plain) decoded = { char: plain, length: 1 };
            else {
                const forms = { x: [16, 2], u: [16, 4], U: [16, 8] };
                const [base, max, skip] = forms[next] ? [...forms[next], 1] : /[0-7]/.test(next) ? [8, 3, 0] : [];
                if (base) {
                    const digits = format.slice(at + 1 + skip, at + 1 + skip + max).match(base === 16 ? /^[0-9a-fA-F]+/ : /^[0-7]+/)?.[0];
                    if (digits) {
                        const code = parseInt(digits, base);
                        if ((code >= 0x20 && code < 0x7f) || code === 9 || code === 10) {
                            decoded = { char: String.fromCharCode(code), length: skip + digits.length };
                        }
                    }
                }
            }
        }
        out += decoded ? decoded.char : format[at];
        at += decoded?.length ?? 0;
    }
    return out;
}

// The text an echo or printf unit prints, or null. The echo of zsh and sh -e turns \n and \t
// into a newline and a tab, as printf does; a recipe line of a makefile needs the tab. The
// words of a POSIX shell come without the redirects of the unit.
export function printedText(tokens, isPosix) {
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
export function placeOf(cwd, path) {
    return resolve(cwd, posixPath.normalize(String(path).replace(/\\/g, '/')));
}

// The script a unit writes to a file, by a redirect or as tee: the file is not on
// disk yet for the guard to read, but the text that echo prints, or that the unit is
// fed, is in the line. Returns the places written and the text.
export function writtenScript(tokens, source, cwd, fedText, isPosix = true, memo = null) {
    const targets = redirectTargets(source, { escape: isPosix, memo });
    if (shellExecutable(tokens[0]) === 'tee') targets.push(...tokens.slice(1).filter((word) => !word.startsWith('-')));
    const text = printedText(tokens, isPosix) ?? fedText;
    const places = targets.filter((target) => target && !target.startsWith('/dev/')).map((target) => placeOf(cwd, target));
    return text !== null && places.length ? { paths: places, text } : null;
}

// What a script that was written earlier in the same line will hold.
export function inlineScriptTexts(script, writtenFiles, cwd) {
    if (!writtenFiles.size) return [];
    const paths = script.kind === 'files' ? script.paths : script.kind === 'package' ? ['package.json'] : [];
    return paths.map((path) => writtenFiles.get(placeOf(cwd, path))).filter(Boolean);
}

// The shell text a makefile holds. Each line is a shell of its own, with the lines a backslash
// joins to it, so a quote one leaves open, as NOTE = don't does, is closed where that line ends
// and hides nothing in the next. make drops a @, - or + in front of a recipe before it runs it,
// and the tab of each line that is joined to it.
export function makefileText(text) {
    const memo = createLexMemo();
    return text.split(/(?<!(?<!\\)(?:\\\\)*\\)\n/).map((line) => {
        const recipe = stripShellComments(line.replaceAll('\\\n\t', '\\\n'), memo).replace(/^(\t[ \t]*|[^\t;][^;]*;[ \t]*)(?:[@+-][ \t]*)+/, '$1');
        const mark = quoting(`${recipe} `, true, memo).at(-1);
        return recipe + (mark === 1 ? "'" : mark === 2 ? '"' : '');
    }).join('\n');
}

// The file a command runs shell text from, for the guard to read: the
// makefiles of make, the package.json script npm, yarn, pnpm or bun runs, a
// script handed to a shell or to source, or an executable run by its path.
// An agent can write such a file with an editor tool this guard never sees.
export function executedScript(tokens, posix = true) {
    const program = shellExecutable(unescapeNonPosix(tokens[0], posix));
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
            const arg = unescapeNonPosix(args[i], posix);
            if (arg === '--') {
                const next = args[i + 1] ? unescapeNonPosix(args[i + 1], posix) : '';
                return next ? { kind: 'files', paths: [posix ? next : next.replaceAll('\\', '/')], label: `${program} ${next}` } : null;
            }
            if (!arg.startsWith('-') || arg === '-') {
                return arg === '-' ? null : { kind: 'files', paths: [posix ? arg : arg.replaceAll('\\', '/')], label: `${program} ${arg}` };
            }
        }
        return null;
    }
    if (program === 'powershell' || program === 'pwsh') {
        const parsed = parsePowerShellArgs(args, posix);
        if (parsed.kind !== 'file') return null;
        const normalized = posix ? parsed.file : parsed.file.replaceAll('\\', '/');
        return { kind: 'files', paths: [normalized], label: `${program} ${parsed.file}` };
    }
    if (!posix && program === 'call') {
        const rawTarget = args.find((arg) => {
            const clean = unescapeNonPosix(arg, false);
            return clean && !clean.startsWith('/') && !clean.startsWith(':');
        });
        const target = rawTarget ? unescapeNonPosix(rawTarget, false) : '';
        if (target && (/[\\/]/.test(target) || /\.(?:bat|cmd|ps1)$/i.test(target))) {
            return { kind: 'files', paths: [target.replaceAll('\\', '/')], label: `call ${target}` };
        }
        return null;
    }
    const first = unescapeNonPosix(String(tokens[0] ?? ''), posix);
    if (first.includes('/')) return { kind: 'files', paths: [first], shebang: true, label: first };
    if (!posix && (first.includes('\\') || /\.(?:bat|cmd|ps1)$/i.test(first))) {
        return { kind: 'files', paths: [first.replaceAll('\\', '/')], shebang: true, label: first };
    }
    return null;
}

// The commands find and xargs run, as words: what follows each -exec, -execdir,
// -ok or -okdir up to its ; or +, and what follows the options of xargs. Read as
// a command line of their own, they show a script run by its path (xargs
// ./r.sh) as well as Git and aimhooman.
export function wrappedCommands(program, args) {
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

const POWERSHELL_ENCODED_FLAG = /^[-/](?:e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)(?::(.*))?$/i;

export function hasUndecodablePowerShellEncodedCommand(program, args, posix = true) {
    if (program !== 'powershell' && program !== 'pwsh') return false;
    return parsePowerShellArgs(args, posix).kind === 'undecodable';
}

// Command text run by Windows cmd (/c, /k) or PowerShell (-c, -Command,
// -EncodedCommand, or a positional command). Returned verbatim when passed as
// one string, or joined when split across unquoted words (cmd /c rd /s /q .git).
export function windowsShellPayload(program, args, posix = true) {
    if (program === 'cmd') {
        const at = args.findIndex((arg) => /^\/[ck]$/i.test(unescapeNonPosix(arg, posix)));
        if (at >= 0) {
            if (at + 1 >= args.length) return null;
            if (at + 2 === args.length) return args[at + 1];
            return joinShellWords(args.slice(at + 1));
        }
        const attachedIndex = args.findIndex((arg) => /^\/[ck](?!\/).+/i.test(unescapeNonPosix(arg, posix)));
        if (attachedIndex >= 0) {
            const head = unescapeNonPosix(args[attachedIndex], posix).slice(2).trimStart();
            const rest = args.slice(attachedIndex + 1).map((word) => (/\s/.test(word) ? `"${word}"` : word));
            return [head, ...rest].filter(Boolean).join(' ') || null;
        }
        return null;
    }
    if (program === 'powershell' || program === 'pwsh') {
        const parsed = parsePowerShellArgs(args, posix);
        return parsed.kind === 'command' || parsed.kind === 'encoded' ? parsed.payload : null;
    }
    return null;
}

// The Git and aimhooman commands a program's code spells: the words after each
// git or aimhooman, read once with the quotes that join string literals taken
// out ('core.hooks''Path', 'comm''it') and once with every quote as a separator
// (['git','push']). Code that builds a word at run time ('--no-ver' + 'ify', a
// decoded string) is not seen; strict refuses a commit there, and CI stays the
// backstop.
export function embeddedGitTexts(code) {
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

export function literalProducerPayload(tokens) {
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

export function pipelineCommandConsumesCode(tokens, memo = null) {
    // A trailing | has no command after it; the shell refuses the whole line.
    if (!tokens?.length) return false;
    if (shellReadsStandardInput(tokens)) return true;
    const nested = nestedShellPayload(tokens);
    if (nested === null) return false;
    const store = memo ?? createLexMemo();
    const units = shellUnits(nested, { memo: store });
    if (units.length === 1) return shellReadsStandardInput(shellWords(units[0].text.trim(), Infinity, { memo: store }));
    const last = shellWords(units.at(-1).text.trim(), Infinity, { memo: store });
    if (!shellReadsStandardInput(last)) return false;
    const first = shellExecutable(shellWords(units[0].text.trim(), Infinity, { memo: store })[0]);
    return STDIN_RELAYS.has(first);
}

// Whether a command does nothing to the files its words name. A container can have them mounted.
export function onlyReads([program, ...words]) {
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

// Whether a pipe into awk or sed only filters the text: the program is on the
// command line, where it is read, and it neither starts a program nor takes its
// code from a file.
function textFilterIsData(program, words) {
    const text = words.join(' ');
    if (/(?:^|\s)(?:-f|--file)(?:[=\s]|$)/.test(text)) return false;
    if (program === 'xargs') return xargsRunsData(words);
    if (AWK_PROGRAMS.has(program)) {
        const takesCode = (word) => {
            const [name] = word.split('=', 1);
            return name.startsWith('--')
                ? name.length > 2 && ['--file', '--include', '--load', '--exec'].some((option) => option.startsWith(name))
                : /^-[^Fv]*[filE]/.test(word);
        };
        if (words.some(takesCode) || /\b(?:system|getline|popen|ENVIRON)\b|@(?:include|load)\b/.test(text)) return false;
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

const AWK_VALUE_FOLLOWS = new Set(['case', 'do', 'else', 'exit', 'print', 'printf', 'return']);

function awkPipes(program) {
    let last = '';
    let lastEnd = -1;
    const conditions = [];
    for (let at = 0; at < program.length; at += 1) {
        const char = program[at];
        if (/[ \t\r\v\f]/.test(char)) continue;
        if (char === '\\' && program[at + 1] === '\n') {
            at += 1;
            continue;
        }
        if (char === '#') {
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

// Whether xargs with these words runs a command that cannot do harm to the hooks or the
// policy with any words appended.
export function xargsRunsData(words) {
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
export function runsUnreadGit(text, memo = null) {
    const names = /\bgit\b|aimhooman|\b(?:iex|invoke-expression)\b/i;
    const store = memo ?? createLexMemo();
    return shellUnits(text, { escape: false, memo: store }).some((unit) => {
        const plain = unit.text.replace(/["'`^]/g, '').trim();
        return names.test(plain) && (gitPipeSourceSubcommand(plain, store) === null || names.test(plain.replace(/^git\s/i, '')));
    });
}

// gitPipeSourceSubcommand returns the Git subcommand of a pipe segment that is a
// read-only Git source, or null when not a read-only Git command.
function gitPipeSourceSubcommand(segment, memo = null) {
    const words = shellWords(segment.trim(), Infinity, { memo });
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

export function containsOpaquePipeLexeme(command, memo = null) {
    const marks = quoting(command, true, memo);
    for (let i = 0; i < command.length; i += 1) {
        const char = command[i];
        const prev = command[i - 1];
        const next = command[i + 1];
        if (substitutesInQuotes(command, i, marks)) return true;
        if (marks[i]) continue;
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

function splitPipeSegments(command, memo = null) {
    const segments = [];
    const marks = quoting(command, true, memo);
    let from = 0;
    for (let i = 0; i < command.length; i += 1) {
        if (marks[i] || command[i] !== '|' || command[i + 1] === '|' || isNoclobber(command, i, marks)) continue;
        segments.push(command.slice(from, i));
        from = i + 1;
    }
    segments.push(command.slice(from));
    return segments;
}

function pipelineSegmentWords(segment, memo = null) {
    const words = shellWords(segment.trim(), Infinity, { memo });
    const assignments = [];
    while (words.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(words[0])) assignments.push(words.shift());
    if (assignmentRiskNames(assignments).length > 0) return null;
    return withHereStrings(words, segment, memo);
}

function safeBuildPipeSource(words, executable) {
    return SAFE_BUILD_PIPE_EXECUTABLES.has(executable)
        && !words.some((word) => WRAPPED_SHELLS.has(shellExecutable(word)))
        && !optionCode(words);
}

function splitLogicalUnits(command, memo = null) {
    const units = [];
    const marks = quoting(command, true, memo);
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

function benignReadOnlyUnit(unit, memo = null) {
    const text = unit.trim();
    if (!text) return true;
    if (containsOpaquePipeLexeme(text, memo)) return false;
    const segments = splitPipeSegments(text, memo);
    if (segments.length < 2) {
        const words = pipelineSegmentWords(text, memo);
        if (!words) return false;
        if (!words.length) return true;
        const executable = shellExecutable(words[0]);
        if (SAFE_PIPE_EXECUTABLES.has(executable)) return true;
        if (safeBuildPipeSource(words, executable)) return true;
        if (executable === 'cd' || executable === 'pushd' || executable === 'popd') return true;
        return gitPipeSourceSubcommand(text, memo) !== null;
    }
    return segments.every((segment, index) => {
        const words = pipelineSegmentWords(segment, memo);
        if (!words) return false;
        const executable = words.length ? shellExecutable(words[0]) : null;
        if (executable !== null && SAFE_PIPE_EXECUTABLES.has(executable)) return true;
        if (index === 0) {
            if (safeBuildPipeSource(words, executable)) return true;
            if (gitPipeSourceSubcommand(segment, memo) !== null) return true;
        }
        return false;
    });
}

export function benignReadOnlyPipeline(command, memo = null) {
    if (!command.includes('|') && !/[;&\n]/.test(command)) return false;
    const store = memo ?? createLexMemo();
    if (containsOpaquePipeLexeme(command, store)) return false;
    const units = splitLogicalUnits(command, store);
    return units.every((unit) => benignReadOnlyUnit(unit, store));
}

export function hasUncertainShellSyntax(command, {
    payload = false,
    safePipes = SAFE_PIPE_EXECUTABLES,
    controlFlow = true,
    programFilters = false,
    onlyCode = false,
    memo = null,
} = {}) {
    const store = memo ?? createLexMemo();
    const marks = quoting(command, true, store);
    for (let i = 0; i < command.length; i++) {
        const char = command[i];
        if (substitutesInQuotes(command, i, marks)) return true;
        if (marks[i]) continue;
        if (char === '{' || char === '}') {
            if (isBraceGroupToken(command, i)) return true;
            continue;
        }
        if ((char === '|' || char === '&') && command[i + 1] === char) {
            i += 1;
            continue;
        }
        if (payload && char === '>' && command[i + 1] !== '(') continue;
        if (payload && isNoclobber(command, i, marks)) continue;
        if (payload && command.startsWith('<<<', i)) {
            i += 2;
            continue;
        }
        if (payload && char === '&' && (command[i - 1] === '>' || command[i + 1] === '>')) continue;
        if (onlyCode && (char === '&' || (char === '<' && !/[(&<]/.test(command[i + 1] ?? '')))) continue;
        if (payload && char === '|') {
            let own = i + 1;
            const ends = (at) => command[at] === ';' || command[at] === '\n'
                || (command[at] === '|' && !isNoclobber(command, at, marks))
                || (command[at] === '&' && !/[<>]/.test(command[at - 1] ?? '') && command[at + 1] !== '>');
            while (own < command.length && (marks[own] || !ends(own))) own += 1;
            const [first = '', ...after] = shellWords(withoutRedirections(command.slice(i + 1, own), true, store), Infinity, { memo: store }).map(String);
            const sink = shellExecutable(first.split(')')[0]);
            if (safePipes.has(sink)
                || (programFilters && (PIPE_INTO_READ_LOOP.has(sink) || textFilterIsData(sink, after)))) continue;
        }
        if (char === '`' || char === '(' || char === ')' || char === '<' || char === '>') return true;
        if (char === '|' || char === '&') return true;
    }
    return controlFlow && hasShellControlWord(command, store);
}

export function hasShellControlWord(command, memo = null) {
    const store = memo ?? createLexMemo();
    return shellUnits(command, { memo: store }).some((unit) => SHELL_CONTROL_WORDS.has(shellWords(unit.text.trim(), Infinity, { memo: store })[0]));
}

export function pipesIntoGitViaXargs(command, memo = null) {
    const store = memo ?? createLexMemo();
    const units = shellUnits(command, { memo: store });
    return units.some((unit, at) => {
        if (at === 0 || units[at - 1].operator !== '|') return false;
        const [program, ...words] = shellWords(unit.text.trim(), Infinity, { memo: store }).filter((word) => !isAssignment(word));
        if (shellExecutable(program ?? '') !== 'xargs') return false;
        const [run] = wrappedCommands('xargs', words);
        return Boolean(run) && isGitExecutable(run[0]);
    });
}


