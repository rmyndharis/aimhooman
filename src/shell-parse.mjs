// shell-parse implements the static shell-command analysis behind the
// PreToolUse guard: a non-executing tokenizer, cd/pushd/directory-stack
// tracking, and classification of Git invocations (commits, staged paths,
// ref mutations, hook bypasses, read-only pipelines). Nothing here touches a
// repository, policy, or output; an unknown Git subcommand is looked up on PATH
// and among the commands of the installed Git, and a cd that may fail looks for its directory.
import { basename, dirname, posix as posixPath } from 'node:path';
import { isDirectory } from './gitx.mjs';
import {
    ASSIGNMENTS_BEFORE,
    CURRENT_SHELL_MUTATORS,
    EXPANDS,
    INSIDE_COMPOUND,
    LOOP_WORDS,
    MAX_PARSE_DEPTH,
    OPENS_COMPOUND,
    PASSTHROUGH_PREFIX_EXECUTORS,
    READ_ONLY_SHELL_COMMANDS,
    SHELL_CONTROL_DECLARATIONS,
    SHELL_FUNCTION,
    SOURCED_COMMAND,
    blankGroups,
    calledFunctionBody,
    commandMayChangeShellTarget,
    commandUnits,
    commandWords,
    createParseContext,
    endsInQuote,
    expandsOutsideQuotes,
    hasUnquotedPipe,
    inOrder,
    inputRedirectTargets,
    isAssignment,
    looseLine,
    maskHazardousSubstitutions,
    maskSubstitutions,
    namesAimhooman,
    normalizeAnsiCQuotes,
    normalizeShellLine,
    opensCompound,
    opensGroupLater,
    prefixChainTooLong,
    quoteShellWord,
    quoting,
    redirectTargets,
    resolveShellPath,
    shellExecutable,
    shellPathHasExpansion,
    shellPathIsAmbiguous,
    shellSubshellState,
    shellUnits,
    shellWords,
    stripShellComments,
    substitutionSpans,
    takeHereStrings,
    unique,
    unwrapCommand,
    unwrapPrefixes,
    unwrapShellControl,
    wholeCommandWord,
    withoutRedirections,
} from './shell/lex.mjs';
import {
    COMMAND_ENVIRONMENT,
    EXPANDED_GIT_VERBS,
    GIT_CONFIG_READONLY_SUBCOMMANDS,
    GIT_GLOBAL_OPTIONS,
    GIT_GLOBAL_VALUE_OPTIONS,
    GIT_POLICY_INPUT_COMMANDS,
    GIT_POLICY_TRANSITION_COMMANDS,
    GIT_REF_MUTATION_COMMANDS,
    NOTE_VERBS,
    REWRITTEN_NAME,
    aliasAffectingConfig,
    assignmentRiskNames,
    canResolveGitAlias,
    commandConfigKey,
    commandWordExpands,
    configCommands,
    dashedGitInvocation,
    dynamicConfigKey,
    environmentCommands,
    gitCommandMayBypassRefGuard,
    gitConfigEnvName,
    gitConfigMayMutate,
    gitExtension,
    gitIndexMutationRisk,
    gitReadOnlyRefCommand,
    gitRunPayload,
    gitSubcommandAt,
    gitVerb,
    gitWrites,
    guardTamperNotes,
    hasCrossTargetEnvironmentRisk,
    hasGitCandidate,
    hookAffectingConfig,
    hookSkipOptions,
    hooksPathOverrideConfig,
    inEnvironment,
    inspectCommitOptions,
    isGitExecutable,
    isGuardedCandidate,
    isProtectedMutation,
    knownGit,
    mayExpandToOption,
    parseGitConfigArgs,
    raisesPolicyTransitionRisk,
    runsBeyondTheLine,
    skipsGitHooks,
    takesHooksAway,
    unseenConfigKey,
    updatePersistentEnvironment,
} from './shell/git-classify.mjs';
import {
    CODE_RUNS_COMMANDS,
    DATA_ARGUMENT_PROGRAMS,
    FILE_READERS,
    INPUT_NAME,
    NON_EXECUTING_COMMANDS,
    PIPE_SINKS_THAT_ONLY_STORE,
    REMOTE_COMMAND_DRIVERS,
    SHELL_CODE_PROGRAMS,
    SHELL_LINE_OPTION,
    SOURCES_A_FILE,
    STDIN_RELAYS,
    WINDOWS_SHELLS,
    WRAPPED_SHELLS,
    benignReadOnlyPipeline,
    codePieces,
    collectSedScripts,
    commandEscapes,
    containsOpaquePipeLexeme,
    embeddedGitTexts,
    executedScript,
    hasShellControlWord,
    hasUncertainShellSyntax,
    hasUndecodablePowerShellEncodedCommand,
    indirectCommitDetails,
    indirectCommitInvocation,
    inlineScriptTexts,
    interpretedCommitInvocation,
    interpreterCode,
    isCodeReader,
    literalCommitDetails,
    literalProducerPayload,
    makefileText,
    nestedShellPayload,
    nestedShellStartupTargetUncertain,
    onlyReads,
    pipelineCommandConsumesCode,
    pipesIntoGitViaXargs,
    placeOf,
    possibleGitCommit,
    printedText,
    readsStdinAsCode,
    readsWordsFromFile,
    runnersCommand,
    runsItsInput,
    runsUnreadGit,
    sedInPlace,
    sedWriteTargets,
    stdinScript,
    takesInputAsData,
    windowsShellPayload,
    withHereStrings,
    wordsWithInput,
    wrappedCommands,
    writtenScript,
} from './shell/interpreters.mjs';
import {
    DIRECTORY_OPTION,
    EXPANSION_BEFORE_PATH,
    GIT_DIRECTORY,
    LOOSENING_WORD,
    SKIPPED_PATHS,
    AIMHOOMAN_LAUNCHERS,
    aimhoomanInvocation,
    applyDirectoryChange,
    commandMayReplaceIndex,
    commandMayTouchHooks,
    directoryAfter,
    directoryScopes,
    findInGit,
    gitConfigHookRisk,
    gitConfigStateRisk,
    insideGitDirectory,
    interpreterCodeTouchesHooks,
    isFind,
    lastNameCanBe,
    mayChangeAimhoomanState,
    namesAimhoomanState,
    namesGitInternals,
    pathText,
    unescapeNonPosix,
    writesProtectedPath,
} from './shell/tamper.mjs';
import {
    ANY_EXPANSION,
    cutWhere,
    ifsCopies,
    keptSubscripts,
    leavesAimhooman,
    lineUnits,
    namedWords,
    namesSetFirst,
    printfVariable,
    readableLine,
    separatorsGiven,
    spellArguments,
    substitutionBodies,
    valuesOn,
    valuesWritten,
    valuesWrittenIn,
    withGroupsAsGlobs,
} from './shell/expand.mjs';

// parseGit inspects a shell command line for staged-path, commit, policy-transition,
// and branch/reference operations that need an agent-side guard decision. environment names
// the risky variables set around the command that runs it.
export function parseGit(cmd, initialCwd = process.cwd(), { posix = true, environment = [] } = {}) {
    const ctx = createParseContext(cmd, initialCwd);
    const parsed = parseGitNested(cmd, initialCwd, posix, environment, ctx);
    // A script's text is known once the whole line has been read, whatever
    // came first: the file, or the unit that writes it.
    if (ctx.writtenInLine.size) {
        for (const [index, candidate] of parsed.commands.entries()) {
            if (candidate.verb === 'script') {
                parsed.commands[index] = {
                    ...candidate,
                    inline: [...(candidate.inline ?? []), ...inlineScriptTexts(candidate, ctx.writtenInLine, candidate.cwd)],
                };
            }
        }
    }
    return { ...parsed, initialCwd };
}

function parseGitWithContext(cmd, initialCwd = process.cwd(), { posix = true, environment = [] } = {}, ctx) {
    const parsed = parseGitNested(cmd, initialCwd, posix, environment, ctx);
    return { ...parsed, initialCwd };
}

// A character spelled by its number: \x2e, \u002e, \056.
const ESCAPED_CHARACTER = /\\(?:x([0-9A-Fa-f]{1,2})|u([0-9A-Fa-f]{4})|([0-3]?[0-7]{1,2}))/g;
const MAX_PARSE_CALLS = 8192;

function parseGitNested(cmd, initialCwd, posix, environment, ctx) {
    if (ctx.parseDepth >= MAX_PARSE_DEPTH || ctx.parseCalls >= MAX_PARSE_CALLS) {
        return {
            commit: false,
            noVerify: false,
            bypassHooks: false,
            uncertainShell: true,
            unreadCode: true,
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
    const outside = [ctx.valuesAround, ctx.spelledAround, ctx.writtenInSecond, ctx.writtenOut];
    ctx.parseDepth += 1;
    ctx.parseCalls += 1;
    try {
        const text = String(cmd ?? '');
        return parseGitLine(
            posix && ctx.groupsAreGlobs ? withGroupsAsGlobs(text, ctx) : text,
            initialCwd,
            posix,
            environment,
            ctx,
        );
    } finally {
        ctx.parseDepth -= 1;
        [ctx.valuesAround, ctx.spelledAround, ctx.writtenInSecond, ctx.writtenOut] = outside;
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

// A payload the parser cannot read in full: substitution, a subshell, brace
// group or function, control flow, an input redirect, a background job, a
// pipe into anything but a read-only command, or a sourced file. Output
// redirects are read like any other word, and a nested sh -c is judged by its
// own parse.
function payloadUnreadable(text, memo) {
    return SOURCED_COMMAND.test(text) || hasUncertainShellSyntax(text, { payload: true, memo });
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

function parseGitLine(command, initialCwd, posix, environment, ctx) {
    const second = posix && ctx.parseDepth === 1 ? valuesWritten(command) : null;
    if (second) ctx.writtenInSecond = second.over ? new Set() : second.names;
    if (second && !second.over) ctx.writtenAway = second;
    // Where this line has IFS cut words that a shell's own IFS leaves whole: X=-n,-a is two words then.
    const cutAt = posix && ctx.writtenInSecond.size ? separatorsGiven(command) : '';
    // Only a value in force wherever this line expands the name is left to that reading: one the
    // line sets first, while it is the one word it shows. A line a shell is handed has no value of
    // the line around it, unless that one exported it, which is not followed. A path is asked
    // about in lower case, with the names in it.
    const known = new Set(posix && ctx.writtenInSecond.size && cutAt === '' ? namesSetFirst(command, ctx.writtenInSecond) : []);
    // $x is not $X: a name answers for its lower-case spelling only where the line expands no other spelling of it.
    if (known.size) {
        const expanded = new Set([...command.matchAll(/\$\{?[#!=~^]*([A-Za-z_]\w*)/g)].map(([, name]) => name));
        for (const name of [...known]) {
            if (![...expanded].some((other) => other !== name && other.toLowerCase() === name.toLowerCase())) known.add(`\0${name.toLowerCase()}`);
        }
    }
    ctx.writtenOut = known;
    const spelled = [];
    const cmd = readableLine(command, posix, spelled, initialCwd, ctx);
    const trimmedBody = cmd;
    // f() { ...; }; f runs the body with the arguments after the call.
    const finalCmd = calledFunctionBody(trimmedBody);
    // The paths spelled behind a name, here and in the lines around: asked by name, so that a
    // line in a line does not list them all again.
    const tailsAround = ctx.spelledAround;
    let tailsHere = null;
    const tailsOf = (name) => [
        ...((tailsHere ??= Map.groupBy(spelled, ([one]) => one)).get(name) ?? []).map(([, tail]) => tail),
        ...(tailsAround?.(name) ?? []),
    ];
    ctx.spelledAround = tailsOf;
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
    const nestedMutations = [];
    const started = [];
    let changedDirectory = false;
    if (!finalCmd) {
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
    const substitutions = substitutionSpans(finalCmd, posix, ctx.memo);
    uncertainShell = hasUncertainShellSyntax(finalCmd, { memo: ctx.memo }) || substitutions.length > 0;
    const unitCmd = maskHazardousSubstitutions(finalCmd, substitutions, posix);
    const outside = ctx.valuesAround;
    const read = {};
    const valuesFor = (code) => valuesOn(finalCmd, unitCmd, substitutions, posix, outside?.(code ?? command), code, read, ctx);
    let own;
    const assigned = () => (own ??= valuesFor(null));
    let again = 0;
    ctx.valuesAround = (code) => {
        const all = assigned();
        return (all.paths || all.hooks || all.state) && (again += 1) <= 16 ? valuesFor(code) : all;
    };
    const units = commandUnits(unitCmd, posix, ctx.memo);
    const places = unitPlaces(units, initialCwd, posix, uncertainShell, finalCmd, ctx);
    let around = 0;
    const substitutionPlaces = substitutions.map(({ start }) => {
        while (units[around + 1]?.start <= start) around += 1;
        return places[around];
    });
    const substitutionRuns = substitutions.map(({ inner }, index) => (
        inner === null ? null : parseGitWithContext(inner, substitutionPlaces[index].cwd, { posix }, ctx)
    ));
    const settled = settledSubstitutions(finalCmd, substitutions, substitutionRuns, ctx.memo, posix);
    const looseCmd = looseLine(finalCmd, substitutions, settled);
    const uncertain = hasUncertainShellSyntax(looseCmd, { memo: ctx.memo }) || substitutions.length > settled.size;
    const redirectOnly = uncertain && !hasUnquotedPipe(looseCmd, ctx.memo) && !hasUncertainShellSyntax(looseCmd, { payload: true, memo: ctx.memo });
    const feedsCode = (onlyCode) => hasUncertainShellSyntax(
        blankGroups(maskSubstitutions(looseCmd, substitutionSpans(looseCmd, posix, ctx.memo)), ctx.memo),
        {
            payload: true,
            safePipes: PIPE_SINKS_THAT_ONLY_STORE,
            controlFlow: false,
            programFilters: true,
            onlyCode,
            memo: ctx.memo,
        },
    );
    const loose = { uncertain, redirectOnly, opaque: uncertain && !redirectOnly, sink: false, code: false };
    let shapedAround;
    const shapeAround = () => {
        if (shapedAround === undefined) {
            const rest = looseLine(finalCmd, substitutions, new Set(substitutions.keys()));
            shapedAround = hasUncertainShellSyntax(rest, { memo: ctx.memo })
                && (hasUnquotedPipe(rest, ctx.memo) || hasUncertainShellSyntax(rest, { payload: true, memo: ctx.memo }));
        }
        return shapedAround;
    };
    loose.sink = loose.opaque && feedsCode(false);
    loose.code = loose.sink && feedsCode(true);
    const pipesIntoCode = loose.code;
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
    let unreadCode = false;
    const runsInput = new Set();
    const opened = new Set();
    const markUnread = () => {
        markUncertain();
        unreadCode = true;
    };
    let readsAround = false;
    let compoundDepth = 0;
    let fedFrom = null;
    let unreadable = payloadUnreadable(finalCmd, ctx.memo);
    const wordReads = new Map();
    let stdinCode = false;
    let namesGitDirectory = substitutionRuns.some((run, index) => !settled.has(index) && run?.namesGitDirectory);
    const writtenFiles = ctx.writtenInLine;
    let echoedBefore = null;
    let echoExpands = false;
    let filesBefore = null;
    let filesWhole = false;
    const rewritten = new Set();
    const rewrittenHere = (path) => rewritten.has(placeOf(place.cwd, path));
    const prefixTouchesHooks = (tokens, text, cwd) => (onlyReads(tokens)
        ? writesProtectedPath(tokens, text, cwd, posix, ctx) : commandMayTouchHooks(tokens, text, cwd, posix, ctx))
        || ((!FILE_READERS.has(shellExecutable(tokens[0])) && (insideGitDirectory(cwd)
            || ((EXPANDS.test(text) || place.expandedCwd) && assigned().hooks)))
            || ((redirectTargets(text, { escape: posix, memo: ctx.memo }).some((target) => /[$`]/.test(target))
                || (place.expandedCwd && redirectTargets(text, { escape: posix, memo: ctx.memo }).length > 0))
                && assigned().hooks));
    const directlyTampersHooks = (tokens, text, cwd) => {
        if (writesProtectedPath(tokens, text, cwd, posix, ctx)) return true;
        const reader = DATA_ARGUMENT_PROGRAMS.has(shellExecutable(tokens[0])) || onlyReads(tokens);
        if (!reader && (
            /--git-path\s+hooks\b/i.test(pathText(tokens, text))
            || interpreterCodeTouchesHooks(tokens, cwd)
        )) {
            return true;
        }
        const targets = redirectTargets(text, { escape: posix, memo: ctx.memo });
        return ((!reader && (EXPANDS.test(text) || place.expandedCwd))
            || targets.some((target) => /[$`]/.test(target))
            || (place.expandedCwd && targets.length > 0))
            && (assigned().paths || tampersAtHome(tokens, text, cwd));
    };
    const tampersAtHome = (tokens, text, cwd) => [...assigned().homes].some((home) => {
        const at = (one) => one.replace(EXPANSION_BEFORE_PATH, (all, braced, bare) => (typeof assigned().valueOf(braced ?? bare) === 'string' ? all : home));
        return writesProtectedPath(tokens.map(at), at(text), place.expandedCwd ? resolveShellPath(cwd, home) : cwd, posix, ctx);
    });
    let place;
    let targetLost = false;
    let inLoop = false;
    let named = null;
    let copies = null;
    const ifsCopy = (name) => (copies ??= ifsCopies(finalCmd)).has(name);
    const namedRisks = () => (named ??= assignmentRiskNames([...finalCmd.replace(/["']/g, '').matchAll(ASSIGNMENTS_BEFORE)]
        .flatMap(([, assignments, word]) => {
            const next = word?.replace(/\\/g, '');
            return !next || functions.has(next) || /[$`]/.test(next) || CURRENT_SHELL_MUTATORS.has(next)
                ? assignments.match(/\S+/g) : [];
        }), ifsCopy));
    const persistentEnvironmentRisk = new Set(environment);
    let persistentLiteralPathspecs = false;
    let prefixRisk = false;
    let prefixIndexMutationRisk = false;
    let prefixIndexRedirectRisk = false;
    let prefixHooksRisk = false;
    let hooksRenewed = false;
    let policyTransitionRisk = false;
    let setsAlias = false;
    let pipesBelow = false;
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
        prefixHooksRisk ||= Boolean(ran.prefixHooksRisk || ran.hooksRenewed);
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
    if (posix && endsInQuote(unitCmd, ctx.memo)) {
        markUncertain();
        commands.push({ ...unreadableCommand(initialCwd), unclosed: true });
    }
    for (const [index, { inner, kind, start }] of substitutions.entries()) {
        if (!posix && runsUnreadGit(unescapeNonPosix(inner ?? finalCmd.slice(start), false), ctx.memo)) {
            prefixRisk = true;
            loose.sink = true;
            loose.code = true;
            unreadCode = true;
        }
        if (inner === null) {
            if (posix) {
                markUncertain();
                commands.push({ ...unreadableCommand(initialCwd), unclosed: true });
            }
            continue;
        }
        const ran = substitutionRuns[index];
        const unread = posix ? ran.opaqueCommitHiding && !ran.shapeOnly : ran.stdinCode;
        loose.sink ||= unread;
        loose.code ||= unread || (!settled.has(index) && !movesNothing(ran));
        unreadCode ||= Boolean(ran.unreadCode);
        prefixRisk ||= unread;
        setsAlias ||= Boolean(ran.setsAlias);
        const { cwd, targetUncertain, pathDialectUncertain } = substitutionPlaces[index];
        if (ran.commands.some((candidate) => candidate.unreadable)) commands.push(unreadableCommand(cwd));
        const shaped = Boolean(ran.opaqueCommitHiding || ran.hiddenCode);
        nestedMutations.push(...[
            ...ran.commands.filter((candidate) => (
                !runsBeyondTheLine(candidate)
                && (candidate.verb !== 'unknown' || candidate.inlineAliasRisk || candidate.subcommand)
                && (candidate.verb === 'add'
                    || ((GIT_POLICY_TRANSITION_COMMANDS.has(candidate.verb) || isProtectedMutation(candidate))
                        && !gitReadOnlyRefCommand(candidate.verb, candidate.args || [])))
            )).map((candidate) => ({
                ...candidate,
                shapeRisk: shaped,
                hiddenCode: Boolean(ran.hiddenCode),
                prefixHooksRisk: Boolean(candidate.prefixHooksRisk || ran.prefixHooksRisk),
                hooksRenewed: Boolean(candidate.hooksRenewed || ran.hooksRenewed),
            })),
            ...(ran.nestedMutations || []),
        ].map((candidate) => ({
            ...candidate,
            targetUncertain: candidate.targetUncertain || targetUncertain,
            pathDialectUncertain: candidate.pathDialectUncertain || pathDialectUncertain,
        })));
        mergeGitRun({ ...ran, unreadable: false, commands: ran.commands.filter(runsBeyondTheLine) }, cwd);
        if (kind === 'process' && ran.stdinCode) markUncertain();
        if (kind === 'process' && ran.readsAround) unreadCode = true;
    }
    const inspectUnitRedirects = (text, cwd) => {
        const spans = posix ? substitutionSpans(text, true, ctx.memo).filter(({ start }) => text[start] === '$' || text[start] === '`') : [];
        const targets = redirectTargets(maskSubstitutions(text, spans, '$X'), { escape: posix, memo: ctx.memo });
        let pushedHooks = false;
        let pushedState = false;
        if (!targets.length) return { targets, pushedHooks, pushedState };
        const inGit = insideGitDirectory(cwd);
        const gitBase = inGit ? String(cwd).replace(/\\/g, '/') : '';
        const inState = namesAimhoomanState(gitBase, ctx);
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
            return namesAimhoomanState(cleanTarget, ctx) || namesAimhoomanState(insideGit(cleanTarget), ctx);
        }) || ((targets.some((target) => /[$`]/.test(target)) || place.expandedCwd)
            && assigned().state);
        if (touchesState) {
            commands.push({ verb: 'aimhooman-state', cwd });
            pushedState = true;
        }
        const touchesHooks = targets.some((target) => {
            const cleanTarget = unescapeNonPosix(target, posix);
            return namesGitInternals(cleanTarget, false, ctx) || namesGitInternals(insideGit(cleanTarget), false, ctx);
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
    const runLater = new Map();
    const bodies = [];
    let awaitsBody = false;
    let braceDepth = 0;
    let parenDepth = 0;
    let loopDepth = 0;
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
        loopDepth += [...control.keywords, control.tokens[0]].filter((word) => LOOP_WORDS.has(word)).length;
        const outsideBody = [braceDepth, parenDepth];
        braceDepth += unit.subshells.braces;
        parenDepth += unit.subshells.delta;
        if (unit.inFunction || awaitsBody) {
            const opens = unit.subshells.braces > 0 || unit.subshells.opens > 0;
            awaitsBody = !opens && !unit.text.trim();
            if (!awaitsBody) bodies.push(opens ? outsideBody : [-Infinity, -Infinity]);
        }
        unitRunsLater = bodies.length ? 'function' : loopDepth > 0 ? loopRisk : null;
        while (bodies.length && braceDepth <= bodies.at(-1)[0] && parenDepth <= bodies.at(-1)[1]) bodies.pop();
        if (precedingOperator === '&' && places[index - 1].endsCompound && changedDirectory) markUncertain();
        const { texts: hereTexts, rest: withoutTexts, at: textsAt } = takeHereStrings(posix ? unit.text : '', ctx.memo);
        const readsFile = unit.text.includes('<')
            && inputRedirectTargets(maskSubstitutions(unit.text, substitutionSpans(unit.text, posix, ctx.memo)), { escape: posix, memo: ctx.memo }).some((path) => path !== '/dev/null');
        const words = !control.tokens.length && (hereTexts.length || readsFile) ? ['}'] : control.tokens;
        if (control.keywords.length) markRead();
        const redirectInfo = inspectUnitRedirects(unit.text, place.cwd);
        const unitRedirects = redirectInfo.targets;
        for (const target of unitRedirects) rewritten.add(placeOf(place.cwd, target));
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
        const assignedEnv = [];
        if (updatePersistentEnvironment(words, persistentEnvironmentRisk, ifsCopy, posix, assignedEnv)) {
            for (const entry of assignedEnv) {
                if (/^GIT_LITERAL_PATHSPECS=/i.test(entry)) {
                    persistentLiteralPathspecs = !/^GIT_LITERAL_PATHSPECS=(?:|0|false|no|off)$/i.test(entry);
                }
            }
            const exported = environmentCommands(assignedEnv);
            const text = exported.join('\n');
            if (assignedEnv.some(takesHooksAway)) commands.push({ verb: 'aimhooman-hooks', cwd: place.cwd });
            if (exported.length) mergeGitRun(parseGitWithContext(text, place.cwd, { posix, environment: persistentEnvironmentRisk }, ctx), place.cwd);
            continue;
        }
        if (prefixChainTooLong(words)) {
            markUncertain();
            commands.push(unreadableCommand(place.cwd));
            continue;
        }
        const unwrapped = control.tokens.length ? place.unwrapped : unwrapCommand(words, place.cwd, ctx.memo);
        const dashedTokens = dashedGitInvocation(unwrapped.tokens);
        const extensionTokens = dashedTokens ? null : gitExtension(unwrapped.tokens);
        let activeToks = dashedTokens ?? extensionTokens ?? unwrapped.tokens;
        const environmentRisk = unique([...persistentEnvironmentRisk, ...assignmentRiskNames(unwrapped.assignments)]);
        if (unwrapped.uncertain) markRead();
        let source = unit.text;
        let passedOn = null;
        if (hereTexts.length) {
            const text = hereTexts.join('\n');
            if (!activeToks.length || activeToks[0] === '}' || SHELL_CONTROL_DECLARATIONS.has(activeToks[0])) {
                if (stdinCode) markUncertain();
                unreadCode ||= readsAround;
                activeToks = ['read', '-c', text];
            } else if (shellSubshellState(unit.text.slice(0, textsAt), ctx.memo).delta < 0) {
                markUncertain();
                unreadCode ||= readsAround || runsItsInput(activeToks, posix);
            } else if (isGitExecutable(activeToks[0]) || takesInputAsData(activeToks)) {
                source = withoutTexts;
                passedOn = text;
            } else {
                const fed = wordsWithInput(activeToks, text);
                if (fed) activeToks = fed;
                else if (runsItsInput(activeToks, posix)) markUnread();
                else markUncertain();
            }
        }
        const groupBefore = index > 0 && (places[index - 1].endsCompound || units[index - 1].subshells.delta < 0 || units[index - 1].subshells.braces < 0);
        const reader = shellExecutable(activeToks[0] ?? '');
        if (posix && precedingOperator === '|' && echoedBefore !== null && !groupBefore && !echoExpands
            && isCodeReader(reader) && !WRAPPED_SHELLS.has(reader) && readsStdinAsCode(activeToks)) activeToks = wordsWithInput(activeToks, echoedBefore) ?? activeToks;
        if (readsFile && !(activeToks[0] === 'done' || takesInputAsData(activeToks))) markUncertain();
        if (readsWordsFromFile(activeToks) && !takesInputAsData(activeToks)) markUncertain();
        if (readsFile && stdinCode && (activeToks[0] === 'done' || unit.subshells.delta < 0)) markUncertain();
        if (readsFile && readsAround && (/^(?:\}|done|esac|fi)$/.test(activeToks[0] ?? '}') || unit.subshells.delta < 0)) markUnread();
        if (/\$\(|`/.test(unit.text)) {
            const printed = substitutionSpans(unit.text, posix, ctx.memo).map((span) => unit.text.slice(span.start, span.end));
            const codes = [activeToks, ...wrappedCommands(shellExecutable(activeToks[0] ?? ''), activeToks.slice(1))].map((words) => interpreterCode(words, false)?.code);
            if (precedingOperator === '|' && /^g?sed$/.test(shellExecutable(activeToks[0] ?? ''))) codes.push(...collectSedScripts(activeToks, false).scripts);
            if (codes.some((code) => code && printed.some((text) => code.includes(text)))) markUnread();
        }
        namesGitDirectory ||= GIT_DIRECTORY.test(asWritten(source).replace(SKIPPED_PATHS, ' '))
            || (isFind(activeToks[0]) && findInGit(activeToks, unwrapped.cwd, ctx).prints.some((file) => !file.state && !file.home));
        const dynamicAimhoomanState = !FILE_READERS.has(shellExecutable(activeToks[0]))
            && (EXPANDS.test(source) || place.expandedCwd)
            && assigned().state;
        let unitPushedState = redirectInfo.pushedState;
        if (!unitPushedState
            && (mayChangeAimhoomanState(activeToks, source, unwrapped.cwd, posix, ctx) || dynamicAimhoomanState)) {
            commands.push({ verb: 'aimhooman-state', cwd: unwrapped.cwd });
            unitPushedState = true;
        }
        const carries = (word) => /^\$(?:[@*0-9]|\{[@*0-9][^{}]*\})$/.test(word)
            || assigned().valueOf(/^\$(?:([A-Za-z_]\w*)|\{([A-Za-z_]\w*)[^{}]*\})$/.exec(word)?.slice(1).find(Boolean)) === null;
        const spreads = (word) => carries(word) && (/^\$\{?(?:[@*]|\w+\[[@*]\])/.test(word)
            || (assigned().carriesBlank && (cutWhere(ctx).all
                || (/^\$\{?\d/.test(word) ? cutWhere(ctx).positional : cutWhere(ctx).names.has(/[A-Za-z_]\w*/.exec(word)?.[0])))));
        const leftOfAimhooman = posix && (AIMHOOMAN_LAUNCHERS.has(shellExecutable(activeToks[0])) ? activeToks : activeToks.slice(0, 1))
            .find((word) => leavesAimhooman(word, assigned));
        if (leftOfAimhooman) commands.push({ verb: 'aimhooman', subcommand: leftOfAimhooman, profile: null, dynamic: true, cwd: unwrapped.cwd });
        const handsAimhooman = (words, strict) => posix && words.some(carries) && assigned().carriesAimhooman
            && (assigned().carriesLoosening || words.some((word) => LOOSENING_WORD.test(word))
                || (strict && words.filter((word) => /[$`*?[{]/.test(word)).length > 1));
        if (AIMHOOMAN_LAUNCHERS.has(shellExecutable(activeToks[0])) && handsAimhooman(activeToks.slice(1), true)) {
            commands.push({ verb: 'aimhooman', subcommand: activeToks.slice(1).find(carries), profile: null, dynamic: true, cwd: unwrapped.cwd });
        }
        const byName = namedWords(activeToks, assigned);
        for (const words of byName.some((word, at) => word !== activeToks[at]) ? [activeToks, byName] : [activeToks]) {
            const admin = aimhoomanInvocation(words, { posix });
            if (admin) commands.push({ verb: 'aimhooman', ...admin, cwd: unwrapped.cwd });
        }
        let commandPathDialectUncertain = place.pathDialectUncertain
            || unwrapped.pathDialectUncertain;
        let commandTargetUncertain = targetLost || place.targetUncertain || unwrapped.targetUncertain;
        let commandExplicitTargetOption = unwrapped.explicitTargetOption;
        if (!isGitExecutable(activeToks[0]) && unwrapped.assignments.some(takesHooksAway)) {
            commands.push({ verb: 'aimhooman-hooks', cwd: unwrapped.cwd });
        }
        inLoop ||= activeToks[0] === 'done';
        const nested = nestedShellPayload(activeToks, posix);
        if (nested !== null) {
            const nestedStartupTargetUncertain = nestedShellStartupTargetUncertain(activeToks, posix);
            const outerTargetEnvironmentRisk = hasCrossTargetEnvironmentRisk(environmentRisk, 'git');
            const code = posix && activeToks.includes(nested) ? spellArguments(nested, activeToks.slice(activeToks.indexOf(nested) + 2), ctx) : nested;
            const parsed = parseGitWithContext(code, unwrapped.cwd, { environment: environmentRisk }, ctx);
            commit ||= parsed.commit;
            noVerify ||= parsed.noVerify;
            bypassHooks ||= parsed.bypassHooks || environmentRisk.length > 0;
            uncertainShell = true;
            loose.uncertain = true;
            pipesBelow ||= Boolean(parsed.pipesIntoCode || parsed.pipesBelow);
            const unread = parsed.opaqueCommitHiding && !parsed.shapeOnly;
            loose.opaque ||= parsed.opaqueCommitHiding || Boolean(parsed.unreadable);
            loose.sink ||= parsed.opaqueSink;
            loose.code ||= unread;
            unreadCode ||= Boolean(parsed.unreadCode);
            if (parsed.readsAround) notesInput();
            setsAlias ||= Boolean(parsed.setsAlias);
            const given = activeToks.slice(activeToks.indexOf(nested) + 1);
            if (activeToks.includes(nested) && directlyTampersHooks([activeToks[0], ...given], given.join(' '), unwrapped.cwd)) {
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
            for (const candidate of parsed.nestedMutations || []) nestedMutations.push(inherit(candidate));
            for (const item of parsed.started ?? []) started.push(item);
            sawAdd ||= parsed.addPaths.length > 0;
            unreadable ||= parsed.unreadable;
            prefixRisk ||= parsed.prefixRisk;
            prefixHooksRisk ||= parsed.prefixHooksRisk;
            hooksRenewed ||= Boolean(parsed.hooksRenewed);
            if (!parsed.commit) {
                const positional = nestedShellArgumentCommitInvocation(activeToks, nested, unwrapped.cwd);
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
        const printfName = printfVariable(activeToks);
        if (printfName !== null) {
            for (const risk of assignmentRiskNames([`${printfName}=<unseen>`])) persistentEnvironmentRisk.add(risk);
            if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(printfName)
                || COMMAND_ENVIRONMENT.has(printfName)
                || gitConfigEnvName(printfName)) {
                commands.push(unreadableCommand(place.cwd));
            }
        }
        if (SHELL_CONTROL_DECLARATIONS.has(activeToks[0])) continue;
        if (activeToks.some((word) => /^[<>]\(/.test(word))
            && activeToks.some((word) => isCodeReader(shellExecutable(word)))) markUnread();
        if (readsStdinAsCode(activeToks) || (!posix && runsItsInput(activeToks, posix))) stdinCode = true;
        if (runsItsInput(activeToks, posix) || (precedingOperator === '|' && readsAround && functions.has(activeToks[0]))) notesInput();
        const pipedText = precedingOperator === '|' ? echoedBefore : null;
        const pipedFiles = precedingOperator === '|' ? filesBefore : null;
        const pipedWhole = filesWhole && !groupBefore;
        const written = writtenScript(activeToks, source, unwrapped.cwd, passedOn ?? pipedText, posix, ctx.memo);
        if (written) {
            for (const path of written.paths) {
                writtenFiles.set(path, `${writtenFiles.get(path) ?? ''}\n${written.text}`);
                rewritten.delete(path);
            }
        } else if (shellExecutable(activeToks[0]) === 'tee') {
            for (const word of activeToks.slice(1)) rewritten.add(placeOf(place.cwd, word));
        }
        if (pipedText !== null && pipelineCommandConsumesCode(activeToks, ctx.memo)) {
            const ran = parseGitWithContext(pipedText, unwrapped.cwd, { environment: environmentRisk }, ctx);
            const counts = ran.commands.filter((candidate) => (skipsGitHooks(candidate) || NOTE_VERBS.has(candidate.verb)) && !candidate.dynamic);
            noteStarted(ran);
            mergeGitRun({ ...ran, unreadable: false, commands: counts.filter((candidate) => candidate.verb !== 'commit') }, unwrapped.cwd);
            commands.push(...counts.filter((candidate) => candidate.verb === 'commit'));
            if (!ran.unreadCode && !ran.commands.some((candidate) => candidate.unreadable) && !groupBefore && !echoExpands) opened.add(index);
        }
        const fed = stdinScript(activeToks, source, pipedFiles, posix, ctx.memo);
        if (fed) {
            const paths = unwrapped.cwd === place.cwd ? fed.paths : fed.paths.map((path) => resolveShellPath(place.cwd, path));
            commands.push({ verb: 'script', ...fed, fed: true, paths, cwd: unwrapped.cwd });
            if ((fed.paths !== pipedFiles || pipedWhole) && !paths.some(rewrittenHere)) opened.add(index);
        }
        const unitExec = shellExecutable(activeToks[0]);
        const relays = unitExec === 'cat' || unitExec === 'tee';
        echoExpands = expandsOutsideQuotes(unit.text, ctx.memo) || (relays && pipedText !== null && echoExpands);
        echoedBefore = printedText(activeToks, posix) ?? passedOn ?? (relays ? pipedText : null);
        const relayed = STDIN_RELAYS.has(unitExec) ? inputRedirectTargets(source, { escape: posix, memo: ctx.memo }) : [];
        const catFiles = unitExec === 'cat'
            ? [...activeToks.slice(1).filter((word) => !word.startsWith('-')), ...relayed]
            : relayed;
        filesBefore = catFiles.length ? catFiles : unitExec === 'cat' || unitExec === 'tee' ? pipedFiles : null;
        filesWhole = (unitExec === 'cat' || unitExec === 'tee') && (catFiles.length > 0 || pipedWhole)
            && !activeToks.slice(1).some((word) => INPUT_NAME.test(word));
        const unescapedHead = unescapeNonPosix(activeToks[0] ?? '', posix);
        const dynamicName = commandWordExpands(unescapedHead, posix);
        if (activeToks.length < 2 && !dynamicName) {
            const script = activeToks.length ? executedScript(activeToks, posix) : null;
            if (script) {
                const { packageDir, ...scriptInfo } = script;
                const scriptCwd = packageDir ? resolveShellPath(unwrapped.cwd, packageDir) : unwrapped.cwd;
                commands.push({ verb: 'script', ...scriptInfo, cwd: scriptCwd });
            }
            if (!posix && activeToks.length && (
                /^%[^%\s]+%$|^![^!\s]+!$|^%%?(?:~[a-z$]*)?[a-z0-9]$/i.test(unescapedHead)
                || /^\s*(?:&\s*)?\(/.test(unit.text)
            )) {
                markUncertain();
                unreadCode = true;
                prefixRisk = true;
            }
            if (activeToks.length && (!READ_ONLY_SHELL_COMMANDS.has(shellExecutable(unescapedHead)) || unitRedirects.length > 0)) {
                prefixIndexMutationRisk ||= !onlyReads(activeToks) && commandMayReplaceIndex(activeToks, source);
                prefixHooksRisk ||= prefixTouchesHooks(activeToks, source, unwrapped.cwd);
                if (!redirectInfo.pushedHooks && directlyTampersHooks(activeToks, source, unwrapped.cwd)) {
                    commands.push({ verb: 'aimhooman-hooks', cwd: unwrapped.cwd });
                }
                prefixRisk = true;
                if (extensionTokens) policyTransitionRisk = true;
            }
            continue;
        }
        const g0 = activeToks[0];
        const unescapedG0 = unescapedHead;
        const execName = shellExecutable(unescapedG0);
        const targetEnvironmentRisk = hasCrossTargetEnvironmentRisk(environmentRisk, unescapedG0);
        if (dynamicName || !isGitExecutable(unescapedG0)) {
            const unescapedUnit = posix ? unit.text : unescapeNonPosix(unit.text, false);
            const nonPosixEval = !posix && ['iex', 'invoke-expression', 'icm', 'invoke-command'].includes(execName);
            const launcherShell = !posix && (
                activeToks.slice(1).some((word) => {
                    const program = shellExecutable(unescapeNonPosix(word, false));
                    return WRAPPED_SHELLS.has(program) || WINDOWS_SHELLS.has(program) || program === 'wsl';
                })
                || activeToks.slice(1).some((word) => /^[-/](?:e|ec|en|enc|encodedcommand|c|command)(?::|$)/i.test(unescapeNonPosix(word, false)))
            );
            const launcherRisk = runsUnreadGit(unescapedUnit, ctx.memo)
                || launcherShell
                || /--no-veri(?:fy?)?(?![\w-])|\bhookspath\b|\baimhooman\b|\.git(?:[/\\]|$)|\.aimhooman\.json/i.test(unescapedUnit)
                || activeToks.slice(1).some((word) => /^[$%!]/.test(unescapeNonPosix(word, false)));
            const nonPosixLauncher = !posix && (
                (['start-process', 'saps', 'start', 'start-job', 'sajb', 'start-threadjob'].includes(execName)
                    && (launcherRisk || /\.(?:ps1|bat|cmd|sh)\b/i.test(unescapedUnit)))
                || (execName === 'call' && launcherRisk)
            );
            const nonPosixDynamicCommand = !posix && (
                /^%[^%\s]+%$|^![^!\s]+!$|^%%?(?:~[a-z$]*)?[a-z0-9]$/i.test(unescapedG0)
                || unescapedG0.startsWith('(')
                || /^\s*(?:&\s*)?\(/.test(unit.text)
                || (unescapedG0 === '&' && activeToks.length > 1 && /^[($%!]/.test(unescapeNonPosix(activeToks[1], false)))
            );
            const nonPosixMutator = !posix && (
                CURRENT_SHELL_MUTATORS.has(execName)
                || ['set-alias', 'sal', 'new-alias', 'nal', 'function'].includes(execName)
                || (SOURCES_A_FILE.has(execName) && activeToks.slice(1).some((word) => /[$%!(`]/.test(word)))
            );
            const nonPosixNestedEval = !posix && !NON_EXECUTING_COMMANDS.has(execName)
                && activeToks.some((word) => /^(?:iex|invoke-expression|icm|invoke-command)$/i.test(unescapeNonPosix(word, false)));
            if (CURRENT_SHELL_MUTATORS.has(execName) || nonPosixEval || nonPosixLauncher || nonPosixDynamicCommand || nonPosixMutator || nonPosixNestedEval) markUncertain();
            if ((execName === 'eval' && activeToks.some((word) => EXPANDS.test(word)))
                || nonPosixEval || nonPosixLauncher || nonPosixDynamicCommand || nonPosixMutator || nonPosixNestedEval) {
                unreadCode = true;
                prefixRisk = true;
            }
            const word = dynamicName ? expandedWordRuns(activeToks, assigned, unwrapped.cwd, wordReads, ctx, posix) : null;
            for (const note of word?.notes ?? []) commands.push({ ...note, cwd: unwrapped.cwd });
            const indirect = indirectCommitInvocation(activeToks, unwrapped.cwd, posix)
                || interpretedCommitInvocation(activeToks, unwrapped.cwd)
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
            if (!dynamicName && !NON_EXECUTING_COMMANDS.has(execName)
                && !REMOTE_COMMAND_DRIVERS.has(execName)) {
                const args = activeToks.slice(1);
                const winPayload = windowsShellPayload(execName, args, posix);
                const winUndecodable = !winPayload && hasUndecodablePowerShellEncodedCommand(execName, args, posix);
                const handledWindowsShell = WINDOWS_SHELLS.has(execName) && (Boolean(winPayload) || winUndecodable);
                const wholeLine = ['eval', 'parallel', 'tmux', 'trap', 'watch', ...(!posix ? ['iex', 'invoke-expression', 'icm', 'invoke-command'] : [])].includes(execName)
                    || (/^pnp[mx]$/.test(execName) && args.some((word) => /^(?:-c$|--(?:config\.)?shell-(?:mode|emulator)\b)/.test(word)));
                const texts = handledWindowsShell ? [] : args.flatMap((word, idx) => {
                    if (!/\s/.test(word)) return [];
                    if (wholeLine || SHELL_LINE_OPTION.test(args[idx - 1] ?? '')) return [word];
                    const attached = /^(?:-\w*c=?|--(?:call|cmd|command)=|\+)/.exec(word);
                    return attached ? [word.slice(attached[0].length)] : [];
                });
                const rest = execName === 'parallel' ? args.filter((word) => !/^::::?\+?$/.test(word)) : args;
                const at = rest.findIndex((word) => {
                    const plain = unescapeNonPosix(word, posix);
                    return isGitExecutable(plain)
                        || WRAPPED_SHELLS.has(shellExecutable(plain))
                        || WINDOWS_SHELLS.has(shellExecutable(plain));
                });
                if (!handledWindowsShell && at >= 0) texts.unshift(rest.slice(at).map(quoteShellWord).join(' '));
                if (runsItsInput(runnersCommand(execName, args))) notesInput();
                const fedByWrapper = at >= 0 && WRAPPED_SHELLS.has(shellExecutable(rest[at])) && !['parallel', 'xargs'].includes(execName)
                    ? stdinScript(rest.slice(at), source, pipedFiles, posix, ctx.memo)
                    : null;
                if (fedByWrapper) {
                    commands.push({ verb: 'script', ...fedByWrapper, fed: true, cwd: unwrapped.cwd });
                    if ((fedByWrapper.paths !== pipedFiles || pipedWhole) && !fedByWrapper.paths.some(rewrittenHere)) opened.add(index);
                }
                if (handsAimhooman(rest, false)) {
                    commands.push({ verb: 'aimhooman', subcommand: rest.find(carries), profile: null, dynamic: true, cwd: unwrapped.cwd });
                }
                const byNameRest = namedWords(rest, assigned);
                const adminAt = byNameRest.flatMap((word, idx) => (
                    namesAimhooman(unescapeNonPosix(word, posix))
                        && !NON_EXECUTING_COMMANDS.has(shellExecutable(unescapeNonPosix(byNameRest[idx - 1] ?? '', posix)))
                        && !DIRECTORY_OPTION.test(unescapeNonPosix(byNameRest[idx - 1] ?? '', posix)) ? [idx] : []
                ));
                adminAt.forEach((from, next) => {
                    const admin = aimhoomanInvocation(byNameRest.slice(from, adminAt[next + 1]), { adjacent: true, posix });
                    if (admin) commands.push({ verb: 'aimhooman', ...admin, cwd: unwrapped.cwd });
                });
                for (const commandItem of wrappedCommands(execName, args)) texts.push(commandItem.map(quoteShellWord).join(' '));
                if (SHELL_CODE_PROGRAMS.has(execName)) {
                    texts.push(...args.flatMap((word) => /^SHELL=([^]*\s[^]*)$/.exec(word)?.[1] ?? []));
                }
                for (const text of [...texts]) {
                    const escaped = commandEscapes(text);
                    if (escaped !== text) texts.push(escaped);
                }
                const expands = args.findIndex((word) => (posix ? /[$`]/ : /\$/).test(word));
                if (!handledWindowsShell && expands >= 0) {
                    const [, ...after] = wholeCommandWord(args.slice(expands), posix);
                    const ran = parseGitWithContext(['git', ...after].map(quoteShellWord).join(' '), unwrapped.cwd, { posix }, ctx);
                    mergeGitRun({ commands: guardTamperNotes(ran) }, unwrapped.cwd);
                }
                if (winPayload) {
                    const ran = parseGitWithContext(winPayload, unwrapped.cwd, { posix: false, environment: environmentRisk }, ctx);
                    noteStarted(ran, { posix: false });
                    if (ran.unreadCode) unreadCode = true;
                    if (ran.stdinCode) stdinCode = true;
                    if (ran.uncertainShell) markRead();
                    for (const nestedCandidate of ran.nestedMutations ?? []) {
                        nestedMutations.push({ ...nestedCandidate, targetUncertain: true });
                    }
                    mergeGitRun({
                        ...ran,
                        unreadable: false,
                        commands: ran.commands.filter((candidate) => (
                            !candidate.dynamic && (
                                skipsGitHooks(candidate)
                                || NOTE_VERBS.has(candidate.verb)
                                || candidate.unreadable
                                || (isProtectedMutation(candidate) && !gitReadOnlyRefCommand(candidate.verb, candidate.args || []))
                            )
                        )),
                    }, unwrapped.cwd);
                } else if (winUndecodable) {
                    markUncertain();
                    unreadCode = true;
                    commands.push(unreadableCommand(unwrapped.cwd));
                }
                const program = interpreterCode(activeToks, true, posix);
                const makefile = program && SHELL_CODE_PROGRAMS.has(execName) ? { inline: [program.code] } : null;
                if (program && !makefile && CODE_RUNS_COMMANDS.test(program.code)) {
                    texts.push(...embeddedGitTexts([program.code, ...program.rest].join(' ')));
                }
                const script = executedScript(activeToks, posix);
                if (script) {
                    const { packageDir, ...scriptInfo } = script;
                    const scriptCwd = packageDir ? resolveShellPath(unwrapped.cwd, packageDir) : unwrapped.cwd;
                    commands.push({ verb: 'script', ...scriptInfo, ...makefile, fed: SOURCES_A_FILE.has(execName), cwd: scriptCwd });
                }
                const envForRun = execName === 'trap' ? unique([...environmentRisk, ...namedRisks()]) : environmentRisk;
                const paths = ['fd', 'fdfind', 'parallel', 'xargs'].includes(execName) ? ['{}'] : [];
                for (const text of texts) {
                    const ran = parseGitWithContext(text, unwrapped.cwd, { environment: envForRun }, ctx);
                    noteStarted(ran, { paths });
                    const counts = ran.commands.filter((candidate) => (
                        (skipsGitHooks(candidate) || NOTE_VERBS.has(candidate.verb)) && !candidate.dynamic
                    ) || (wholeLine && candidate.unreadable));
                    const commits = throughProgram ? counts.filter((candidate) => candidate.verb === 'commit') : [];
                    for (const mark of ['noVerify', 'bypassHooks', 'hooksPathOverride']) {
                        if (commits.some((candidate) => candidate[mark])) throughProgram[mark] = true;
                    }
                    mergeGitRun({ ...ran, unreadable: false, commands: counts.filter((candidate) => !commits.includes(candidate)) }, unwrapped.cwd);
                }
            } else if (dynamicName && !indirect) {
                if (word.payload !== null) {
                    const ran = parseGitWithContext(word.payload, unwrapped.cwd, { environment: environmentRisk }, ctx);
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
                    markUncertain();
                    commands.push(unreadableCommand(unwrapped.cwd));
                }
            }
            if ((!READ_ONLY_SHELL_COMMANDS.has(execName) || unitRedirects.length > 0)
                && !PASSTHROUGH_PREFIX_EXECUTORS.has(execName)) {
                prefixIndexMutationRisk ||= !onlyReads(activeToks) && commandMayReplaceIndex(activeToks, source);
                prefixHooksRisk ||= prefixTouchesHooks(activeToks, source, unwrapped.cwd);
                if (!redirectInfo.pushedHooks && directlyTampersHooks(activeToks, source, unwrapped.cwd)) {
                    commands.push({ verb: 'aimhooman-hooks', cwd: unwrapped.cwd });
                }
                prefixRisk = true;
                if (extensionTokens) policyTransitionRisk = true;
                if (CURRENT_SHELL_MUTATORS.has(execName) || definesFunction) targetLost = true;
            }
            continue;
        }
        let i = 1;
        let cwd = unwrapped.cwd;
        let commandBypass = environmentRisk.length > 0;
        let commandHooksPathOverride = environmentRisk.some(gitConfigEnvName);
        let commandTargetEnvironmentRisk = targetEnvironmentRisk;
        let aliasResolutionRisk = !canResolveGitAlias(unescapedG0);
        let inlineAliasRisk = false;
        let commandConfigIncludeRisk = false;
        let unknownGlobalOption = false;
        let unseenConfig = null;
        let literalPathspecs = persistentLiteralPathspecs
            || unwrapped.assignments.some((entry) => /^GIT_LITERAL_PATHSPECS=(?!$|0$|false$|no$|off$)/i.test(entry));
        const configRuns = [];
        let workTree = null;
        const setting = (rawText, fromEnvironment = false) => {
            const text = unescapeNonPosix(rawText, posix);
            const key = text.split('=', 1)[0];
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
        while (i < activeToks.length && unescapeNonPosix(activeToks[i], posix).startsWith('-')) {
            const option = unescapeNonPosix(activeToks[i], posix);
            if (option === '-C' && activeToks[i + 1]) {
                const target = unescapeNonPosix(activeToks[i + 1], posix);
                commandExplicitTargetOption = true;
                commandTargetUncertain ||= shellPathHasExpansion(target);
                commandPathDialectUncertain ||= shellPathIsAmbiguous(target);
                cwd = resolveShellPath(cwd, target);
                i += 2;
            } else if (option.startsWith('-C') && option.length > 2) {
                commandExplicitTargetOption = true;
                const target = option.slice(2);
                commandTargetUncertain ||= shellPathHasExpansion(target);
                commandPathDialectUncertain ||= shellPathIsAmbiguous(target);
                cwd = resolveShellPath(cwd, target);
                i += 1;
            } else if (option === '-c' && activeToks[i + 1]) {
                setting(activeToks[i + 1]);
                i += 2;
            } else if (option.startsWith('-c') && option.length > 2) {
                setting(option.slice(2));
                i += 1;
            } else if (option === '--config-env' && activeToks[i + 1]) {
                setting(activeToks[i + 1], true);
                i += 2;
            } else if (option.startsWith('--config-env=')) {
                setting(option.slice('--config-env='.length), true);
                i += 1;
            } else if (option === '--git-dir' && activeToks[i + 1]) {
                const target = unescapeNonPosix(activeToks[i + 1], posix);
                commandExplicitTargetOption = true;
                commandTargetUncertain ||= shellPathHasExpansion(target);
                commandPathDialectUncertain ||= shellPathIsAmbiguous(target);
                const gitDir = resolveShellPath(cwd, target);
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
            } else if (option === '--work-tree' && activeToks[i + 1]) {
                commandExplicitTargetOption = true;
                commandTargetUncertain = true;
                workTree = unescapeNonPosix(activeToks[i + 1], posix);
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
            } else if (option === '--literal-pathspecs') {
                literalPathspecs = true;
                i += 1;
            } else if (option === '--no-literal-pathspecs') {
                literalPathspecs = false;
                i += 1;
            } else if (GIT_GLOBAL_VALUE_OPTIONS.has(option)) {
                i += 2;
            } else {
                unknownGlobalOption ||= !GIT_GLOBAL_OPTIONS.has(option.split('=', 1)[0]);
                i += 1;
            }
        }
        gitCwds.add(cwd);
        const commandConfigRisk = commandConfigIncludeRisk
            || environmentRisk.some((name) => name === 'GIT_DIR' || name === 'XDG_CONFIG_HOME' || /^GIT_CONFIG(?:_.*)?$/.test(name));
        if (unseenConfig) {
            commands.push({
                verb: 'unknown',
                subcommand: activeToks[i] ?? '',
                args: activeToks.slice(i + 1),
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
                subcommand: activeToks[i] ?? '',
                args: activeToks.slice(i + 1),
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
        if (i >= activeToks.length) {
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
        const verb = gitVerb(unescapeNonPosix(activeToks[i], posix));
        const verbArgs = activeToks.slice(i + 1);
        const outputs = [...gitWrites(verb, verbArgs, posix), ...(workTree ? [workTree] : [])];
        if ((outputs.length && directlyTampersHooks(['rm', ...outputs], outputs.join(' '), cwd))
            || (environmentRisk.includes('GIT_WORK_TREE') && (assigned().paths || assigned().workTree))) {
            commands.push({ verb: 'aimhooman-hooks', cwd });
        }
        commandBypass ||= gitCommandMayBypassRefGuard(verb, verbArgs, posix);
        if (passedOn !== null && verb !== 'commit' && (GIT_REF_MUTATION_COMMANDS.has(verb) || verb === 'fast-import')
            && !/(?:^| )(?:-F ?|--file[ =])-(?: |$)/.test(verbArgs.join(' '))) markUncertain();
        if (gitIndexMutationRisk(verb, verbArgs, posix)) sawAdd = true;
        const gitRun = [
            gitRunPayload(verb, verbArgs, posix),
            ...configRuns,
            ...environmentCommands(unwrapped.assignments),
        ].filter((text) => text !== null);
        const ran = gitRun.length ? parseGitWithContext(gitRun.join('\n'), cwd, { posix, environment: environmentRisk }, ctx) : null;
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
            const commitOptions = inspectCommitOptions(verbArgs, { posix });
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
                ...(literalPathspecs ? { literalPathspecs: true } : {}),
            });
            policyTransitionRisk ||= raisesPolicyTransitionRisk(verb, verbArgs, posix);
        } else if (verb === 'add') {
            const paths = verbArgs.map((t) => unescapeNonPosix(t, posix)).filter((t) => !t.startsWith('-'));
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
                ...(literalPathspecs ? { literalPathspecs: true } : {}),
            });
            sawAdd = true;
        } else if (verb === 'config') {
            const readsOnly = () => {
                const parsed = parseGitConfigArgs(verbArgs, posix);
                return parsed.leadingReadOnlyFlag || GIT_CONFIG_READONLY_SUBCOMMANDS.has(parsed.subcommand);
            };
            if (gitConfigMayMutate(verbArgs, posix) || (posix && verbArgs.some(spreads) && assigned().carriesHooks && !readsOnly())) {
                prefixRisk = true;
                const risk = gitConfigHookRisk(verbArgs, activeToks, source, cwd, posix, ctx);
                const { subcommand, positionals } = parseGitConfigArgs(verbArgs, posix);
                const key = positionals[subcommand ? 1 : 0];
                setsAlias ||= key === undefined || dynamicConfigKey(key)
                    || positionals.some((word) => /^(?:alias|include(?:if)?)(?:\.|$)/i.test(word));
                const dynamicHookConfig = (verbArgs.some((arg) => /[$`]/.test(arg)) && assigned().hooks)
                    || (dynamicConfigKey(key) && assigned().namesHooksPath);
                prefixHooksRisk ||= risk.touches || dynamicHookConfig;
                if (risk.tampers || dynamicHookConfig) commands.push({ verb: 'aimhooman-hooks', cwd });
                if (!unitPushedState && gitConfigStateRisk(verbArgs, cwd, ctx, posix)) {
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
            policyTransitionRisk ||= raisesPolicyTransitionRisk(verb, verbArgs, posix);
        } else if (GIT_POLICY_TRANSITION_COMMANDS.has(verb)
            || GIT_REF_MUTATION_COMMANDS.has(verb)) {
            const skip = hookSkipOptions(verb, verbArgs, ctx, { posix });
            const rewrittenArg = verbArgs.some((arg) => [...arg.matchAll(REWRITTEN_NAME)].some((found) => {
                const value = assigned().valueOf(found[1] ?? found[2] ?? found[3]);
                return value !== undefined && (found[1] !== undefined || value === null || `${value}${arg}`.includes('-'));
            }));
            commands.push({
                verb,
                args: verbArgs,
                cwd,
                rewrittenValue: rewrittenArg,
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
                classification: skip.uncertain || (verb === 'push' && rewrittenArg) ? 'uncertain' : 'mutation',
                ...(literalPathspecs ? { literalPathspecs: true } : {}),
            });
            policyTransitionRisk ||= raisesPolicyTransitionRisk(verb, verbArgs, posix);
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
        if (ran) {
            mergeGitRun(verb === 'submodule'
                ? { ...ran, commands: ran.commands.filter((candidate) => candidate.verb === 'commit' || skipsGitHooks(candidate) || NOTE_VERBS.has(candidate.verb)) }
                : ran, cwd);
        }
    }
    if (second?.over) {
        markUncertain();
        commands.push(unreadableCommand(initialCwd));
    } else if (second) {
        const cut = cutAt ? valuesWritten(command, (value) => value.replace(new RegExp(`[${cutAt.replace(/[\\\]^-]/g, '\\$&')}]+`, 'g'), ' ')).text : command;
        for (const written of unique([second.text, cut])) {
            if (written === command) continue;
            ctx.writtenInSecond = new Set();
            const ran = parseGitNested(written, initialCwd, posix, environment, ctx);
            ctx.writtenInSecond = second.names;
            ctx.writtenOut = known;
            if (ran.pipesIntoCode || (ran.pipesBelow && !pipesBelow)) {
                markUncertain();
                unreadCode ||= ran.unreadCode;
                prefixRisk = true;
            }
            const here = commands.flatMap((candidate, at) => (NOTE_VERBS.has(candidate.verb) ? [] : at));
            const there = ran.commands.filter((candidate) => !NOTE_VERBS.has(candidate.verb));
            const same = here.length === there.length && here.every((at, nth) => commands[at].verb === there[nth].verb);
            for (const [nth, candidate] of (same ? there : []).entries()) {
                if (!skipsGitHooks(candidate)) continue;
                const asWrittenCmd = commands[here[nth]];
                if (!asWrittenCmd.targetUncertain && asWrittenCmd.cwd === candidate.cwd && cutAt === '') commands[here[nth]] = candidate;
                else {
                    for (const mark of ['noVerify', 'bypassHooks', 'hooksPathOverride']) asWrittenCmd[mark] ||= Boolean(candidate[mark]);
                    if (candidate.noVerify && !candidate.noVerifyGuessed) asWrittenCmd.noVerifyGuessed = false;
                }
                if (candidate.verb === 'commit') {
                    noVerify ||= Boolean(candidate.noVerify);
                    bypassHooks ||= Boolean(candidate.bypassHooks);
                }
            }
            mergeGitRun({ gitCwds: ran.gitCwds, commands: guardTamperNotes(ran, true).filter((candidate) => !same || NOTE_VERBS.has(candidate.verb)) }, initialCwd);
        }
    }
    for (const code of posix ? keptSubscripts(command, ctx.memo) : []) {
        const ran = parseGitNested(code, initialCwd, posix, environment, ctx);
        mergeGitRun({ gitCwds: ran.gitCwds, commands: guardTamperNotes(ran, true) }, initialCwd);
    }
    if (posix && ctx.parseDepth === 1 && command.includes('\\')) {
        const spelledOut = command.replace(ESCAPED_CHARACTER, (all, hex, wide, octal) => {
            const char = String.fromCodePoint(parseInt(hex ?? wide ?? octal, octal ? 8 : 16));
            return /[\w./~-]/.test(char) ? char : all;
        });
        if (spelledOut !== command) {
            const ran = parseGitNested(spelledOut, initialCwd, posix, environment, ctx);
            mergeGitRun({ gitCwds: ran.gitCwds, commands: guardTamperNotes(ran, true) }, initialCwd);
        }
    }
    if (posix && !ctx.groupsAreGlobs && withGroupsAsGlobs(command, ctx) !== command) {
        ctx.groupsAreGlobs = true;
        try {
            const ran = parseGitNested(command, initialCwd, posix, environment, ctx);
            mergeGitRun({ gitCwds: ran.gitCwds, commands: guardTamperNotes(ran, true) }, initialCwd);
        } finally {
            ctx.groupsAreGlobs = false;
        }
    }
    if (changedDirectory && definesFunction) loose.code = true;
    if (posix && loose.opaque && !loose.code) {
        loose.code = opensGroupLater(maskSubstitutions(finalCmd, substitutions), ctx.memo);
        unreadCode ||= loose.code;
    }
    unreadCode ||= loose.code && [...runsInput].some((at) => !opened.has(at));
    closeUnit();
    loopRisk.push(...persistentEnvironmentRisk);
    unitRunsLater = definesFunction ? 'function' : inLoop ? [...persistentEnvironmentRisk] : null;
    const indirectCommits = [
        ...pipedShellCommitInvocations(unitCmd, initialCwd, ctx),
        ...calledFunctionCommits(finalCmd, initialCwd, ctx),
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
    const opaqueCommitHiding = (loose.opaque || (loose.redirectOnly && prefixIndexRedirectRisk))
        && (prefixIndexRedirectRisk || !benignReadOnlyPipeline(looseCmd, ctx.memo));
    return {
        commit,
        noVerify,
        bypassHooks,
        uncertainShell: loose.uncertain,
        hiddenCode: loose.sink,
        unreadCode,
        readsAround,
        setsAlias,
        pipesIntoCode,
        pipesBelow,
        shapeOnly: loose.opaque && !loose.code && !prefixHooksRisk && !prefixIndexMutationRisk && !pipesIntoGitViaXargs(looseCmd, ctx.memo)
            && (!namesGitDirectory || (!loose.sink && !containsOpaquePipeLexeme(looseCmd, ctx.memo) && !hasShellControlWord(looseCmd, ctx.memo))),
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
        nestedMutations: nestedMutations.map((candidate) => (
            inEnvironment({ ...candidate, shapeRisk: candidate.shapeRisk || shapeAround(), hiddenCode: candidate.hiddenCode || loose.sink }, functionRisk)
        )),
        started,
    };
}

function readsOnly(run) {
    return !run.opaqueCommitHiding && movesNothing(run);
}

function movesNothing(run) {
    return !run.prefixHooksRisk
        && run.commands.every((candidate) => NOTE_VERBS.has(candidate.verb)
            || (candidate.verb !== 'unknown' && gitReadOnlyRefCommand(candidate.verb, candidate.args || [])));
}

function feedsData(unitText, memo) {
    const words = commandWords(shellWords(unitText.trim(), Infinity, { memo }), unitText, { posix: false, memo }).tokens;
    const program = words[0];
    return Boolean(program) && !isAssignment(program) && !/[$`(]/.test(program) && DATA_ARGUMENT_PROGRAMS.has(shellExecutable(program))
        && redirectTargets(unitText, { memo }).every((target) => target === '/dev/null');
}

function settledSubstitutions(cmd, spans, runs, memo, posix = true) {
    const settled = new Set();
    if (!spans.length || spans.length > 64) return settled;
    let masked = '';
    let at = 0;
    for (const [index, span] of spans.entries()) {
        if (span.inner === null || span.start < at) continue;
        masked += `${cmd.slice(at, span.start)}$AIMHSUB${index}X`;
        at = span.end;
    }
    const units = shellUnits(masked + cmd.slice(at), { memo });
    if (units.length > 2000) return settled;
    for (const [index, span] of spans.entries()) {
        const run = runs[index];
        if (span.kind !== 'command' || !run || !readsOnly(run)) continue;
        if (!posix && runsUnreadGit(unescapeNonPosix(span.inner, false), memo)) continue;
        const holders = units.filter((unit) => unit.text.includes(`$AIMHSUB${index}X`));
        if (holders.length && holders.every((unit) => feedsData(unit.text, memo))) settled.add(index);
    }
    return settled;
}

function unitPlaces(units, initialCwd, posix, uncertain, line, ctx) {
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
    let nothingRan = posix && ctx.parseDepth === 1;
    return units.map((unit, index) => {
        if (here.skippable && !['&&', '|'].includes(precedingOperator)) here.targetUncertain = true;
        const start = startsIn(unit, { ...here });
        Object.assign(here, posix ? { ...start, directoryStack: [...start.directoryStack] } : { cwd: start.cwd });
        const inSubshell = subshellDepth > 0 || unit.subshells.opens > 0;
        subshellDepth = Math.max(0, subshellDepth + unit.subshells.delta);
        const control = commandWords(
            shellWords(withoutRedirections(unit.text.trim(), posix, ctx.memo), Infinity, { escape: posix, memo: ctx.memo }),
            unit.text,
            { posix, memo: ctx.memo },
        );
        const words = [...control.keywords, control.tokens[0]];
        if (words.some((word) => INSIDE_COMPOUND.has(word))) openCompounds ||= 1;
        openCompounds += words.filter((word) => OPENS_COMPOUND.has(word)).length + Math.max(0, unit.subshells.braces);
        definesFunction ||= unit.inFunction;
        const maySkip = control.keywords.length > 0 || openCompounds > 0 || definesFunction;
        const endsCompound = /^\s*(?:\}|(?:done|fi|esac)(?![\w-]))/.test(unit.text);
        if (endsCompound && openCompounds) openCompounds -= 1;
        const unwrapped = unwrapPrefixes(control.tokens, here.cwd, ctx.memo);
        const place = { ...here, precedingOperator, endsCompound, control, unwrapped };
        const unsure = posix
            ? precedingOperator === '||' || precedingOperator === '|' || unit.operator === '|'
            : inSubshell || uncertain || precedingOperator === '&&' || precedingOperator === '||';
        const [name, path] = unwrapped.tokens;
        const surely = nothingRan && name === 'cd' && unwrapped.tokens.length === 2 && isDirectory(directoryAfter(here.cwd, path));
        const said = line.slice(unit.start, units[index + 1]?.start);
        place.changesDirectory = applyDirectoryChange(
            here,
            unwrapped.tokens,
            unwrapped,
            surely ? '&&' : unit.operator,
            unsure,
            !posix && inSubshell,
            said,
            ctx,
            posix,
        );
        nothingRan &&= place.changesDirectory && surely;
        if (place.changesDirectory && posix) {
            here.skippable ||= precedingOperator === '&&' && !surely;
            here.targetUncertain ||= maySkip;
        }
        precedingOperator = unit.operator;
        return place;
    });
}

function expandedWordRuns(rawTokens, assigned, cwd, reads, ctx, posix = true) {
    const read = (text) => {
        const key = `${cwd}\0${posix ? '1' : '0'}\0${text}`;
        if (!reads.has(key)) {
            if (reads.size >= 32) reads.clear();
            reads.set(key, parseGitWithContext(text, cwd, { posix }, ctx));
        }
        return reads.get(key);
    };
    const tokens = wholeCommandWord(rawTokens, posix);
    const word = tokens[0];
    const args = tokens.slice(1);
    const notes = [];
    const payload = nestedShellPayload(['sh', ...args], posix);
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
    if (!commandWordExpands(word, posix) && !/^(?:git(?:\.exe)?|aimhooman(?:\.[a-z]+)?)$/i.test(word.slice(word.lastIndexOf('/') + 1))) {
        return { mayRunGit: false, notes, payload: null };
    }
    if (/(?:^|[^a-z])aimhooman(?![a-z])/i.test(word)) {
        const admin = aimhoomanInvocation(['aimhooman', ...args], { posix });
        if (admin) notes.push({ verb: 'aimhooman', ...admin });
    }
    const launched = ctx.writtenOut.has(/^\$\{?([A-Za-z_]\w*)\}?$/.exec(word)?.[1]) ? -1 : args.findIndex((tok) => namesAimhooman(unescapeNonPosix(tok, posix)));
    if (launched >= 0 && !DIRECTORY_OPTION.test(unescapeNonPosix(args[launched - 1] ?? '', posix))) {
        const admin = aimhoomanInvocation(args.slice(launched), { adjacent: true, posix });
        if (admin) notes.push({ verb: 'aimhooman', ...admin });
    }
    if (/\$(?:[@*0-9]|\{[#!]?[@*0-9])/.test(word)) return anyProgram();
    const plain = word.replace(/\$\{[^{}]*\}/g, '$');
    if (/[*?]/.test(plain) || inOrder(plain, [/\[/, /\]/]) || inOrder(plain, [/\{/, /,|\.\./, /\}/])) return anyProgram();
    if (/(?:^|[^a-z])git(?![a-z])/i.test(word)) {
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
    if (!args.length) return result(posix && /^[$`]/.test(word));
    const ran = asGit();
    const cleanArgs = posix ? args : args.map((token) => unescapeNonPosix(token, false));
    if (!cleanArgs.some((token) => token.startsWith('-') || mayExpandToOption(token, posix))) return result(false);
    if (cleanArgs.some((token, index) => (
        (cleanArgs[index - 1] === '-c' && /^core\.hookspath=/i.test(token)) || /^--config-env=core\.hookspath=/i.test(token)
    ))) return result(true);
    return result(ran.commands.some((candidate) => (
        (candidate.verb !== 'unknown' && isProtectedMutation(candidate)
            && (candidate.noVerify || candidate.bypassHooks || candidate.hooksPathOverride
                || (!posix && candidate.expansionMaySkipHooks)))
        || (!posix && candidate.verb === 'unknown'
            && cleanArgs.some((token) => /^--no-veri(?:fy?)?$/.test(token) || mayExpandToOption(token, false)))
    )));
}

function pipedShellCommitInvocations(source, initialCwd, ctx) {
    const units = shellUnits(source, { memo: ctx.memo });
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
    const uncertainSyntax = hasUncertainShellSyntax(source, { memo: ctx.memo });
    const commands = units.map((unit) => {
        const precedingOperator = previousOperator;
        previousOperator = unit.operator;
        const subshellState = shellSubshellState(unit.text, ctx.memo);
        const unitInSubshell = subshellDepth > 0 || subshellState.opens > 0;
        const directoryExecutionUncertain = unitInSubshell
            || uncertainSyntax
            || precedingOperator === '&&'
            || precedingOperator === '||';
        subshellDepth = Math.max(0, subshellDepth + subshellState.delta);
        const words = shellWords(unit.text.trim(), Infinity, { memo: ctx.memo });
        updatePersistentEnvironment(words, persistentEnvironmentRisk);
        const parsedCommand = unwrapCommand(words, dirState.cwd, ctx.memo);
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
            ctx,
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
        if (end > start && pipelineCommandConsumesCode(commands[end]?.tokens, ctx.memo)) {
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

function calledFunctionCommits(command, initialCwd, ctx) {
    const commits = [];
    const lastCall = new Map();
    for (const call of command.matchAll(/(?:^|[;&\n}])[^\S\n]*([A-Za-z_][A-Za-z0-9_]*)(?=\s|[;&)]|$)/g)) {
        lastCall.set(call[1], call.index + call[0].length - call[1].length);
    }
    let targetChange;
    let marks;
    const definition = new RegExp(SHELL_FUNCTION, 'g');
    for (let match; (match = definition.exec(command));) {
        if ((marks ??= quoting(command, true, ctx.memo))[definition.lastIndex - 1]) continue;
        const close = command.indexOf('}', definition.lastIndex);
        if (close < 0) break;
        const body = command.slice(definition.lastIndex, close);
        definition.lastIndex = close + 1;
        if ((lastCall.get(match[1] ?? match[2]) ?? -1) < close) continue;
        const parsed = parseGitWithContext(body, initialCwd, {}, ctx);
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

function nestedShellArgumentCommitInvocation(tokens, payload, initialCwd) {
    if (!/(?:^|[^A-Za-z0-9_])eval(?:[^A-Za-z0-9_]|$)|\$(?:[@*]|[1-9][0-9]*)/.test(payload)) {
        return null;
    }
    const payloadIndex = tokens.indexOf(payload);
    if (payloadIndex < 0 || payloadIndex === tokens.length - 1) return null;
    return literalCommitDetails(tokens.slice(payloadIndex + 1).join(' '), initialCwd);
}

export {
    GIT_POLICY_INPUT_COMMANDS,
    GIT_POLICY_TRANSITION_COMMANDS,
    GIT_REF_MUTATION_COMMANDS,
    codePieces,
    commandMayTouchHooks,
    commandWords,
    directoryScopes,
    gitCommandMayBypassRefGuard,
    gitConfigHookRisk,
    gitConfigMayMutate,
    gitConfigStateRisk,
    gitExtension,
    gitIndexMutationRisk,
    gitReadOnlyRefCommand,
    gitRunPayload,
    gitSubcommandAt,
    gitVerb,
    gitWrites,
    hasGitCandidate,
    hasUnquotedPipe,
    hookSkipOptions,
    inspectCommitOptions,
    interpreterCode,
    isGuardedCandidate,
    isProtectedMutation,
    knownGit,
    lastNameCanBe,
    lineUnits,
    makefileText,
    nestedShellPayload,
    normalizeAnsiCQuotes,
    normalizeShellLine,
    redirectTargets,
    sedInPlace,
    sedWriteTargets,
    shellExecutable,
    shellPathIsAmbiguous,
    shellUnits,
    shellWords,
    skipsGitHooks,
    stripShellComments,
    substitutionBodies,
    unescapeNonPosix,
    unique,
    unwrapShellControl,
    valuesWrittenIn,
    windowsShellPayload,
    withHereStrings,
    withoutRedirections,
};
