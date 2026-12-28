import { closeSync, openSync, readFileSync, readSync, statSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Script } from 'node:vm';
import { removeTransient } from './atomic-write.mjs';
import { answerBy, childLimit } from './git-environment.mjs';
import { newEngineWithDiagnostics } from './scan.mjs';
import { gitShips, openRepo, stagedEntries } from './gitx.mjs';
import { policyChangeReason } from './policy-change.mjs';
import { applyExclude, patternsForRules } from './exclude.mjs';
import { activeGitHook, installedHooks } from './githooks.mjs';
import { loadConfig } from './state.mjs';
import { visible } from './report.mjs';
import { extractRuleset } from './ruleset-text.mjs';
import { resolvePolicy } from './policy-resolver.mjs';
import { engineForPolicy, resolveStagedPolicy } from './scan-target.mjs';
import { scanEntries } from './scan-session.mjs';
import {
    GIT_POLICY_INPUT_COMMANDS,
    GIT_POLICY_TRANSITION_COMMANDS,
    GIT_REF_MUTATION_COMMANDS,
    commandMayTouchHooks,
    configuredGitRisk,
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
    isGuardedCandidate,
    isProtectedMutation,
    knownGit,
    lineUnits,
    makefileText,
    normalizeShellLine,
    parseGit,
    shellExecutable,
    shellUnits,
    shellWords,
    skipsGitHooks,
    unescapeNonPosix,
    unique,
    unwrapShellControl,
} from './shell-parse.mjs';

// The shell analysis layer lives in shell-parse.mjs; re-export its public
// pieces so this module's import surface is unchanged.
export { parseGit, shellPathIsAmbiguous } from './shell-parse.mjs';

const AGENTS_PATH = join(dirname(fileURLToPath(import.meta.url)), '..', 'AGENTS.md');
const AMBIGUOUS_PATH_REASON =
    'aimhooman cannot map a POSIX-root or tilde target path to the repository that the shell will use; pass an expanded native absolute path or run the Git command from that repository.';
const UNCERTAIN_TARGET_REASON =
    'aimhooman cannot determine the Git operation or repository target after shell expansion or a dynamic directory change; pass a literal absolute path and run the Git operation separately.';
const STATE_REASON =
    'aimhooman keeps its profile, overrides and refused commits in .git/aimhooman; a command may read them, not change them. Ask the user to make that change.';
const UNCLOSED_REASON =
    'aimhooman cannot read this command line to its end: a quote, a $( or a heredoc in it never closes. Close it, or put the text in a file and pass the file.';

// asObject returns v only when it is a plain object; otherwise {}.
// Guards against hostile/malformed hook payloads: JSON.parse('null') yields
// null, and `null.cwd` would throw, crashing the hook.
export function asObject(v) {
    return v && typeof v === 'object' && !Array.isArray(v) ? v : {};
}

function ruleset() {
    try {
        return extractRuleset(readFileSync(AGENTS_PATH, 'utf8'), AGENTS_PATH);
    } catch {
        return 'This repository uses aimhooman: never commit AI session files, secrets, or AI attribution. AI works, hoomans ship.';
    }
}

function enforcementPolicy(repo) {
    const { policy, head } = resolveStagedPolicy(repo);
    return { ...policy, head };
}

// runHook implements `aimhooman hook <event>` for AI coding tool adapters. since is the moment
// on the performance clock from which the host has been waiting: 0 for the command itself.
export async function runHook(args, { since = performance.now(), rawStdin, input } = {}) {
    answer = null;
    const code = await answerHook(args, since, { rawStdin, input });
    // One write, and after the check: a check cut off inside its own write would leave the
    // host with no answer or with two.
    if (answer) emit(answer);
    return code;
}

async function answerHook(args, since, preRead = {}) {
    const event = args[0];
    let input = {};
    let inputError = '';
    if (preRead.input && typeof preRead.input === 'object' && !Array.isArray(preRead.input)) {
        input = preRead.input;
    } else {
        try {
            const [seconds] = hostTime({});
            const timeoutMs = Math.max(1, Math.floor(since + seconds * 800 - performance.now()));
            const raw = preRead.rawStdin !== undefined ? preRead.rawStdin : await readStdin(32 * 1024 * 1024, timeoutMs);
            if (!raw.trim()) {
                inputError = 'the hook payload was empty';
            } else {
                const parsed = JSON.parse(raw);
                if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
                    inputError = 'the hook payload must be a JSON object';
                } else {
                    input = parsed;
                }
            }
        } catch (error) {
            inputError = `the hook payload is not valid JSON (${error.message})`;
            input = {};
        }
    }
    if (event === 'pre-tool-use' && inputError) {
        return emitDecision(
            'deny',
            `aimhooman cannot inspect this tool call because ${inputError}; retry the command so the host sends a complete JSON payload.`
        );
    }
    if (typeof input.cwd === 'string') {
        try {
            process.chdir(input.cwd);
        } catch {
            /* best effort */
        }
    }
    if (event === 'session-start') return hookSessionStart();
    if (event === 'pre-tool-use') {
        // A failed check has no decision to give, and a host runs the tool
        // call on a hook error, so refuse instead. A host also runs it when
        // the hook has not answered in time, so the check has four fifths of
        // that time, is cut off there, and the answer is then a refusal.
        const [seconds, advice] = hostTime(input);
        const late = `aimhooman could not check this command (the check ran out of the ${seconds} seconds its host allows); ${advice}`;
        const deadline = since + seconds * 800;
        let code = 0;
        try {
            // A tool that runs no command has no check to wait for.
            if (!classifyExecutor(toolName(input))) return 0;
            const left = Math.floor(deadline - performance.now());
            if (left < 1) return emitDecision('deny', late);
            answerBy(deadline);
            code = cutOffAfter(left, () => hookPreToolUse(input));
        } catch (error) {
            emitDecision(
                'deny',
                error.code === 'ERR_SCRIPT_EXECUTION_TIMEOUT'
                    ? late
                    : `aimhooman could not check this command (${error.message}); run it in simpler steps.`
            );
        } finally {
            answerBy(Infinity);
        }
        // A Git child stopped at that moment fails into code that takes the failure for an
        // answer, so what a check says after it is not what the repository says.
        if (performance.now() >= deadline) emitDecision('deny', late);
        return code;
    }
    return 0;
}

// vm's timeout stops the JavaScript that is running, wherever it is, which no reading of the
// clock inside a check can do. It skips every finally on its way out, so a process whose
// check was cut off answers and ends, and what the check still had on disk, a place in the
// queue of a lock or a temporary file, is removed here.
const CHECK = Symbol.for('aimhooman.check');
const runCheck = new Script("globalThis[Symbol.for('aimhooman.check')]()");
function cutOffAfter(ms, check) {
    globalThis[CHECK] = check;
    try {
        return runCheck.runInThisContext({ timeout: Math.min(ms, 2 ** 31 - 1) });
    } finally {
        delete globalThis[CHECK];
        removeTransient();
    }
}

// The seconds a host waits for this hook, as the file that registers it says, and what to do
// about a check that does not fit in them. .github/hooks/aimhooman.json passes its number in
// AIMHOOMAN_HOOK_SECONDS, and so does a host file whose timeout was changed. Without it the
// number is the 60 of hooks/hooks.json, or the 5 that a copy of the Copilot file from before
// it passed one gives: its host names the tool in toolName. One commit can need more than
// those 5, and no simpler step is left to it, so that refusal names the file.
function hostTime(input) {
    const simpler = 'run it in simpler steps.';
    const told = Number(process.env.AIMHOOMAN_HOOK_SECONDS);
    if (told > 0 && told < Infinity) return [told, simpler];
    if (input.tool_name !== undefined || input.toolName === undefined) return [60, simpler];
    return [5, 'the hook file here does not pass its timeout: replace it with the current .github/hooks/aimhooman.json from the aimhooman package, which allows 30 seconds.'];
}

export function hookSessionStart() {
    try {
        const repo = openRepo();
        const policy = resolvePolicy(repo, { target: 'worktree' });
        const { engine: eng } = newEngineWithDiagnostics(policy.profile, repo.stateDir);
        const patterns = patternsForRules(eng.rules);
        // Each refresh is housekeeping with its own silent failure, mirroring
        // the pre-tool-use path: a read-only .git/info must not skip the
        // worktree .gitignore refresh below, and neither may decide anything.
        try {
            applyExclude(repo.excludeFile, patterns);
        } catch {
            /* exclude refresh is best effort */
        }
        // A clone that opted into the committed variant gets the same refresh in
        // its worktree .gitignore; every failure degrades silently, same as the
        // exclude write above.
        try {
            if (loadConfig(repo.stateDir).gitignore?.enabled) {
                applyExclude(join(repo.root, '.gitignore'), patterns);
            }
        } catch {
            /* gitignore refresh is best effort */
        }
    } catch {
        /* not a repo; nothing to exclude */
    }
    const ctx = ruleset();
    emit({
        additionalContext: ctx,
        hookSpecificOutput: { hookEventName: 'SessionStart', additionalContext: ctx },
    });
    return 0;
}

function hookPreToolUse(input) {
    aliases.clear();
    const executor = classifyExecutor(toolName(input));
    if (!executor) return 0;
    const rawCommand = command(input, executor);
    if (rawCommand === null) return unknownExecutorShape(input, executor.name);
    const isNonPosix = nonPosixExecutor(executor.name);
    // A POSIX shell reads $'...' with escapes; every check below sees the line
    // with the same quote boundaries the shell does.
    const executorCommand = isNonPosix ? rawCommand : normalizeShellLine(rawCommand);
    // # starts a comment and a backtick a substitution in the POSIX shells; in
    // PowerShell a backtick escapes the character after it, and cmd has neither.
    const rawParsed = parseGit(executorCommand, undefined, { posix: !isNonPosix });
    // What this guard enforces is the user's to change, not the command's it
    // guards: a write into .git/aimhooman, an exception, an uninstall or a
    // weaker profile would let that command decide what passes.
    if (rawParsed.commands.some((candidate) => candidate.verb === 'aimhooman-state')) {
        return emitDecision('deny', STATE_REASON);
    }
    for (const admin of rawParsed.commands.filter((candidate) => candidate.verb === 'aimhooman')) {
        const refusal = adminRefusal(admin, false);
        if (refusal) return emitDecision('deny', refusal);
    }
    const configCommand = rawParsed.commands.find((candidate) => candidate.runsConfigCommand);
    if (configCommand) {
        return emitDecision(
            'deny',
            `aimhooman cannot verify the command Git runs for ${configCommand.runsConfigCommand}: it runs outside the managed hooks and can change them. Run the Git command without that setting.`,
        );
    }
    const scripts = scriptReader();
    const script = scriptHolding(rawParsed.commands, scripts, bypassesInScript);
    if (script) {
        return emitDecision(
            'deny',
            `aimhooman cannot let ${script} run: the Git it runs skips or repoints the hooks, or changes aimhooman's policy. Run what you need from it directly.`,
        );
    }
    if (executorTargetSyntaxUncertain(executor.name, executorCommand, rawParsed)
        && (rawParsed.addPaths.length > 0 || rawParsed.commands.some(isProtectedMutation))) {
        return emitDecision(
            'deny',
            'aimhooman cannot prove a repository target selected with non-POSIX shell syntax; use a direct Git command from that repository.',
        );
    }
    if (rawParsed.commands.some((candidate) => (
        isGuardedCandidate(candidate) && candidate.pathDialectUncertain
    ))) {
        return emitDecision(
            'deny',
            AMBIGUOUS_PATH_REASON,
        );
    }
    const rawTargetEnvironment = rawParsed.commands.find((candidate) => (
        isGuardedCandidate(candidate) && candidate.targetEnvironmentRisk
    ));
    if (rawTargetEnvironment) {
        return emitDecision(
            'deny',
            targetEnvironmentReason(rawTargetEnvironment),
        );
    }
    if (rawParsed.commands.some((candidate) => candidate.unclosed)) return emitDecision('deny', UNCLOSED_REASON);
    if (rawParsed.commands.some((candidate) => (
        isGuardedCandidate(candidate) && candidate.targetUncertain
    ))) {
        return emitDecision(
            'deny',
            UNCERTAIN_TARGET_REASON,
        );
    }
    // A setting already in a config file can hand Git a command that commits,
    // moves refs or repoints the hooks behind an ordinary call such as git log,
    // whatever spells that call (g''it log, $G log). A line that shows no Git
    // call is left alone, and so is git config, the way to fix the setting.
    const checkedConfigCwds = new Set();
    const unquoted = (isNonPosix ? unescapeNonPosix(executorCommand, false) : executorCommand).replace(/['"\\]/g, '');
    const dynamicCommandWord = /(?:^|[;&|(\n])[^\S\n]*[$`]/.test(unquoted);
    if (/(?<![.\w-])git(?!\w)/i.test(unquoted) || dynamicCommandWord) {
        const units = lineUnits(executorCommand, !isNonPosix);
        const repairs = units.length > 0 && units.every((unit) => {
            const words = shellWords(unit.text.trim(), Infinity, { escape: !isNonPosix })
                .map((word) => unescapeNonPosix(word, !isNonPosix));
            if (shellExecutable(words[0] ?? '') !== 'git') return false;
            const subAt = 1 + gitSubcommandAt(words.slice(1));
            if (words[subAt] !== 'config') return false;
            const cfgArgs = words.slice(subAt + 1);
            if (cfgArgs.some((word) => /^-(?:l|e|-list|-get|-edit)/.test(word))) return false;
            return cfgArgs.some((word) => (
                word === '--unset' || word === '--unset-all' || word === 'unset' || word === '--remove-section'
            ));
        });
        const targetCwds = rawParsed.gitCwds?.length
            ? (dynamicCommandWord ? unique([...rawParsed.gitCwds, process.cwd()]) : rawParsed.gitCwds)
            : [process.cwd()];
        for (const targetCwd of targetCwds) {
            if (checkedConfigCwds.has(targetCwd)) continue;
            checkedConfigCwds.add(targetCwd);
            const key = configuredGitRisk(configListing(targetCwd), targetCwd);
            if (key && !(repairs && key !== 'pager.config')) {
                return emitDecision(
                    'deny',
                    `aimhooman cannot verify the command Git config ${key} runs: it commits, moves refs or changes the hooks path. `
                    + `Remove or change that setting (git config --unset ${key}) and retry.`,
                );
            }
        }
    }
    const parsed = resolveGitAliases(rawParsed);
    const { commit, noVerify, addPaths } = parsed;
    const bypassHooks = parsed.bypassHooks;
    const protectedMutation = parsed.commands.some(isProtectedMutation);
    // The project policy is the user's to change, on every profile. It turns an
    // allow into a refusal where this function would allow, so every older refusal
    // and its reason stay as they were.
    // It is asked only where this function would allow, since it starts git.
    const nestedMutations = [];
    let policyVerdict;
    const policyChange = () => {
        policyVerdict ??= {
            reason: policyChangeReason({
                ...parsed,
                nestedMutations,
                started: parsed.started.map((candidate) => (candidate.verb === 'unknown' ? resolveAliasCandidate(candidate) : candidate)).filter(Boolean),
            }, executorCommand, {
                posix: !nonPosixExecutor(executor.name),
                scripts: [...new Map([...scriptsRun(parsed.commands, scripts)].map((run) => [run.parsed, run])).values()],
            }),
        };
        return policyVerdict.reason;
    };
    // No other form of the line would do, so this answer comes before those about its shape.
    if (parsed.commands.some((candidate) => candidate.verb === 'aimhooman-state')) {
        return emitDecision('deny', STATE_REASON);
    }
    if (parsed.commands.some((candidate) => candidate.verb === 'aimhooman-hooks')) {
        return emitDecision(
            'deny',
            'aimhooman enforces policy through Git hooks and Git config; a command may read them, not remove or redirect them. Ask the user to make that change.',
        );
    }
    const tamperScript = scriptHolding(parsed.commands, scripts, (candidate) => candidate.verb === 'aimhooman-hooks');
    if (tamperScript) {
        return emitDecision(
            'deny',
            `aimhooman cannot let ${tamperScript} run: it removes or redirects the managed Git hooks. Run what you need from it directly.`,
        );
    }
    for (const run of scriptsRun(parsed.commands, scripts)) {
        if (run.parsed.hooksRenewed) parsed.hooksRenewed = true;
        if (run.parsed.prefixHooksRisk) parsed.prefixHooksRisk = true;
        if (run.parsed.unreadCode) parsed.unreadCode = true;
        for (const targetCwd of run.parsed.gitCwds ?? []) {
            if (checkedConfigCwds.has(targetCwd)) continue;
            checkedConfigCwds.add(targetCwd);
            const key = configuredGitRisk(configListing(targetCwd), targetCwd);
            if (key) {
                return emitDecision(
                    'deny',
                    `aimhooman cannot verify the command Git config ${key} runs: it commits, moves refs or changes the hooks path. `
                    + `Remove or change that setting (git config --unset ${key}) and retry.`,
                );
            }
        }
    }
    const allowed = () => (policyChange() ? emitDecision('deny', policyChange()) : 0);
    // Git written inside $( ) runs with its hooks, which is no reason to refuse the line;
    // but a commit, a push or a ref update there needs the managed guards in the repository
    // it reaches, and that repository has to be known, as for the same command outside.
    const nestedTargets = new Map();
    for (const found of parsed.nestedMutations ?? []) {
        // A subcommand Git does not ship is an alias or an extension. An alias is read as it is
        // read outside the substitution; an extension is a program like any other that a
        // substitution may run, unless the environment or a git config on the line can have made
        // it an alias.
        let nested = found;
        if (found.verb === 'unknown' && !found.inlineAliasRisk && !found.bypassHooks && !parsed.setsAlias && LITERAL_SUBCOMMAND.test(found.subcommand)) {
            if (!found.environmentRisk?.length && readGitAlias(found.cwd, found.subcommand) === null
                && gitShips(found.subcommand) === false) continue;
            nested = resolveAliasCandidate(found);
            if (!nested) continue;
        }
        nestedMutations.push(nested);
        if (nested.pathDialectUncertain) return emitDecision('deny', AMBIGUOUS_PATH_REASON);
        if (nested.targetEnvironmentRisk) return emitDecision('deny', targetEnvironmentReason(nested));
        if (nested.targetUncertain) return emitDecision('deny', UNCERTAIN_TARGET_REASON);
        if (!isProtectedMutation(nested)) continue;
        if (nested.environmentRisk?.includes('GIT_INDEX_FILE')) return emitDecision('deny', INDEX_FILE_REASON);
        // A literal Git command that skips the hooks never gets here: it counts against the line.
        // An alias that skips them is no different.
        if (nested.verb === 'unknown' || skipsGitHooks(nested)) return emitDecision('deny', unprovableGuardReason(nested));
        // A ref update is refused in the shapes that refuse it on the line: a pipe, a group, a
        // loop, a job, or after hook/policy-transition risk, in the substitution or around it.
        if (nested.verb !== 'commit' && (nested.bypassHooks || nested.environmentRisk?.length
            || nested.shapeRisk || nested.classification === 'uncertain'
            || nested.policyTransitionRisk || nested.prefixHooksRisk || nested.hooksRenewed
            || parsed.prefixHooksRisk || parsed.hooksRenewed)) {
            return emitDecision('deny', referenceUpdateReason(nested.verb));
        }
        try {
            let target = nestedTargets.get(nested.cwd);
            if (!target) {
                const opened = openRepo(nested.cwd);
                target = { repo: opened, profile: enforcementPolicy(opened).profile, hooks: installedHooks(opened), receiver: undefined };
                nestedTargets.set(nested.cwd, target);
            }
            // A substitution is shell nesting, which strict does not verify.
            if (target.profile === 'strict') {
                return emitDecision('deny', nested.verb === 'commit' ? STRICT_NESTING_REASON : referenceUpdateReason(nested.verb));
            }
            const missing = missingGuards(nested.verb, target.hooks);
            if (missing.length) return emitDecision('deny', missingGuardsReason(nested.verb, missing));
            if (pushes(nested.verb) && (target.receiver ??= configuredPushReceiver(target.repo))) {
                return emitDecision('deny', PUSH_RECEIVER_REASON);
            }
        } catch (e) {
            return emitDecision('deny', `aimhooman cannot verify target repository policy and guards: ${e.message}`);
        }
        if (nested.verb === 'commit' && nested.hooksPathOverride) return emitDecision('deny', HOOKS_PATH_REASON);
        // A commit that stages as it commits is refused as it is on the line: with a word a
        // substitution makes, which may skip pre-commit, or beside a job, which may still write.
        if (nested.verb === 'commit' && nested.futureIndex && (nested.indirect || nested.optionsUncertain || nested.hiddenCode)) {
            return emitDecision('deny', UNSEEN_STAGING_REASON);
        }
        if (nested.verb === 'push' && (nested.noVerify || (nested.expansionMaySkipHooks && spellsNoVerify(executorCommand)))) {
            return emitDecision('deny', PUSH_SKIPS_HOOK_REASON);
        }
    }
    const configRiskCommand = parsed.commands.find((candidate) => (
        candidate.configRisk
        && candidate.verb !== 'commit'
        && (!isProtectedMutation(candidate) || gitReadOnlyRefCommand(candidate.verb, candidate.args || []))
    ));
    if (configRiskCommand) {
        return emitDecision(
            'deny',
            configRiskCommand.environmentRisk?.some((name) => name === 'GIT_DIR' || /^GIT_CONFIG(?:_.*)?$/.test(name))
                ? targetEnvironmentReason(configRiskCommand)
                : 'aimhooman cannot verify Git config when a command passes include.path or includeIf.*; run the Git command without that config override.',
        );
    }
    const unverifiedScriptRefusal = () => {
        if (!scripts.truncatedDepth && !scripts.unreadScript) return null;
        const scriptCwds = unique(
            scripts.unverifiedCwds.length
                ? scripts.unverifiedCwds
                : [
                    ...parsed.commands.filter((candidate) => candidate.verb === 'script').map((candidate) => candidate.cwd),
                    process.cwd(),
                ],
        );
        for (const cwd of scriptCwds) {
            let scriptRepo = null;
            try {
                scriptRepo = openRepo(cwd);
            } catch {
                continue;
            }
            try {
                if (enforcementPolicy(scriptRepo).profile === 'strict') {
                    return scripts.truncatedDepth
                        ? 'aimhooman cannot safely verify nested scripts deeper than the recursion limit under the strict profile; run the inner commands directly.'
                        : 'aimhooman cannot safely verify an unreadable or oversized script under the strict profile; run the commands directly.';
                }
            } catch (e) {
                return `aimhooman cannot load project policy: ${e.message}`;
            }
        }
        return null;
    };
    if (!commit && !protectedMutation && addPaths.length === 0 && !parsed.uncertainShell && !isNonPosix) {
        const unverified = unverifiedScriptRefusal();
        if (unverified) return emitDecision('deny', unverified);
        return allowed();
    }
    // The loop below visits what moves refs and passes over a listing such as
    // git branch, so only those leave nothing hidden unvisited.
    const movesRefs = parsed.commands.some((candidate) => (
        isProtectedMutation(candidate) && !gitReadOnlyRefCommand(candidate.verb, candidate.args || [])
    ));
    if (parsed.commands.some((candidate) => (
        isGuardedCandidate(candidate) && candidate.pathDialectUncertain
    ))) {
        return emitDecision(
            'deny',
            AMBIGUOUS_PATH_REASON,
        );
    }
    const targetEnvironment = parsed.commands.find((candidate) => (
        isGuardedCandidate(candidate) && candidate.targetEnvironmentRisk
    ));
    if (targetEnvironment) {
        return emitDecision('deny', targetEnvironmentReason(targetEnvironment));
    }
    if (parsed.commands.some((candidate) => (
        isGuardedCandidate(candidate) && candidate.targetUncertain
    ))) return emitDecision('deny', UNCERTAIN_TARGET_REASON);

    let repo = null;
    try {
        const primary = parsed.commands.find((candidate) => candidate.verb === 'commit')
            || parsed.commands.find((candidate) => candidate.verb === 'unknown')
            || parsed.commands.find(isProtectedMutation)
            || parsed.commands.find((candidate) => candidate.verb === 'add');
        repo = openRepo(primary?.cwd || process.cwd());
    } catch {
        repo = null;
    }
    let profile = 'clean';
    let policy = null;
    if (repo) {
        try {
            policy = enforcementPolicy(repo);
            profile = policy.profile;
        } catch (e) {
            return emitDecision('deny', `aimhooman cannot load project policy: ${e.message}`);
        }
    }

    if (isNonPosix) {
        if (profile === 'strict') {
            parsed.uncertainShell = true;
            // The benign-pipeline classifier is POSIX-only; never exempt a non-POSIX
            // shell line (pwsh/fish/cmd) from opaque-commit-hiding treatment on strict.
            parsed.opaqueCommitHiding = true;
            parsed.opaqueSink = true;
            parsed.hiddenCode = true;
            parsed.shapeOnly = false;
        } else if (!commit && !protectedMutation && addPaths.length === 0
            && !(parsed.nestedMutations?.length) && !parsed.unreadCode && !parsed.stdinCode
            && !parsed.prefixHooksRisk && !parsed.hooksRenewed && !parsed.setsAlias) {
            const unverified = unverifiedScriptRefusal();
            if (unverified) return emitDecision('deny', unverified);
            return allowed();
        }
    }

    // A command the parser flagged as uncertain shell syntax (nesting, a
    // pipeline, a background job, executable indirection, or an unresolved
    // wrapper) is denied under strict even when no commit was recognized,
    // because a hidden commit + --no-verify could not be safely excluded. A
    // pipeline of read-only commands (git log | head) cannot hide one, which
    // is what opaqueCommitHiding leaves out. This only needs to catch what the
    // per-command loop below cannot reach: it visits commands that move refs, so
    // a git add or git status beside a pipe into a shell leaves that unvisited.
    // A line with no Git command at all is refused for any opaque part; one with
    // some is refused for a part that can run what was not read, not for a
    // substitution that was.
    if (profile === 'strict' && parsed.opaqueCommitHiding
        && (!hasGitCandidate(parsed.commands) || (parsed.opaqueSink && !movesRefs))) {
        return emitDecision(
            'deny',
            'aimhooman cannot safely verify this command under the strict profile; ' +
            'it uses shell nesting, a pipeline, a background job, or indirection the guard cannot fully resolve. ' +
            'Run the Git command as a direct, supported command.'
        );
    }

    // Evaluate bypass/future-index risk against each command's actual `git -C`
    // repository, not merely the host tool's initial cwd. Nothing on the line
    // has run yet, so each directory's repository, policy and hooks are read
    // once however many commands name it.
    const targets = new Map();
    for (const gitCommand of parsed.commands.filter(isProtectedMutation)) {
        let targetRepo;
        try {
            if (gitCommand.environmentRisk?.includes('GIT_INDEX_FILE')) {
                return emitDecision('deny', INDEX_FILE_REASON);
            }
            if (gitCommand.targetEnvironmentRisk) {
                return emitDecision('deny', targetEnvironmentReason(gitCommand));
            }
            if (gitCommand.targetUncertain) {
                return emitDecision(
                    'deny',
                    'aimhooman cannot determine the policy that will apply after dynamic execution; run the Git commit separately.'
                );
            }
            // Some ref-mutation verbs have read-only listing forms that move no
            // ref and so cannot bypass the reference-transaction guard. Reading
            // a repository (`git branch | grep`, `git remote -v | grep origin`,
            // `git stash list | head`) is everyday work; refusing it behind a
            // pipeline forced developers out of their normal workflow. A real
            // mutation still carries a mutating flag or positional and stays
            // subject to every check below. This sits above the transition veto
            // because a command that reads cannot be made unsafe by whatever ran
            // before it; it stays below the checks above, which are about not
            // being able to see the repository at all.
            if (gitReadOnlyRefCommand(gitCommand.verb, gitCommand.args || [])) continue;
            if (gitCommand.policyTransitionRisk) {
                return emitDecision(
                    'deny',
                    'aimhooman cannot determine the policy after an earlier Git state change; run the Git commit separately.'
                );
            }
            let target = targets.get(gitCommand.cwd);
            if (!target) {
                const opened = openRepo(gitCommand.cwd);
                target = {
                    repo: opened,
                    profile: enforcementPolicy(opened).profile,
                    hooks: null,
                    prepareMessageHook: null,
                    pushReceiver: null,
                };
                targets.set(gitCommand.cwd, target);
            }
            targetRepo = target.repo;
            const targetProfile = target.profile;
            // An unresolved subcommand/alias may itself move a ref. When its
            // hook path or execution context is altered, there is no safe
            // content snapshot to fall back to, so treat it like a direct ref
            // mutation in every profile.
            const directRefMutation = gitCommand.verb !== 'commit';
            // Where the profile refuses every line it cannot read to its end, a
            // redirect is enough. Elsewhere a redirect is not: it cannot change
            // what Git does, and the command's own words, an earlier command and
            // the environment are checked on the command. A pipe, a group or a
            // substitution beside a ref update still is.
            const shellUncertain = targetProfile === 'strict'
                ? parsed.uncertainShell
                : parsed.opaqueCommitHiding || parsed.hiddenCode;
            if (gitCommand.verb === 'unknown') return emitDecision('deny', unprovableGuardReason(gitCommand));
            if (pushes(gitCommand.verb) && (target.pushReceiver ??= configuredPushReceiver(targetRepo))) {
                return emitDecision('deny', PUSH_RECEIVER_REASON);
            }
            const prefixBlocksDirectRef = Boolean(
                gitCommand.prefixRisk
                && (targetProfile === 'strict' || parsed.prefixHooksRisk || parsed.hooksRenewed),
            );
            if (directRefMutation && (
                shellUncertain
                || gitCommand.classification === 'uncertain'
                || prefixBlocksDirectRef
                || gitCommand.bypassHooks
                || gitCommand.environmentRisk?.length
            )) {
                return emitDecision('deny', referenceUpdateReason(gitCommand.verb));
            }
            target.hooks ??= installedHooks(targetRepo);
            const missingHooks = missingGuards(gitCommand.verb, target.hooks);
            if (missingHooks.length) return emitDecision('deny', missingGuardsReason(gitCommand.verb, missingHooks));
            // The hooks are installed but this command routes around them. Unlike
            // --no-verify, which leaves reference-transaction to catch the ref
            // update, an overridden hooks path removes every managed guard at
            // once, so there is nothing downstream to delegate to. Persisting the
            // same override already denies, so this keeps the two forms agreeing.
            if (gitCommand.verb === 'commit' && gitCommand.hooksPathOverride) {
                return emitDecision('deny', HOOKS_PATH_REASON);
            }
            // The same holds for a push without pre-push: nothing after it sees
            // the objects leave. A word the shell expands counts when the line
            // itself spells the option: X=--no-verify; git push origin "$X".
            if (gitCommand.verb === 'push'
                && (gitCommand.noVerify || (gitCommand.expansionMaySkipHooks && spellsNoVerify(executorCommand)))) {
                return emitDecision('deny', PUSH_SKIPS_HOOK_REASON);
            }
            if (targetProfile !== 'strict') continue;
            if (gitCommand.expansionMaySkipHooks || gitCommand.noVerifyGuessed) {
                return emitDecision(
                    'deny',
                    `aimhooman strict profile cannot verify git ${gitCommand.verb} when a word the shell expands could become --no-verify; write the value out.`
                );
            }
            if (parsed.uncertainShell || gitCommand.classification === 'uncertain') {
                return emitDecision('deny', STRICT_NESTING_REASON);
            }
            if (gitCommand.prefixRisk) {
                return emitDecision(
                    'deny',
                    'aimhooman cannot verify strict commit guards after an earlier command may have changed the repository or its hooks; run the Git commit separately.'
                );
            }
            if (gitCommand.environmentRisk?.length) {
                return emitDecision(
                    'deny',
                    `aimhooman strict profile cannot verify a commit with runtime or Git target environment assignments ` +
                    `(${gitCommand.environmentRisk.join(', ')}); run the Git command without those assignments.`
                );
            }
            if (gitCommand.noVerify || gitCommand.bypassHooks) {
                return emitDecision(
                    'deny',
                    'aimhooman strict profile forbids bypassing repository policy hooks (--no-verify/-n or core.hooksPath override).'
                );
            }
            if (gitCommand.verb === 'commit') {
                target.prepareMessageHook ??= activeGitHook(targetRepo, 'prepare-commit-msg');
                const prepareMessageHook = target.prepareMessageHook;
                if (prepareMessageHook.active) {
                    return emitDecision(
                        'deny',
                        'aimhooman cannot verify a strict agent commit while an active prepare-commit-msg hook can change the final message guard; remove or integrate that hook before retrying.'
                    );
                }
                if (gitCommand.editorRisk) {
                    return emitDecision(
                        'deny',
                        'aimhooman cannot verify a strict agent commit that opens a local editor after pre-commit; provide the message with -m, -F, -C, or --no-edit.'
                    );
                }
            }
        } catch (e) {
            return emitDecision('deny', `aimhooman cannot verify target repository policy and guards: ${e.message}`);
        }
    }
    let eng;
    // diagnosticWarning is about the rule pack and can stop a strict command;
    // hygieneWarning is housekeeping that never touches the decision. Kept apart
    // because only one of the two is ever grounds to deny.
    let diagnosticWarning = '';
    let hygieneWarning = '';
    try {
        const loaded = repo
            ? engineForPolicy(repo, policy, policy.head)
            : newEngineWithDiagnostics(profile);
        eng = loaded.engine;
        const errors = loaded.errors || loaded.diagnostics || [];
        if (errors.length) {
            diagnosticWarning = errors.map((error) => error.message || String(error)).join('; ');
            if (profile === 'strict') {
                return emitDecision('deny', `aimhooman strict policy could not load local rules: ${diagnosticWarning}`);
            }
        }
    } catch (e) {
        const reason = e?.name === 'LocalOverridesError'
            ? `aimhooman cannot load local overrides: ${e.message}`
            : `aimhooman could not load policy rules: ${e.message}`;
        if (e?.name === 'LocalOverridesError') return emitDecision('deny', reason);
        if (profile === 'strict') return emitDecision('deny', reason);
        // Rules that will not load are the least basis there is for granting an
        // allow, and clean/compliance do not deny on them. Say nothing instead.
        const unverified = unverifiedScriptRefusal();
        if (unverified) return emitDecision('deny', unverified);
        return allowed();
    }
    // Refreshing the excludes is gitignore hygiene, not part of the verdict:
    // pre-commit never writes them and still answers. Kept out of the block
    // above so a read-only .git/info (CI checkout, read-only volume, a
    // repository owned by another user) cannot decide what is allowed.
    if (repo) {
        const patterns = patternsForRules(eng.rules);
        try {
            applyExclude(repo.excludeFile, patterns);
        } catch (e) {
            hygieneWarning = `could not refresh ${repo.excludeFile}: ${e.message}`;
        }
        // The committed variant of the block gets the same best-effort refresh
        // when this clone opted into it; a failure there is housekeeping too,
        // never part of the verdict.
        try {
            if (loadConfig(repo.stateDir).gitignore?.enabled) {
                applyExclude(join(repo.root, '.gitignore'), patterns);
            }
        } catch (e) {
            const gitignoreWarning = `could not refresh ${join(repo.root, '.gitignore')}: ${e.message}`;
            hygieneWarning = hygieneWarning ? `${hygieneWarning}; ${gitignoreWarning}` : gitignoreWarning;
        }
    }
    // A strict policy cannot make a meaningful guarantee if Git's own guards
    // are explicitly bypassed. Deny before the shell can stage-and-commit in a
    // single command, when inspecting the future index would be impossible.
    if (profile === 'strict' && commit && (noVerify || bypassHooks)) {
        return emitDecision(
            'deny',
            'aimhooman strict profile forbids bypassing repository policy hooks (--no-verify/-n or core.hooksPath override).'
        );
    }

    // A preceding command that may have changed the repository or its hooks is
    // also a potential pre-commit bypass. Strict rejects it above; clean and
    // compliance still need the staged-content backstop so a hook mutation
    // cannot sneak a blocked staged file past the guard.
    const commitPrefixRisk = parsed.commands.some((candidate) => (
        (candidate.verb === 'commit' || candidate.verb === 'unknown')
        && candidate.prefixRisk
    ));
    // Where the profile does not refuse every line it cannot read to its end, a
    // pipeline, a group or a loop of ordinary programs is no more a hidden commit than
    // the same programs run apart: only what runs unread code can be.
    const opaqueHiding = parsed.opaqueCommitHiding && !(profile !== 'strict' && parsed.shapeOnly);
    // Nothing here was modelled, yet the shape can still hide a commit — a pipe
    // into a shell, a fed script. There is no argv to read a --no-verify out of,
    // which is the reason to refuse rather than a reason to let it past. A git
    // add beside it moves no ref, so it does not make the rest modelled, and
    // neither does a commit: curl ... | sh; git commit -m x runs what curl
    // prints. A script that is fed to a shell or sourced was read, where the
    // guard could open it.
    const unreadCode = parsed.unreadCode
        || parsed.commands.some((candidate) => candidate.fed && scriptTexts(candidate, scripts).length < candidate.paths.length);
    const opaqueCommitRisk = opaqueHiding
        && (!hasGitCandidate(parsed.commands) || (parsed.opaqueSink && !movesRefs) || (commit && unreadCode))
        && parsed.prefixRisk;
    const prefixBypass = commitPrefixRisk || opaqueCommitRisk;
    const aliasBypass = parsed.commands.some((candidate) => (
        (candidate.verb === 'commit' || candidate.verb === 'unknown')
        && candidate.inlineAliasRisk
    ));
    const hiddenBypass = noVerify || bypassHooks || parsed.uncertainShell
        || prefixBypass || aliasBypass;
    // Being unmodelled is not the same as being a bypass. Once a commit has been
    // read out of the command, a prefix earns the refusal below only when it can
    // take the guard away: it names the hooks, or the commit already bypasses
    // them. A build, a test run, ls — those leave pre-commit to answer, and
    // refusing them taught agents to drop the `&&` gate rather than to run the
    // command separately. hiddenBypass stays wider on purpose; it is what keeps
    // the staged-content backstop reading the blobs, so a blocked file already
    // in the index still stops the commit here.
    const prefixHookBypass = opaqueCommitRisk
        || (commitPrefixRisk && (noVerify || bypassHooks || parsed.prefixHooksRisk));
    // A commit the line only implies, or one whose own words a command substitution makes,
    // may skip pre-commit. A redirect, a pipe into a text filter, a message from a
    // substitution, or a glob or variable among the paths does not: the hook runs.
    const hiddenCommit = parsed.commands.some((candidate) => (
        candidate.verb === 'commit' && (candidate.indirect || candidate.optionsUncertain)
    ));
    // The same distinction, for the deny paths that ask "will anything scan this
    // commit". hiddenBypass answers a different question — "should the backstop
    // read the blobs" — and answering the first with the second refuses
    // `build && git add . && git commit`, which is how most commits get made.
    const guardBypass = noVerify || bypassHooks || parsed.hiddenCode || hiddenCommit
        || prefixHookBypass || aliasBypass;
    const bypassContext = aliasBypass
        ? 'an inline Git alias cannot be proved to preserve the pre-commit guard'
        : prefixBypass
            ? 'an earlier command may have changed the repository or its pre-commit guard'
            : '--no-verify or shell indirection bypasses the pre-commit guard';
    const unmodelledPrefixReason =
        'aimhooman cannot verify the final staged snapshot or Git hooks after an earlier unmodelled command; run that command separately, then retry the commit.';
    // A pipeline whose sink can execute code (a shell, an interpreter fed on
    // stdin) can hide a commit or run arbitrary commands, and there is no argv
    // to read a --no-verify out of. The earlier message reused the commit text
    // above, which told a developer to "retry the commit" for a command that
    // was not a commit at all — this names the real shape instead. The message
    // is conditional on whether a pipe is actually present: a line without one
    // should not tell the developer to "drop the `| bash` segment".
    const opaquePipelineReason = commit && !opaqueCommitRisk
        ? unmodelledPrefixReason
        : hasUnquotedPipe(executorCommand)
            ? 'aimhooman cannot prove this pipeline is read-only: a shell or code-executing segment can hide a commit or run arbitrary commands. Drop that segment (for example the `| bash`) and run the pieces separately.'
            : 'aimhooman cannot prove this command is read-only: it runs code the guard does not read (a script from a file or a variable, `source`, `eval`), or reaches into .git from a loop, a group or a substitution. Run that part on its own, as a plain command.';
    const blocks = [];
    // potentialCommit treats a command as leading to a commit. uncertainShell
    // was too broad: it flagged any pipe, so a benign read-only pipeline
    // (gh ... | tail) was scanned and denied as if it staged a blocked file.
    // opaqueCommitHiding keeps every commit-hiding shape (subshells,
    // substitution, script-feeds, code-executing/unlisted pipe segments) while
    // excluding pipelines of known read-only commands.
    const potentialCommit = commit || opaqueHiding;
    if (potentialCommit && repo) {
        try {
            const entries = stagedEntries(repo);
            for (const entry of entries) {
                blocks.push(...eng.checkPaths([entry.path], {
                    objectId: entry.oid,
                    mode: entry.mode,
                    transition: 'staged',
                })
                    .filter((finding) => finding.decision === 'block'));
            }
            // A direct --no-verify/core.hooksPath bypass disables pre-commit,
            // so clean/compliance must inspect the immutable staged blobs here.
            // Normal commits leave this work to pre-commit to keep the agent
            // guard fast and avoid reading the same objects twice.
            if (profile !== 'strict' && hiddenBypass) {
                const scan = scanEntries(repo, eng, entries);
                blocks.push(...scan.findings.filter((finding) => finding.decision === 'block'));
                if (!scan.complete) {
                    return emitDecision(
                        'deny',
                        `aimhooman cannot fully scan staged content while ${bypassContext}; run the commit separately without the bypass.`,
                    );
                }
            }
        } catch (e) {
            if (profile === 'strict' || hiddenBypass) {
                return emitDecision('deny', `aimhooman cannot verify staged content: ${e.message}`);
            }
        }
    }
    if (addPaths.length) {
        blocks.push(...eng.checkPaths(addPaths).filter((f) => f.decision === 'block'));
    }
    // Safety net for clean/compliance: --no-verify / core.hooksPath bypass
    // disables the real pre-commit guard, leaving this hook the only check.
    // When the commit also stages files at commit time (-a/--all/-u/--patch, or
    // a preceding `git add`), those files are neither in stagedPaths(repo) now
    // nor in addPaths, so they were never scanned. Rather than let unscanned
    // content through, deny. (Strict already denied the bypass above.) The rare
    // false-positive on an explicit `git add <path> && git commit --no-verify`
    // is safe-side; drop --no-verify to proceed.
    //
    // Shell indirection (eval, sudo, wrappers, printf|sh, interpreters) can hide
    // a --no-verify inside the inner command, where parsed.noVerify cannot see
    // it (the parser only inspects literal argv). Such an uncertain commit is
    // therefore treated as a potential hook bypass for the clean/compliance
    // staged-content backstop, so a blocked file cannot slip past the guard
    // wrapped in eval.
    const indexReplacement = parsed.commands.some((candidate) => (
        candidate.verb === 'commit' && candidate.indexMutationRisk
    ));
    if (profile !== 'strict' && commit && guardBypass
        && parsed.commands.some((c) => c.verb === 'commit' && c.futureIndex)) {
        if (indexReplacement) {
            return emitDecision(
                'deny',
                'aimhooman cannot verify a commit after an earlier command replaces the Git index; run the index-changing command separately so the final staged snapshot can be scanned.'
            );
        }
        return emitDecision('deny', UNSEEN_STAGING_REASON);
    }
    if (blocks.length === 0) {
        if (profile !== 'strict' && potentialCommit && prefixHookBypass) {
            return emitDecision(
                'deny',
                opaquePipelineReason,
            );
        }
        // Nothing found and nothing to object to, so emit nothing and leave the
        // host's permission rules in charge. An allow auto-approves the call and
        // skips them, and neither warning is an opinion about this command: one
        // is about the rule pack, the other about a housekeeping write. Both
        // still reach the notes on the findings path below.
        const unverified = unverifiedScriptRefusal();
        if (unverified) return emitDecision('deny', unverified);
        return allowed();
    }

    const reason = denyReason(blocks);
    if (profile === 'strict') {
        return emitDecision('deny', reason);
    }
    // clean / compliance: advisory only (the git pre-commit unstage is the real
    // enforcement) — except when --no-verify/core.hooksPath bypasses that hook.
    // A bypassed guard is the one case clean cannot delegate to git, so a
    // secret-category finding (a local rule pack can still declare one) is
    // denied here; hygiene findings stay advisory.
    const bypassed = Boolean(potentialCommit && hiddenBypass);
    if (bypassed && blocks.some((f) => f.category === 'secret')) {
        return emitDecision(
            'deny',
            `aimhooman blocked this: ${bypassContext}, so ${reasonParts(blocks).join('; ')} would be committed. Run the commit separately without the bypass, or unstage it. AI works, hoomans ship.`,
        );
    }
    if (profile !== 'strict' && potentialCommit && prefixHookBypass) {
        return emitDecision(
            'deny',
            opaquePipelineReason,
        );
    }
    const guarded = repo && !bypassed && installedHooks(repo).includes('pre-commit');
    const advisory = advisoryReason(blocks, guarded, bypassed ? bypassContext : '');
    const notes = [diagnosticWarning, hygieneWarning].filter(Boolean).join('; ');
    const unverifiedAdvisory = unverifiedScriptRefusal();
    if (unverifiedAdvisory) return emitDecision('deny', unverifiedAdvisory);
    if (policyChange()) return emitDecision('deny', policyChange());
    return emitAdvisory(notes ? `${advisory} Warning: ${notes}.` : advisory);
}

function toolName(i) {
    return i.tool_name || i.toolName || '';
}

const EXECUTOR_SCHEMAS = new Map([
    ['bash', ['command']],
    ['cmd', ['command', 'cmd']],
    ['exec', ['command', 'cmd']],
    ['exec_command', ['cmd', 'command']],
    ['execute', ['command', 'cmd']],
    ['execute_command', ['command', 'cmd']],
    ['fish', ['command']],
    ['powershell', ['command']],
    ['pwsh', ['command']],
    ['run_command', ['command', 'cmd']],
    ['run_shell_command', ['command']],
    ['sh', ['command']],
    ['shell', ['command']],
    ['shell_command', ['command']],
    ['terminal', ['command', 'cmd']],
    ['terminal_exec', ['command', 'cmd']],
    ['zsh', ['command']],
]);
const NON_POSIX_TARGET_EXECUTORS = new Set(['cmd', 'fish', 'powershell', 'pwsh']);

// Host manifests intentionally receive every PreToolUse event. Only known
// command executors are interpreted here; unrelated tools are left alone.
function classifyExecutor(value) {
    const original = String(value || '').trim().toLowerCase();
    if (!original) return null;
    const candidates = [original];
    if (original.includes('__')) candidates.push(original.split('__').at(-1));
    if (/[./:]/.test(original)) candidates.push(original.split(/[./:]/).at(-1));
    for (const name of candidates) {
        const fields = EXECUTOR_SCHEMAS.get(name);
        if (fields) return { name, fields };
    }
    // A tool name containing an executor-like segment (run, git, exec, ...) is
    // treated as a possible executor. This intentionally over-classifies: a
    // non-executing tool with such a name and no command/cmd field reaches
    // unknownExecutorShape, which under strict denies (safe side) rather than
    // silently allowing a tool that might shell out. Narrowing this heuristic
    // risks letting a real executor through, so the safe-side false deny is kept.
    const segments = original.split(/[^a-z0-9]+/).filter(Boolean);
    if (segments.some((segment) => [
        'bash', 'cmd', 'command', 'exec', 'execute', 'fish', 'git', 'powershell', 'pwsh',
        'run', 'sh', 'shell', 'terminal', 'zsh',
    ].includes(segment))) {
        return { name: original, fields: ['command', 'cmd'] };
    }
    return null;
}

function executorTargetSyntaxUncertain(executorName, value, parsed) {
    if (!nonPosixExecutor(executorName)) return false;
    const directoryCommand = shellUnits(String(value || ''), { escape: false }).some((unit) => {
        let tokens = unwrapShellControl(shellWords(unit.text.trim(), Infinity, { escape: false })).tokens;
        while (['builtin', 'command'].includes(shellExecutable(tokens[0]))) tokens = tokens.slice(1);
        return ['cd', 'popd', 'pushd', 'set-location', 'pop-location', 'push-location']
            .includes(shellExecutable(tokens[0]));
    });
    return directoryCommand
        || parsed.prefixRisk
        || parsed.environmentRisk.length > 0
        || parsed.commands.some((candidate) => candidate.explicitTargetOption || candidate.verb === 'script');
}

function nonPosixExecutor(executorName) {
    return [String(executorName || ''), ...String(executorName || '').split(/[^a-z0-9]+/)]
        .some((segment) => NON_POSIX_TARGET_EXECUTORS.has(segment));
}

function command(i, executor) {
    let args = i.tool_input ?? i.toolArgs;
    if (typeof args === 'string') {
        try {
            args = JSON.parse(args);
        } catch {
            return null;
        }
    }
    if (!args || typeof args !== 'object' || Array.isArray(args)) return null;
    for (const field of executor.fields) {
        if (typeof args[field] === 'string') return args[field];
    }
    return null;
}

function unknownExecutorShape(input, executorName) {
    let repo;
    try {
        repo = openRepo();
    } catch {
        return 0;
    }
    try {
        if (enforcementPolicy(repo).profile !== 'strict') return 0;
    } catch (error) {
        return emitDecision('deny', `aimhooman cannot load project policy: ${error.message}`);
    }
    return emitDecision(
        'deny',
        `aimhooman cannot inspect the ${executorName} command payload in this strict repository; retry with a direct shell command.`
    );
}

// What the line's scripts hold, read once for the whole line: one script can be named
// many times, and each reading would read and parse it again. The distinct text read
// is bounded, so a line that names more than the budget leaves the rest unread, as a
// file over SCRIPT_BYTES is.
const SCRIPT_BYTES = 256 * 1024;
const SCRIPT_BUDGET = 4 * 1024 * 1024;
const SCRIPT_MAX_DEPTH = 4;
function scriptReader() {
    return {
        files: new Map(),
        parses: new Map(),
        bytes: 0,
        truncatedDepth: false,
        unreadScript: false,
        unverifiedCwds: [],
    };
}

function scriptCycleKey(script) {
    if (script.kind === 'package') {
        return `pkg:${resolve(script.cwd, 'package.json')}\0${script.name}\0${(script.inline ?? []).join('\0')}`;
    }
    const paths = (script.paths ?? []).map((path) => (
        path === '~' || path.startsWith('~/')
            ? resolve(homedir(), path.slice(2))
            : resolve(script.cwd, path)
    )).sort().join('\0');
    const kind = script.label === 'make' || script.label === 'gmake' ? 'make' : 'files';
    return `${kind}:${paths}\0${(script.inline ?? []).join('\0')}`;
}

// The text of a script as a line is read, aliases resolved.
function parseScript(text, cwd, scripts, posix = true) {
    const key = `${cwd}\0${posix ? '1' : '0'}\0${text}`;
    let parsed = scripts.parses.get(key);
    if (!parsed) {
        parsed = parseGit(text, cwd, { posix });
        if (parsed.commands.some((candidate) => candidate.verb === 'unknown')) {
            parsed = resolveGitAliases(parsed, { resolvePrefixed: true });
        }
        scripts.parses.set(key, parsed);
    }
    return parsed;
}

function isNonPosixScript(script) {
    if (script.kind === 'package') return false;
    if (/^(?:pwsh|powershell|cmd|call)\b/i.test(script.label ?? '')) return true;
    return (script.paths ?? []).some((path) => /\.(?:ps1|bat|cmd)$/i.test(path));
}

// Each script the line runs, under the name the line gives it, and then the scripts that one
// runs in turn up to SCRIPT_MAX_DEPTH, skipping already-visited scripts so cycles do not loop.
function* scriptsRun(commands, scripts, depth = 0, visited = new Map()) {
    for (const script of commands) {
        if (script.verb !== 'script') continue;
        const key = scriptCycleKey(script);
        if ((visited.get(key) ?? Infinity) <= depth) continue;
        visited.set(key, depth);
        const scriptPosix = !isNonPosixScript(script);
        for (const text of scriptTexts(script, scripts)) {
            const parsed = parseScript(text, script.cwd, scripts, scriptPosix);
            yield { label: script.label, text, cwd: script.cwd, posix: scriptPosix, parsed };
            if (depth >= SCRIPT_MAX_DEPTH) {
                if (parsed.commands.some((inner) => (
                    inner.verb === 'script'
                    && (visited.get(scriptCycleKey(inner)) ?? Infinity) > depth + 1
                ))) {
                    scripts.truncatedDepth = true;
                    scripts.unverifiedCwds.push(script.cwd);
                }
                continue;
            }
            for (const inner of scriptsRun(parsed.commands, scripts, depth + 1, visited)) yield { ...inner, label: script.label };
        }
    }
}

// The label of the first script the line runs that holds such a command, or null.
function scriptHolding(commands, scripts, wanted) {
    for (const { label, text, parsed } of scriptsRun(commands, scripts)) {
        // Git in a substitution of the script is one of its commands.
        if ([...parsed.commands, ...(parsed.nestedMutations ?? [])].some((candidate) => wanted(candidate, text, parsed))) return label;
    }
    return null;
}

// A text as it is and with the quote marks and backslashes gone that the shell takes away from
// a word: --no-""verify is the option.
function spelled(text, pattern) {
    return pattern.test(text) || pattern.test(text.replace(/["'\\]/g, ''));
}

// Whether the text spells Git's --no-verify, or a start of it that what follows could finish.
// --no-verbose and --no-verify-signatures are other options, as is another tool's
// --no-verify-jwt.
function spellsNoVerify(text) {
    return spelled(text, /--no-ver(?:i(?:fy?)?)?(?![\w-])/);
}

// A word that starts the option and leaves its end to an expansion: --no-$X, --$X, -$X. An
// option with its value glued on starts another one: -m"$MSG".
function startsNoVerify(word) {
    const start = /^-[^$`]*(?=[$`])/.exec(word)?.[0];
    return Boolean(start) && '--no-verify'.startsWith(start);
}

// aimhooman's subcommands that loosen what the guard enforces.
const LOOSENS = 'allow|override|policy-review|review|uninstall';

// Whether the text spells what Git or aimhooman is given to take the guard away: the option that
// skips a hook, the key that repoints the hooks, or aimhooman beside a subcommand that loosens it.
function spellsBypass(text) {
    return spellsNoVerify(text) || spelled(text, /\bhookspath\b/i)
        // A default gives the word too: ${1:-allow}, ${1-allow}.
        || (/aimhooman/i.test(text) && spelled(text, new RegExp(String.raw`(?:^|[^\w-]|\{\w+:?-)(?:${LOOSENS}|--profile)(?![\w-])`)));
}

// Whether a command in a script skips or repoints the hooks, or loosens aimhooman's policy. A
// word the shell expands beside push, merge or pull counts as --no-verify where the script
// itself spells the option, as on a line: git pull origin "$BRANCH" is everyday work. Git given
// the option skips a hook whatever its subcommand turns out to be: git "$@" --no-verify.
function bypassesInScript(candidate, text, parsed) {
    const written = candidate.noVerifyGuessed ? candidate.bypassHooks || candidate.hooksPathOverride : skipsGitHooks(candidate);
    return written
        || ((candidate.noVerifyGuessed || candidate.expansionMaySkipHooks) && spellsNoVerify(normalizeShellLine(text)))
        // A command word the script does not show is the command the script spells in pieces:
        // CMD="git push", then CMD="$CMD --no-verify", then $CMD origin main.
        || (candidate.unreadable && spellsBypass(normalizeShellLine(text)))
        || (candidate.indirect && Boolean(parsed?.prefixHooksRisk))
        // A word of its own starts the option and an expansion ends it, as on a line.
        || (['push', 'merge', 'pull'].includes(candidate.verb) && Boolean(candidate.args?.some(startsNoVerify)))
        // The script holds the option in a form that a word of the push trims or rewrites.
        || (candidate.verb === 'push' && candidate.rewrittenValue && /--no-ver/i.test(text))
        || (candidate.verb === 'unknown' && candidate.args?.some((arg) => /^--no-veri(?:fy?)?$/.test(arg)))
        || candidate.verb === 'aimhooman-state'
        || (candidate.verb === 'aimhooman' && Boolean(adminRefusal(candidate, true)));
}

// Why an agent may not run this aimhooman command, or null. init may keep the
// profile or raise it to strict. A script that sets the profile or the
// subcommand from a variable is not judged: what it holds is not in the file. A default is:
// "${1:-uninstall}" is uninstall where the script is given nothing.
function adminRefusal(admin, inScript) {
    if (inScript && admin.dynamic) {
        const fallback = new RegExp(String.raw`^\$\{\w+:?[-=](${LOOSENS})\}$`).exec(admin.subcommand)?.[1];
        return fallback ? `aimhooman ${fallback} changes what this guard enforces; ask the user to run it.` : null;
    }
    if (admin.subcommand !== 'init') {
        return `aimhooman ${admin.subcommand} changes what this guard enforces; ask the user to run it.`;
    }
    if (inScript && /[$`]/.test(admin.profile ?? '')) return null;
    const current = currentProfile(admin.cwd);
    if (current === null || admin.profile === 'strict' || admin.profile === current) return null;
    return `aimhooman init --profile ${admin.profile} would change this repository's profile from ${current}; ask the user to run it.`;
}

const SHELL_SHEBANG = /^#!\s*(?:\S*\/)?(?:env\s+(?:-\S+\s+)*)?(?:ash|bash|dash|ksh|mksh|sh|zsh)\b/;

function peekNonShellExecutable(full) {
    const buf = Buffer.alloc(512);
    let fd = null;
    try {
        fd = openSync(full, 'r');
        const bytesRead = readSync(fd, buf, 0, buf.length, 0);
        const head = buf.subarray(0, bytesRead);
        if (head.includes(0)) return true;
        const header = head.toString('utf8');
        if (header.startsWith('#!') && !SHELL_SHEBANG.test(header)) return true;
        return false;
    } catch {
        return null;
    } finally {
        if (fd !== null) {
            try { closeSync(fd); } catch { /* ignore */ }
        }
    }
}

function scriptTexts(script, scripts) {
    const markUnread = (full = null) => {
        scripts.unreadScript = true;
        scripts.unverifiedCwds.push(script.cwd);
        if (full) scripts.unverifiedCwds.push(dirname(full));
        return null;
    };
    const readFile = (full) => {
        if (full === '/dev/null') return '';
        let info;
        try {
            // A named pipe or a device is no script to read: it would block or never end.
            info = statSync(full);
        } catch (error) {
            return error?.code === 'ENOENT' || error?.code === 'ENOTDIR' ? null : markUnread(full);
        }
        if (!info.isFile()) return markUnread(full);
        // A directly executed binary (node, compiled CLI) or non-shell script (python/ruby)
        // is not shell text regardless of size; skip it before enforcing SCRIPT_BYTES.
        if (script.shebang) {
            const nonShell = peekNonShellExecutable(full);
            if (nonShell === true) return null;
            if (nonShell === null) return markUnread(full);
        }
        if (info.size > SCRIPT_BYTES) return markUnread(full);
        const key = `${full}\0${info.size}\0${info.mtimeMs}`;
        if (scripts.files.has(key)) return scripts.files.get(key);
        if (scripts.bytes + info.size > SCRIPT_BUDGET) return markUnread(full);
        try {
            const text = readFileSync(full, 'utf8');
            scripts.bytes += info.size;
            scripts.files.set(key, text);
            return text;
        } catch {
            return markUnread(full);
        }
    };
    // A leading ~ is the shell's to expand, or a directory of that name where it was quoted.
    const read = (path) => (path === '~' || path.startsWith('~/')
        ? readFile(resolve(homedir(), path.slice(2))) ?? readFile(resolve(script.cwd, path))
        : readFile(resolve(script.cwd, path)));
    // What the same line wrote to the file before it runs it, as echo > r.sh && sh r.sh.
    const inline = Array.isArray(script.inline) ? script.inline : [];
    if (script.kind === 'package') {
        const packages = [read('package.json') ?? '{}', ...inline];
        return packages.flatMap((text) => {
            let entries;
            try {
                entries = JSON.parse(text).scripts ?? {};
            } catch {
                return [];
            }
            return [`pre${script.name}`, script.name, `post${script.name}`]
                .map((key) => entries[key])
                .filter((value) => typeof value === 'string');
        });
    }
    // A file run by its path is shell text when its #! names a shell or it has none.
    const texts = [...inline, ...script.paths.map(read).filter((text) => text !== null && (!script.shebang || !text.startsWith('#!')
        || SHELL_SHEBANG.test(text)))];
    return script.label === 'make' || script.label === 'gmake' ? texts.map(makefileText) : texts;
}

// The profile aimhooman enforces where it is installed at cwd, or null where it
// is not yet: a first init there takes nothing away.
function currentProfile(cwd) {
    try {
        const repo = openRepo(cwd);
        return installedHooks(repo).length ? enforcementPolicy(repo).profile : null;
    } catch {
        return null;
    }
}

// Every setting Git reads in cwd, includes followed, or nothing when Git cannot
// say; the guarded commands keep their own checks either way.
function configListing(cwd = process.cwd()) {
    try {
        return execFileSync('git', ['config', '--list', '-z'], {
            cwd,
            encoding: 'utf8',
            stdio: ['ignore', 'pipe', 'ignore'],
            ...childLimit(),
        });
    } catch {
        return '';
    }
}

function configuredPushReceiver(repo) {
    try {
        return execFileSync(
            'git',
            ['config', '--get-regexp', '^remote\\..*\\.receivepack$'],
            {
                cwd: repo.root,
                encoding: 'utf8',
                stdio: ['ignore', 'pipe', 'ignore'],
                ...childLimit(),
            },
        ).trim().length > 0;
    } catch (error) {
        if (error?.status === 1) return false;
        throw error;
    }
}

// git subtree push ends in a git push.
const pushes = (verb) => verb === 'push' || verb === 'subtree';

// A push moves no local branch, so reference-transaction does not see what leaves;
// pre-push is the check that does.
function requiredGuards(verb) {
    return verb === 'commit'
        ? ['pre-commit', 'commit-msg', 'reference-transaction']
        : pushes(verb)
            ? ['reference-transaction', 'pre-push']
            : ['reference-transaction'];
}

function missingGuards(verb, activeHooks) {
    return requiredGuards(verb).filter((hook) => !activeHooks.includes(hook));
}

function unprovableGuardReason(candidate) {
    const label = candidate.inlineAliasRisk
        ? 'an inline Git alias whose expansion is not part of the inspected command'
        : `Git subcommand or alias "${candidate.subcommand}"`;
    return `aimhooman cannot prove that ${label} preserves the managed reference-transaction guard; `
        + 'run a direct supported Git command.';
}

function missingGuardsReason(verb, missing) {
    return `aimhooman requires current, reachable ${requiredGuards(verb).join(', ')} guards before this Git operation; `
        + `${missing.join(' and ')} ${missing.length === 1 ? 'is' : 'are'} unavailable. `
        + "Run 'aimhooman init' and retry.";
}

function targetEnvironmentReason(candidate) {
    return 'aimhooman cannot verify which repository policy applies with runtime or Git target environment assignments '
        + `(${(candidate.environmentRisk || []).join(', ')}); run the Git command without those assignments.`;
}

const INDEX_FILE_REASON =
    'aimhooman cannot verify the exact staged snapshot when GIT_INDEX_FILE selects another index; run the Git command without that assignment.';

function referenceUpdateReason(verb) {
    return `aimhooman cannot verify the final reference update for git ${verb} `
        + 'after hook, environment, shell, or prefix indirection; run the Git command directly with the managed reference-transaction hook.';
}

const PUSH_RECEIVER_REASON =
    'aimhooman cannot prove that a configured remote receive-pack preserves the managed reference-transaction guard; remove remote.*.receivepack or run a direct push without receiver indirection.';

const HOOKS_PATH_REASON =
    'aimhooman cannot verify the managed pre-commit and reference-transaction guards for '
    + 'git commit when the command overrides the hooks path; run the commit without the override.';

const UNSEEN_STAGING_REASON =
    'aimhooman cannot verify a commit that stages files at commit time '
    + '(-a/--all/-u/--patch or a preceding git add) while --no-verify or shell '
    + 'indirection bypasses the pre-commit guard; run the commit directly without '
    + '--no-verify, or stage the files first. AI works, hoomans ship.';

const STRICT_NESTING_REASON =
    'aimhooman cannot safely verify a strict Git commit inside shell nesting, a pipeline, a background job, or executable indirection; run the Git command directly.';

const PUSH_SKIPS_HOOK_REASON =
    'aimhooman cannot verify a push that skips the managed pre-push guard (--no-verify); push without it.';

function resolveGitAliases(parsed, { resolvePrefixed = false, depth = 0 } = {}) {
    const commands = [];
    const aliasAddPaths = [];
    let aliasPolicyTransitionRisk = false;
    let aliasIndexMutationRisk = false;
    let aliasPrefixRisk = false;
    // parseGit derives prefixHooksRisk from the literal command text, and an
    // alias hides its expansion from that text entirely. Without this the alias
    // channel raises prefixRisk but never the hooks half, so a hooks-removing
    // prefix reached through an alias reads as an ordinary build step.
    let aliasHooksRisk = false;
    let aliasHooksRenewed = false;
    for (const candidate of parsed.commands) {
        let resolved = candidate;
        let harvested = null;
        if (candidate.verb === 'unknown') {
            const hasPrefixHazard = candidate.prefixRisk
                || candidate.policyTransitionRisk
                || candidate.aliasResolutionRisk
                || candidate.bypassHooks
                || candidate.environmentRisk?.length;
            if (resolvePrefixed && !candidate.aliasResolutionRisk && !candidate.inlineAliasRisk) {
                resolved = resolveAliasCandidate(candidate, depth);
            } else if (hasPrefixHazard) {
                resolved = candidate;
                if (!candidate.aliasResolutionRisk && !candidate.inlineAliasRisk) {
                    harvested = resolveAliasCandidate(candidate, depth);
                }
            } else {
                resolved = resolveAliasCandidate(candidate, depth);
            }
        }
        if (!resolved) continue;
        const commitLike = resolved.verb === 'commit' || resolved.verb === 'unknown';
        const effective = isProtectedMutation(resolved) ? {
            ...resolved,
            policyTransitionRisk: Boolean(
                resolved.policyTransitionRisk || aliasPolicyTransitionRisk
            ),
            ...(commitLike ? { futureIndex: Boolean(resolved.futureIndex || aliasIndexMutationRisk) } : {}),
            prefixRisk: Boolean(resolved.prefixRisk || aliasPrefixRisk),
        } : resolved;
        commands.push(effective);
        for (const extra of effective.shellCommands || harvested?.shellCommands || []) {
            commands.push(extra);
        }
        if (effective.verb === 'add') aliasAddPaths.push(...effective.addPaths);
        // The same narrowing the parser applies. Without it every commit-like
        // candidate is re-stamped here after parseGit has run, and the veto
        // below fires again on lines where nothing moved a policy input.
        aliasPolicyTransitionRisk ||= effective.verb === 'unknown'
            || (GIT_POLICY_INPUT_COMMANDS.has(effective.verb)
                && !gitReadOnlyRefCommand(effective.verb, effective.args || []));
        aliasIndexMutationRisk ||= effective.verb === 'unknown'
            || effective.indexMutationRisk
            || gitIndexMutationRisk(effective.verb, effective.args);
        aliasPrefixRisk ||= effective.verb === 'unknown' || effective.prefixMutationRisk;
        aliasHooksRenewed ||= effective.verb === 'init' || harvested?.verb === 'init';
        const configSource = effective.verb === 'config' && effective.prefixMutationRisk
            ? effective
            : harvested?.verb === 'config' && harvested.prefixMutationRisk
                ? harvested
                : null;
        const configRisk = configSource
            ? gitConfigHookRisk(
                configSource.args || [],
                ['git', 'config', ...(configSource.args || [])],
                configSource.aliasExpansion || '',
                configSource.cwd,
            )
            : null;
        const tampersHooks = Boolean(effective.tampersHooks || harvested?.tampersHooks);
        const touchesHooks = Boolean(configRisk?.touches)
            || tampersHooks
            || (Boolean(effective.prefixMutationRisk)
                && commandMayTouchHooks(effective.args || [], effective.aliasExpansion || '', effective.cwd));
        aliasHooksRisk ||= touchesHooks;
        if (configRisk?.tampers || tampersHooks) {
            commands.push({ verb: 'aimhooman-hooks', cwd: effective.cwd });
        }
        if (configSource && gitConfigStateRisk(configSource.args || [], configSource.cwd)) {
            commands.push({ verb: 'aimhooman-state', cwd: configSource.cwd });
        }
    }
    const commitCommands = commands.filter((candidate) => (
        candidate.verb === 'commit' || candidate.verb === 'unknown'
    ));
    const noVerify = commitCommands.some((candidate) => candidate.noVerify);
    const bypassHooks = commitCommands.some((candidate) => candidate.bypassHooks);
    const unknown = commitCommands.some((candidate) => candidate.verb === 'unknown');
    const futureIndex = commitCommands.some((candidate) => candidate.futureIndex);
    return {
        ...parsed,
        commit: commitCommands.length > 0,
        noVerify,
        bypassHooks,
        prefixHooksRisk: Boolean(parsed.prefixHooksRisk || parsed.hooksRenewed || aliasHooksRisk || aliasHooksRenewed),
        hooksRenewed: Boolean(parsed.hooksRenewed || aliasHooksRenewed),
        addPaths: [...parsed.addPaths, ...aliasAddPaths],
        commands,
        environmentRisk: unique(commitCommands.flatMap((candidate) => candidate.environmentRisk || [])),
        classification: parsed.uncertainShell
            ? 'uncertain'
            : unknown
                ? 'unknown'
                : noVerify || bypassHooks
                    ? 'bypass'
                    : futureIndex
                        ? 'future-index'
                        : commitCommands.length ? 'direct' : 'none',
    };
}

// A subcommand written out in full, as opposed to one the shell builds from an expansion.
const LITERAL_SUBCOMMAND = /^[A-Za-z0-9][A-Za-z0-9._-]*$/;

function resolveAliasCandidate(candidate, aliasDepth = 0) {
    let subcommand = candidate.subcommand;
    let args = [...candidate.args];
    const seen = new Set();
    const quoteWord = (word) => `'${String(word).replace(/'/g, "'\\''")}'`;
    const harvestExpansion = (text) => {
        const rawShell = parseGit(text, candidate.cwd);
        const shellParsed = aliasDepth < 4 && rawShell.commands.some((command) => command.verb === 'unknown')
            ? resolveGitAliases(rawShell, { resolvePrefixed: true, depth: aliasDepth + 1 })
            : rawShell;
        const shellCommits = shellParsed.commands.filter((command) => (
            command.verb === 'commit' || command.verb === 'unknown'
        ));
        return {
            shellParsed,
            shellCommits,
            risks: {
                noVerify: Boolean(candidate.noVerify || shellParsed.noVerify || shellParsed.commands.some((command) => command.noVerify)),
                bypassHooks: Boolean(candidate.bypassHooks || shellParsed.bypassHooks || shellParsed.commands.some((command) => command.bypassHooks)),
                hooksPathOverride: Boolean(candidate.hooksPathOverride || shellParsed.commands.some((command) => command.hooksPathOverride)),
                tampersHooks: shellParsed.commands.some((command) => command.verb === 'aimhooman-hooks'),
                shellCommands: shellParsed.commands.filter((command) => (
                    command.verb === 'aimhooman-state'
                    || command.verb === 'aimhooman'
                    || command.verb === 'script'
                )),
            },
        };
    };
    for (let depth = 0; depth < 8; depth++) {
        if (!LITERAL_SUBCOMMAND.test(subcommand) || seen.has(subcommand)) {
            return { ...candidate, subcommand, aliasCycle: seen.has(subcommand) };
        }
        seen.add(subcommand);
        const alias = readGitAlias(candidate.cwd, subcommand);
        if (alias === null) return { ...candidate, subcommand };
        if (alias.trimStart().startsWith('!')) {
            const { shellCommits, risks } = harvestExpansion(alias.trimStart().slice(1));
            return {
                ...candidate,
                subcommand,
                alias: candidate.subcommand,
                aliasExpansion: alias,
                aliasShell: true,
                ...risks,
                futureIndex: shellCommits.some((command) => command.futureIndex),
                targetUncertain: candidate.targetUncertain
                    || shellCommits.some((command) => command.targetUncertain),
                pathDialectUncertain: candidate.pathDialectUncertain
                    || shellCommits.some((command) => command.pathDialectUncertain),
                prefixRisk: true,
                policyTransitionRisk: shellCommits.some((command) => (
                    command.policyTransitionRisk
                )),
                classification: 'unknown',
            };
        }
        const words = shellWords(alias);
        if (!words.length) {
            return { ...candidate, subcommand };
        }
        if (words[0].startsWith('-')) {
            const { risks } = harvestExpansion(['git', ...words, ...args].map(quoteWord).join(' '));
            return { ...candidate, subcommand, ...risks };
        }
        const verb = gitVerb(words[0]);
        args = [...words.slice(1), ...args];
        if (verb === 'commit') {
            const options = inspectCommitOptions(args);
            return {
                ...candidate,
                verb: 'commit',
                args,
                alias: candidate.subcommand,
                aliasExpansion: alias,
                noVerify: options.noVerify,
                bypassHooks: candidate.bypassHooks,
                futureIndex: options.futureIndex,
                optionsUncertain: options.substituted,
                editorRisk: options.editorRisk,
                classification: options.uncertain
                    ? 'uncertain'
                    : candidate.bypassHooks || options.noVerify
                        ? 'bypass'
                        : options.futureIndex ? 'future-index' : 'direct',
            };
        }
        if (verb === 'add') {
            const paths = args.filter((value) => !value.startsWith('-'));
            return { ...candidate, verb: 'add', args, addPaths: paths, classification: 'add' };
        }
        // Git would run part of the expansion through a shell this check never
        // reads, so it stays unresolved, as an expansion that starts with an
        // option does.
        const runs = gitRunPayload(verb, args) !== null;
        if (runs || gitWrites(verb, args).length) {
            const { risks } = harvestExpansion(['git', verb, ...args].map(quoteWord).join(' '));
            if (runs || risks.tampersHooks) return { ...candidate, subcommand, ...risks };
        }
        if (knownGit(verb)) {
            const indexMutationRisk = gitIndexMutationRisk(verb, args);
            const prefixMutationRisk = verb === 'init'
                || (verb === 'config' && gitConfigMayMutate(args));
            const bypassHooks = candidate.bypassHooks
                || gitCommandMayBypassRefGuard(verb, args);
            if (GIT_POLICY_TRANSITION_COMMANDS.has(verb)
                || GIT_REF_MUTATION_COMMANDS.has(verb)
                || indexMutationRisk
                || prefixMutationRisk) {
                // An alias reaches push, merge and pull with the same options.
                const skip = hookSkipOptions(verb, args);
                return {
                    ...candidate,
                    verb,
                    args,
                    alias: candidate.subcommand,
                    aliasExpansion: alias,
                    indexMutationRisk,
                    prefixMutationRisk,
                    noVerify: skip.noVerify,
                    noVerifyGuessed: skip.guessed,
                    bypassHooks,
                    expansionMaySkipHooks: skip.expanded,
                    classification: skip.uncertain ? 'uncertain' : 'non-commit',
                };
            }
            return null;
        }
        if (!candidate.bypassHooks && gitExtension(['git', verb])) return null;
        subcommand = verb;
    }
    return { ...candidate, subcommand, aliasCycle: true };
}

// One look for each alias of a line, since each starts git.
const aliases = new Map();
function readGitAlias(cwd, name) {
    const key = `${cwd}\0${name}`;
    if (!aliases.has(key)) {
        let value = null;
        try {
            value = execFileSync('git', ['config', '--get', `alias.${name}`], {
                cwd,
                encoding: 'utf8',
                stdio: ['ignore', 'pipe', 'ignore'],
                ...childLimit(),
            }).trim();
        } catch { /* no such alias, or no directory to ask in */ }
        aliases.set(key, value);
    }
    return aliases.get(key);
}

function reasonParts(blocks) {
    return blocks.map(
        (f) => (f.path ? `${visible(f.path)} (${f.reason})` : f.reason) + ` [${f.ruleId}]`
    );
}

function denyReason(blocks) {
    return (
        `aimhooman blocked this: ${reasonParts(blocks).join('; ')}. ` +
        "Unstage it with 'git restore --staged <path>' and keep it out of Git. AI works, hoomans ship."
    );
}

// advisoryReason explains a clean/compliance hygiene advisory without implying
// that an absent Git-boundary hook will remove the path automatically.
function advisoryReason(blocks, guarded, bypassContext) {
    const paths = [...new Set(blocks.map((f) => f.path).filter(Boolean))];
    const what = paths.length ? paths.map(visible).join(', ') : 'the flagged content';
    const parts = reasonParts(blocks).join('; ');
    if (bypassContext) {
        return `aimhooman advisory: ${bypassContext}; ${what} cannot be assumed to be automatically removed. Run the commit separately without the bypass, or unstage it before committing. (${parts})`;
    }
    if (guarded) {
        return `aimhooman advisory: the pre-commit guard will keep ${what} out automatically (${parts}).`;
    }
    return `aimhooman advisory: ${what} matches policy (${parts}). Unstage it or run 'aimhooman init' to install the Git-boundary guard.`;
}

// What a pre-tool-use check answers, kept until runHook writes it.
let answer = null;
function emitDecision(decision, reason) {
    answer = {
        permissionDecision: decision,
        permissionDecisionReason: reason,
        hookSpecificOutput: {
            hookEventName: 'PreToolUse',
            permissionDecision: decision,
            permissionDecisionReason: reason,
        },
    };
    return 0;
}

// emitAdvisory surfaces findings without a permission decision. An 'allow'
// would auto-approve the call and skip the host's own permission rules — and
// the one moment findings exist is exactly the wrong moment to waive them.
// The context still reaches the model; the host prompts as it normally would,
// mirroring the deliberate silence of the no-findings path above.
function emitAdvisory(reason) {
    answer = {
        additionalContext: reason,
        hookSpecificOutput: {
            hookEventName: 'PreToolUse',
            additionalContext: reason,
        },
    };
    return 0;
}

function emit(obj) {
    process.stdout.write(JSON.stringify(obj));
}

function readStdin(maxBytes = 32 * 1024 * 1024, timeoutMs = Infinity) {
    return new Promise((resolve, reject) => {
        if (process.stdin.isTTY) {
            resolve('');
            return;
        }
        const chunks = [];
        let totalBytes = 0;
        let settled = false;
        let timer = null;
        const cleanup = () => {
            if (timer !== null) {
                clearTimeout(timer);
                timer = null;
            }
            process.stdin.removeListener('data', onData);
            process.stdin.removeListener('end', onEnd);
            process.stdin.removeListener('close', onClose);
            process.stdin.removeListener('error', fail);
        };
        const fail = (error) => {
            if (settled) return;
            settled = true;
            cleanup();
            process.stdin.pause?.();
            reject(error);
        };
        const onData = (chunk) => {
            const buf = typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk;
            totalBytes += buf.length;
            if (totalBytes > maxBytes) {
                fail(new Error(`the hook payload exceeded the ${maxBytes}-byte input limit`));
                return;
            }
            chunks.push(buf);
        };
        const onEnd = () => {
            if (settled) return;
            settled = true;
            cleanup();
            resolve(Buffer.concat(chunks).toString('utf8'));
        };
        const onClose = () => {
            if (settled) return;
            if (process.stdin.readableEnded) {
                onEnd();
                return;
            }
            fail(new Error('hook input closed before EOF'));
        };
        process.stdin.on('data', onData);
        process.stdin.on('end', onEnd);
        process.stdin.on('close', onClose);
        process.stdin.on('error', fail);
        if (!settled && Number.isFinite(timeoutMs)) {
            timer = setTimeout(
                () => fail(new Error('timed out reading hook payload')),
                Math.min(Math.max(1, Math.floor(timeoutMs)), 2 ** 31 - 1),
            );
        }
    });
}
