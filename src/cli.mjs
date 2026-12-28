import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { chmodSync, existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, realpathSync, rmSync, rmdirSync, statSync, writeFileSync } from 'node:fs';
import { basename, isAbsolute, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { childLimit } from './git-environment.mjs';
import { newEngineWithDiagnostics } from './scan.mjs';
import {
    emitDiagnostics,
    exitCode,
    expectedErrorCode,
    human,
    incompleteMessage,
    jsonReport,
    tone,
    visible,
} from './report.mjs';
import {
    REQUIRED_GIT_HOOKS,
    dispatchHooksChanged,
    precommitCleanMatches,
    recordPrecommitClean,
    repairStagedBlocks,
    recordReviewsShown,
    acknowledgedByReview,
    resolveIntroduced,
    scanProposedCommits,
    warnIncompleteOnce,
} from './guard.mjs';
import {
    GitRevisionError,
    gitConfig,
    ignoredByPatterns,
    mergeHeads,
    openRepo,
    readCommitPath,
    readStagedPath,
    fetchHeadObjects,
    refObjectId,
    stagedPaths,
    stagedTreeSha,
    symbolicHead,
    unbornHead,
    withIndexFromTree,
} from './gitx.mjs';
import { loadConfig, loadOverrides, loadProjectPolicy, normalizeOverrideTarget, saveConfig, saveOverrides } from './state.mjs';
import { applyExclude, inspectExclude, managedPatterns, patternsForRules, removeExclude } from './exclude.mjs';
import { MANAGED_HOOKS, effectiveHooksDir, hookDiagnostics, installHooks, installGlobalHooks, uninstallGlobalHooks, globalHooksDir, installedHooks, isGlobalHooksDir, remainingDispatchers, uninstallHooks, unrestoredChainedBackups } from './githooks.mjs';
import { ArgumentError, parseArguments } from './args.mjs';
import { engineForPolicy, resolveStagedPolicy, scanGitTarget, scanMessage } from './scan-target.mjs';
import { resolvePolicy } from './policy-resolver.mjs';
import { atomicWrite, withLock } from './atomic-write.mjs';
import { commitParents, resolveCommit } from './history-scan.mjs';

const VERSION = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version;
const CLI_PATH = fileURLToPath(new URL('../bin/aimhooman.mjs', import.meta.url));
const PACKAGE_ROOT = fileURLToPath(new URL('../', import.meta.url));
const PROFILES = new Set(['clean', 'strict', 'compliance']);
const MINIMUM_GIT_VERSION = [2, 28, 0];
const LIFECYCLE_LOCK_OPTIONS = { retries: 1000 };

function tryRepo() {
    try {
        return openRepo();
    } catch {
        return null;
    }
}

// Whether the hook runs in a bare repository, the one place a global dispatcher
// has nothing to guard. core.bare is a line in .git/config, so a repository with a
// worktree can be made to say true by one `git config core.bare true`, and with it
// every ref update and push would pass unscanned. A repository's own control
// directory is named .git, whatever the setting says, so one that is named so
// has a worktree beside it and is not bare.
function currentRepositoryIsBare() {
    try {
        const [bare, gitDir = ''] = execFileSync('git', ['rev-parse', '--is-bare-repository', '--absolute-git-dir'], {
            encoding: 'utf8',
            stdio: ['ignore', 'pipe', 'ignore'],
            ...childLimit(),
        }).trim().split('\n');
        return bare === 'true' && basename(gitDir) !== '.git';
    } catch {
        return false;
    }
}

// The per-scan budget sizes the `cat-file --batch` read buffer, so a value that
// travelled with a clone would let a hostile repository drive the verifier out
// of memory instead of being rejected by it. These stay in the environment for
// that reason, never in .aimhooman.json, and a raise is capped for the same one.
// Lowering needs no ceiling: a smaller budget only skips more, and a skip is
// already an incomplete scan, which fails closed at 31.
const MAX_SCAN_LIMIT_BYTES = 1 << 30;

// Crossing a scan budget marks the scan incomplete on every profile, and an
// incomplete scan is a ref update the reference-transaction hook refuses — the
// one boundary --no-verify does not skip. A repository tracking a lockfile, an
// image or a vendored bundle over the default therefore could not commit at all,
// and "reduce the target or limits and retry" named something no flag, schema
// field or config key could do. This is that knob.
function scanLimits() {
    const limits = {};
    for (const [key, name] of [
        ['maxFileBytes', 'AIMHOOMAN_MAX_FILE_BYTES'],
        ['maxTotalBytes', 'AIMHOOMAN_MAX_TOTAL_BYTES'],
    ]) {
        const raw = process.env[name];
        if (raw === undefined || raw === '') continue;
        if (!/^\d+$/.test(raw)) {
            throw new ArgumentError(`${name} must be a whole number of bytes; got "${visible(raw)}"`);
        }
        const value = Number(raw);
        if (value < 1 || value > MAX_SCAN_LIMIT_BYTES) {
            throw new ArgumentError(
                `${name} must be between 1 and ${MAX_SCAN_LIMIT_BYTES} bytes; got ${raw}`
            );
        }
        limits[key] = value;
    }
    return limits;
}

function configuredEngine(profile, repo) {
    const { engine, errors } = newEngineWithDiagnostics(profile, repo?.stateDir);
    if (errors.length && profile === 'strict') {
        throw new Error(errors.map((error) => error.message).join('; '));
    }
    for (const error of errors) {
        process.stderr.write(`aimhooman: warning: ${error.message}; pack skipped\n`);
    }
    if (repo) {
        const ov = loadOverrides(repo.stateDir);
        const ordinary = (entries) => entries.filter((entry) => (
            entry.scope === undefined
            || entry.scope === 'path'
            || entry.scope === 'rule'
        ));
        engine.setOverrides(ordinary(ov.allow), ordinary(ov.deny));
    }
    return engine;
}

function main(argv) {
    const [cmd, ...rest] = argv;
    // Subcommand-level --help: `aimhooman override --help` (or `init -h`, etc.)
    // previously fell into the subcommand's strict argument parser, which rejects
    // --help as an unknown option and exits 20. Recognise a leading help flag on
    // any real subcommand and route to usage() instead, so help works everywhere.
    // The top-level help forms (cmd itself is help/--help/-h) are handled in the
    // switch below.
    const SUBCOMMAND_HELP_FLAGS = new Set(['--help', '-h', 'help']);
    const knownSubcommands = new Set([
        'check', 'audit', 'scan', 'precommit', 'commitmsg', 'refcheck', 'pushcheck', 'init',
        'status', 'explain', 'allow', 'deny', 'override', 'review',
        'policy-review', 'fix', 'doctor', 'uninstall',
    ]);
    if (knownSubcommands.has(cmd) && rest.length && SUBCOMMAND_HELP_FLAGS.has(rest[0])) {
        usage();
        return 0;
    }
    switch (cmd) {
        case 'check':
            return cmdCheck(rest);
        case 'audit':
        case 'scan':
            return cmdCheck(['--tracked', ...rest]);
        case 'precommit':
            return cmdPrecommit(rest);
        case 'commitmsg':
            return cmdCommitmsg(rest);
        case 'refcheck':
            return cmdRefcheck(rest);
        case 'pushcheck':
            return cmdPushcheck(rest);
        case 'init':
            return cmdInit(rest);
        case 'status':
            return cmdStatus(rest);
        case 'explain':
            return cmdExplain(rest);
        case 'allow':
            return cmdOverride(rest, true);
        case 'deny':
            return cmdOverride(rest, false);
        case 'override':
            return cmdOverrideLifecycle(rest);
        case 'review':
            return cmdReview(rest);
        case 'policy-review':
            return cmdPolicyReview(rest);
        case 'fix':
            return cmdFix(rest);
        case 'doctor':
            return cmdDoctor(rest);
        case 'uninstall':
            return cmdUninstall(rest);
        case 'version':
        case '--version':
        case '-v':
            parseNoArguments(rest);
            console.log(VERSION);
            return 0;
        case undefined:
        case 'help':
        case '--help':
        case '-h':
            parseNoArguments(rest);
            usage();
            return 0;
        default:
            console.error(`aimhooman: unknown command "${cmd}"`);
            usage();
            return 20;
    }
}

export function runCli(argv) {
    try {
        return main(argv);
    } catch (error) {
        if (error instanceof ArgumentError) {
            console.error(`aimhooman: ${error.message}`);
            return 20;
        }
        console.error(`aimhooman: ${error.message}`);
        return expectedErrorCode(error);
    }
}

function parseNoArguments(args) {
    parseArguments(args, { maxPositionals: 0 });
}

function snapshotFile(path) {
    try {
        const stat = lstatSync(path);
        if (stat.isSymbolicLink()) return { path, existed: true, untouched: true };
        if (!stat.isFile()) throw new Error(`refusing to replace non-file path "${path}"`);
        return { path, existed: true, data: readFileSync(path), mode: stat.mode & 0o777 };
    } catch (error) {
        if (error?.code === 'ENOENT') return { path, existed: false };
        throw error;
    }
}

function restoreSnapshot(snapshot) {
    if (snapshot.untouched) return;
    if (!snapshot.existed) {
        rmSync(snapshot.path, { force: true });
        return;
    }
    atomicWrite(snapshot.path, snapshot.data, { mode: snapshot.mode });
    chmodSync(snapshot.path, snapshot.mode);
}

function gitConfigAtScope(root, scope, key, flags = []) {
    try {
        return execFileSync('git', ['config', scope, ...flags, '--get', key], {
            cwd: root,
            encoding: 'utf8',
            stdio: ['ignore', 'pipe', 'ignore'],
            ...childLimit(),
        }).trim();
    } catch {
        return '';
    }
}

// The global core.hooksPath as Git applies it: ~ expanded and include.path
// followed, neither of which a plain --global read does.
function globalHooksPath() {
    return gitConfigAtScope(process.cwd(), '--global', 'core.hooksPath', ['--includes', '--type=path']);
}

function gitVersion() {
    try { return execFileSync('git', ['--version'], { encoding: 'utf8', ...childLimit() }).trim(); }
    catch { return 'Git unavailable'; }
}

function supportedGitVersion() {
    const display = gitVersion();
    const match = /^git version (\d+)\.(\d+)(?:\.(\d+))?/.exec(display);
    if (!match) return { supported: false, display };
    const version = [Number(match[1]), Number(match[2]), Number(match[3] || 0)];
    const supported = version.some((value, index) => value > MINIMUM_GIT_VERSION[index]
        && version.slice(0, index).every((prior, priorIndex) => prior === MINIMUM_GIT_VERSION[priorIndex]))
        || version.every((value, index) => value === MINIMUM_GIT_VERSION[index]);
    return { supported, display, version };
}

function rejectUnsupportedGit() {
    const current = supportedGitVersion();
    if (current.supported) return false;
    console.error(
        `aimhooman: Git 2.28.0 or newer is required for the reference-transaction guard; found ${current.display}`
    );
    return true;
}

// The prevention layer keeps AI artifacts out of `git status`, which
// also keeps their exclusion silent — a `git add .` never tells the developer
// the chat log did not make the commit. Name the artifacts once per set
// change. The worktree walk is pathspec-pruned to the anchored managed
// patterns (~15ms; a bare ignored-listing costs ~150ms on a large tree), so
// `**/`-prefixed duplicates are skipped: nested artifacts still get excluded,
// they just do not get the notice. Informational only — it must never change
// an exit code, so every failure inside degrades to silence.
const IGNORED_NOTICE_VERSION = 1;
function noticeIgnoredArtifacts(repo) {
    try {
        const patterns = managedPatterns(repo.excludeFile)
            .filter((pattern) => !pattern.startsWith('**/'));
        if (!patterns.length) return;
        const paths = ignoredByPatterns(repo, patterns).sort();
        if (!paths.length) return;
        const hash = createHash('sha256').update(paths.join('\0')).digest('hex');
        const statePath = join(repo.stateDir, 'ignored-notice.json');
        let previous = null;
        try { previous = JSON.parse(readFileSync(statePath, 'utf8')); } catch { /* first run or corrupt state */ }
        if (previous?.version === IGNORED_NOTICE_VERSION && previous.hash === hash) return;
        mkdirSync(repo.stateDir, { recursive: true });
        writeFileSync(statePath, JSON.stringify({ version: IGNORED_NOTICE_VERSION, hash }));
        const shown = paths.slice(0, 5);
        const more = paths.length - shown.length;
        process.stderr.write(
            `aimhooman: ${paths.length} AI artifact(s) present locally are kept out of commits: `
            + `${shown.map(visible).join(', ')}${more ? `, and ${more} more` : ''} `
            + "(they stay on disk; 'git status --ignored' lists them; shown once per set change)\n"
        );
    } catch { /* informational only */ }
}

function cmdPrecommit(args) {
    parseNoArguments(args);
    const repo = tryRepo();
    if (!repo) { console.error('aimhooman: not a git repository'); return 30; }
    const limits = scanLimits();
    // pre-merge-commit runs after Git has computed the merge, and the commit takes
    // its tree from that result: a path unstaged here stays in the commit and leaves
    // a staged deletion behind. The merge heads are not written yet either. Off
    // strict, the final guard reads what the merge adds and every commit it brings
    // in; strict stops the merge here.
    if (process.env.AIMHOOMAN_ACTIVE_HOOK === 'pre-merge-commit') {
        let mergeProfile = 'strict';
        try { mergeProfile = resolveStagedPolicy(repo).policy.profile; } catch { /* the scan below reports it */ }
        if (mergeProfile !== 'strict') return dispatchHooksChanged(repo, mergeProfile) ? 20 : 0;
    }
    let scan;
    try {
        scan = scanGitTarget(repo, { kind: 'staged', limits });
    } catch (e) {
        console.error(`aimhooman: cannot scan staged content: ${e.message}`);
        return expectedErrorCode(e);
    }
    emitDiagnostics(scan.diagnostics);
    const profile = scan.profile;
    const allFindings = scan.findings;
    if (dispatchHooksChanged(repo, profile)) return 20;
    const reviews = allFindings.filter((f) => f.decision === 'review');
    const blocks = allFindings
        .filter((f) => f.decision === 'block');
    if (!blocks.length) {
        if (reviews.length) {
            process.stderr.write(human(reviews, tone()));
            recordReviewsShown(repo);
        }
        if (!scan.complete) {
            // Strict stops on an unchecked remainder. Clean/compliance go ahead
            // with a warning — printed once per tree across all of a commit's
            // hooks (see warnIncompleteOnce). The clean marker stays unwritten
            // so commit-msg does not skip its own tree scan.
            if (profile === 'strict') {
                process.stderr.write(incompleteMessage(scan));
                return 31;
            }
            // This branch's contract is "warn and continue", so the dedup key is
            // best-effort: a write-tree that cannot answer (unwritable odb, a
            // corrupt index) must degrade to an undeduplicated warning, never
            // convert the warning into a stopped commit.
            let warnTreeSha = null;
            try { warnTreeSha = stagedTreeSha(repo); } catch { /* warn without dedup */ }
            warnIncompleteOnce(repo, warnTreeSha, scan);
            return 0;
        }
        if (profile === 'strict' && reviews.length) return 11;
        // Marker dedup: record that this staged tree scanned clean so the
        // upcoming commit-msg hook can skip its duplicate tree scan. The tree
        // sha is the same value the commit-msg dispatcher computes via
        // `git write-tree`; the index is unchanged on this no-block path, so the
        // sha is stable. A missing/stale/mismatched marker makes commit-msg
        // fall back to the full scan, so this is purely an optimization.
        recordPrecommitClean(repo, profile);
        noticeIgnoredArtifacts(repo);
        return 0;
    }
    if (profile === 'strict') {
        process.stderr.write(human(allFindings, tone()));
        if (!scan.complete) process.stderr.write(incompleteMessage(scan));
        // Unstaging a path the other side holds would not get the merge past the
        // final guard, which reads the commits being merged.
        if (process.env.AIMHOOMAN_ACTIVE_HOOK === 'pre-merge-commit' || mergeHeads(repo).length) {
            const open = blocks.filter((finding) => !acknowledgedByReview(finding));
            const way = !open.length
                ? 'the review above acknowledges the path here'
                : open.length === blocks.length
                    ? "for a path the other side of this merge already holds, 'aimhooman allow <path>' lets it through here"
                    : "the review above acknowledges the paths it covers, and for another path the other side of this merge already holds, "
                        + "'aimhooman allow <path>' lets it through here";
            process.stderr.write(`aimhooman: ${way}; 'git merge --abort' ends the merge\n`);
        }
        return 10;
    }
    const paths = [...new Set(blocks.map((f) => f.path).filter(Boolean))];
    if (mergeHeads(repo).length) {
        const diffFromHead = new Set(stagedPaths(repo));
        const unstageable = paths.filter((path) => !diffFromHead.has(path));
        if (unstageable.length) {
            process.stderr.write(human(allFindings, tone()));
            if (!scan.complete) process.stderr.write(incompleteMessage(scan, { blocking: false }));
            process.stderr.write(
                `aimhooman: cannot unstage ${unstageable.map(visible).join(', ')} during a merge because the index matches HEAD; `
                + "remove it with 'git rm --cached <path>' or run 'git merge --abort'\n",
            );
            return 10;
        }
    }
    let emptied = false;
    try {
        const repair = repairStagedBlocks(repo, blocks, paths);
        emptied = repair.emptied;
        const stopped = emptied
            ? (repair.collateral.length
                ? ' — the index is empty now, so the commit is stopped rather than left empty'
                : ' — nothing else was staged, so the commit is stopped rather than left empty')
            : '';
        process.stderr.write(
            `aimhooman: unstaged ${paths.length} file(s) from this commit: ${paths.map(visible).join(', ')} (index only; nothing on disk was deleted)${stopped}\n`
        );
        if (repair.collateral.length) {
            process.stderr.write(
                `aimhooman: also restored ${repair.collateral.length} staged deletion(s) that could be the source of a rename Git cannot detect: ` +
                `${repair.collateral.map(visible).join(', ')} — stage the removal again with 'git rm --cached <path>', ` +
                "or 'git rm <path>' if you deleted it on disk too\n"
            );
        }
    } catch (e) {
        process.stderr.write(
            `aimhooman: could not unstage protected files: ${e.message} ` +
            '(commit stopped; repair the index and retry)\n'
        );
        return 10;
    }
    // The summary above cannot name a cause without guessing which rule fired,
    // and it used to be the only thing printed for a block. Let the findings
    // speak instead: human() already carries the rule id, the path, the reason
    // and the remediation, and redacts secret-category text from local packs.
    // It labels each one BLOCK, which is the decision that unstaged the path,
    // not a stopped commit; the summary above says what actually happened to
    // them.
    process.stderr.write(human([...blocks, ...reviews], tone()));
    // Only frictionless profiles reach the repair path (strict returned 10
    // above), so an incomplete post-repair scan is a warning, not a stop: the
    // reference-transaction guard rescans the introduced commit.
    if (!scan.complete) process.stderr.write(incompleteMessage(scan, { blocking: false }));
    // Git refuses a commit with nothing staged; repair runs after git has already
    // decided otherwise, so carrying on here mints the empty commit git would
    // not. The request was to commit the artifact, not to stamp the history with
    // its message and no content.
    if (emptied) return 10;
    if (reviews.length) recordReviewsShown(repo);
    if (scan.complete) noticeIgnoredArtifacts(repo);
    return 0;
}

function cmdCommitmsg(args) {
    const { options, positionals } = parseArguments(args, {
        options: {
            tree: { names: ['--tree'], type: 'string' },
        },
        minPositionals: 1,
        maxPositionals: 1,
    });
    const file = positionals[0];
    const treeOid = options.tree ? normalizeObjectId(options.tree, false) : null;
    const repo = tryRepo();
    if (!repo) { console.error('aimhooman: not a git repository'); return 30; }
    // A .aimhooman-bak from an earlier commit went stale the moment that commit
    // finished, and git reuses this message path. Clear the previous run's backup
    // now, before this run may write its own, so at most one ever lingers.
    try { rmSync(`${file}.aimhooman-bak`, { force: true }); } catch { /* best effort */ }
    // Frictionless profiles (clean/compliance) never cancel a commit merely
    // because the message file cannot be read; only strict fails closed.
    const againstWouldBeTree = (fn) => treeOid
        ? withIndexFromTree(repo, treeOid, fn)
        : fn();
    let messageBytes;
    let cut;
    let validUtf8;
    let scan;
    let treeScan = null;
    try {
        const outcome = againstWouldBeTree(() => {
            let bytes;
            try {
                bytes = readFileSync(file);
            } catch (readError) {
                let hookProfile = 'strict';
                try {
                    hookProfile = resolveStagedPolicy(repo).policy.profile;
                } catch (policyError) {
                    if (treeOid) return { stage: 'policy', error: policyError };
                    // Without --tree, an unreadable policy still cannot prove a
                    // frictionless profile; fail closed below.
                }
                return { stage: 'read', error: readError, hookProfile };
            }
            const kept = keptMessage(repo, bytes);
            const limits = scanLimits();
            const message = scanMessage(repo, kept.text, { target: 'staged' });
            // Marker dedup: if pre-commit already scanned this exact tree
            // clean (matching sha + effective profile + complete), skip the
            // duplicate ~170ms tree scan. The marker is self-invalidating
            // (any index mutation changes the tree sha), and a missing, stale,
            // or mismatched marker falls back to the full scan.
            const tree = treeOid && precommitCleanMatches(repo, treeOid, message.profile)
                ? null
                : (treeOid ? scanGitTarget(repo, { kind: 'staged', limits }) : null);
            return { stage: 'ok', messageBytes: bytes, ...kept, message, tree };
        });
        if (outcome.stage === 'policy') {
            console.error(`aimhooman: cannot inspect would-be commit policy: ${outcome.error.message}`);
            return expectedErrorCode(outcome.error);
        }
        if (outcome.stage === 'read') {
            if (outcome.hookProfile === 'strict') {
                console.error(`aimhooman: cannot read message file: ${outcome.error.message}`);
                return 30;
            }
            if (dispatchHooksChanged(repo, outcome.hookProfile)) return 20;
            console.error(`aimhooman: could not read message file: ${outcome.error.message}; skipping commit-msg guard`);
            return 0;
        }
        ({ messageBytes, cut, validUtf8, message: scan, tree: treeScan } = outcome);
    } catch (e) {
        if (e instanceof ArgumentError) throw e;
        console.error(`aimhooman: cannot inspect commit message: ${e.message}`);
        return expectedErrorCode(e);
    }
    emitDiagnostics(scan.diagnostics);
    if (treeScan) emitDiagnostics(treeScan.diagnostics);
    const { profile, findings } = scan;
    if (treeScan) {
        const treeCode = exitCode(treeScan.findings, treeScan.profile, treeScan.complete, { advisoryReviews: true });
        if (treeCode !== 0) {
            if (treeScan.findings.length) process.stderr.write(human(treeScan.findings, tone()));
            if (!treeScan.complete) process.stderr.write(incompleteMessage(treeScan, { blocking: treeScan.profile === 'strict' }));
            return treeCode;
        }
        // exitCode passes an incomplete tree scan on frictionless profiles; the
        // skip still names itself so the commit does not sail through silently.
        // pre-commit already printed this exact gap for this tree; warn once.
        if (!treeScan.complete) warnIncompleteOnce(repo, treeOid, treeScan);
    }
    if (dispatchHooksChanged(repo, profile)) return 20;
    // Strict must fail closed on an incomplete scan: a block still wins (10),
    // otherwise an incomplete strict scan stops the commit (31) like cmdPrecommit.
    if (profile === 'strict' && !scan.complete) {
        if (findings.length) process.stderr.write(human(findings, tone()));
        process.stderr.write(incompleteMessage(scan));
        return findings.some((finding) => finding.decision === 'block') ? 10 : 31;
    }
    if (!scan.complete) warnIncompleteOnce(repo, treeOid, scan);
    if (!findings.length) return 0;
    const blocks = findings.filter((finding) => finding.decision === 'block');
    if (profile === 'strict') {
        process.stderr.write(human(findings, tone()));
        return blocks.length ? 10 : 11;
    }
    const { cleaned, removed } = scan.repair;
    if (removed.length) {
        if (!validUtf8) {
            process.stderr.write('aimhooman: commit message is not valid UTF-8; no bytes were changed because a safe repair cannot be proved\n');
            process.stderr.write(human(findings, tone()));
            return 10;
        }
        try {
            writeRepaired(file, messageBytes, cleaned, cut);
        } catch (e) {
            // blocks.length is always > 0 here: removed entries are block findings
            // and blocks ⊇ removed, so this path always stops the commit (exit 10).
            process.stderr.write(`aimhooman: could not clean commit message: ${e.message}; commit stopped\n`);
            process.stderr.write(human(findings, tone()));
            return 10;
        }
        process.stderr.write(`aimhooman: stripped ${removed.length} AI attribution line(s); backup at ${file}.aimhooman-bak\n`);
    }
    const remaining = removed.length ? (scan.remaining ?? []) : findings;
    const blocked = remaining.some((finding) => finding.decision === 'block');
    if (remaining.length) {
        process.stderr.write(human(remaining, tone()));
        if (!blocked && treeOid) recordReviewsShown(repo, treeOid);
    }
    return blocked ? 10 : 0;
}

// The part of a message file that reaches the commit, and where in the file it ends.
function keptMessage(repo, bytes) {
    const cut = scissorsOffset(repo, bytes);
    const text = bytes.subarray(0, cut).toString('utf8');
    return { cut, text, validUtf8: Buffer.from(text).equals(bytes.subarray(0, cut)) };
}

// The message as it was goes beside the file, as private as the file is, and the repaired
// text where a link to it leads: a rename would put a file in the place of the link.
function writeRepaired(file, bytes, cleaned, cut) {
    const backup = `${file}.aimhooman-bak`;
    let backupStat = null;
    try { backupStat = lstatSync(backup); } catch (e) { if (e?.code !== 'ENOENT') throw e; }
    if (backupStat?.isSymbolicLink()) {
        throw new Error(`refusing to replace symlink backup "${backup}"`);
    }
    const priorBackup = snapshotFile(backup);
    atomicWrite(backup, bytes, { mode: statSync(file).mode & 0o777 });
    try {
        atomicWrite(realpathSync(file), Buffer.concat([Buffer.from(cleaned), bytes.subarray(cut)]));
    } catch (error) {
        try { restoreSnapshot(priorBackup); } catch { /* keep the write error */ }
        throw error;
    }
}

// Git cuts a message file at its scissors line, which `git commit -v` writes
// above the diff it shows, so nothing from that line on reaches the commit. It
// cuts for commit.verbose, and when the message is edited for -v (the diff is
// below the line) or commit.cleanup=scissors. A scissors line typed into -F
// text otherwise stays: without an editor, Git runs this hook with GIT_EDITOR=:.
// The line opens with the comment string, which core.commentChar and
// core.commentString both set; the last one read wins.
function scissorsOffset(repo, bytes) {
    if (!bytes.includes(' >8 ')) return bytes.length;
    let comment = '#';
    let cuts = false;
    const edited = process.env.GIT_EDITOR !== ':';
    try {
        const settings = execFileSync('git', [
            'config', '-z', '--get-regexp', '^(core\\.comment(char|string)|commit\\.(cleanup|verbose))$',
        ], {
            cwd: repo.root,
            encoding: 'utf8',
            stdio: ['ignore', 'pipe', 'ignore'],
            ...childLimit(),
        }).split('\0').filter(Boolean).map((entry) => {
            // A key without a value stands alone, and is true.
            const [key, ...value] = entry.split('\n');
            return [key.toLowerCase(), value.length ? value.join('\n') : 'true'];
        });
        const last = settings.filter(([key]) => key.startsWith('core.comment')).at(-1);
        if (last) comment = last[1];
        const value = (name) => settings.filter(([key]) => key === name).at(-1)?.[1] ?? '';
        cuts = (edited && value('commit.cleanup').toLowerCase() === 'scissors')
            || !/^(?:|false|no|off|0)$/i.test(value('commit.verbose'));
    } catch { /* none is set */ }
    // auto picks one of these per commit. Cutting at the latest of their first
    // lines never drops text Git keeps.
    const framed = Buffer.concat([Buffer.from('\n'), bytes]);
    const found = (/^auto$/i.test(comment) ? [...'#;@!$%^&|:'] : [comment])
        .map((candidate) => framed.indexOf(`\n${candidate} ------------------------ >8 ------------------------\n`))
        .filter((offset) => offset >= 0);
    if (!found.length) return bytes.length;
    const offset = Math.max(...found);
    return cuts || (edited && framed.indexOf('\ndiff --git ', offset + 1) >= 0) ? offset : bytes.length;
}

function cmdPushcheck(args) {
    parseNoArguments(args);
    let input;
    try { input = readFileSync(0, 'utf8'); }
    catch (error) {
        console.error(`aimhooman: cannot read pre-push input: ${error.message}`);
        return 30;
    }
    // pre-push lines: <local ref> <local oid> <remote ref> <remote oid>. What
    // matters is which objects are about to be published; the local ref only
    // keeps the branch they come from from vouching for them. Git passes it as
    // typed when it names no ref, so `main@{1 minute ago}` arrives with its
    // spaces, and that names no branch. Deletions (zero local oid)
    // carry nothing and were already filtered by the dispatcher, but
    // belt-and-braces here since pushcheck can be driven directly.
    const updates = [];
    for (const line of input.split(/\r?\n/).filter(Boolean)) {
        const match = /^(.+) (\S+) (\S+) (\S+)$/.exec(line);
        if (!match) {
            console.error('aimhooman: malformed pre-push input; push stopped');
            return 30;
        }
        const [, localRef, localOid, remoteRef, remoteOid] = match;
        if (!/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/.test(localOid)
            || !/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/.test(remoteOid)) {
            console.error('aimhooman: malformed object ID in pre-push input; push stopped');
            return 30;
        }
        if (/^0+$/.test(localOid)) continue;
        updates.push({ oldObjectId: remoteOid, newObjectId: localOid, ref: remoteRef, source: localRef });
    }
    if (!updates.length) {
        const repo = tryRepo();
        return repo && dispatchHooksChanged(repo, 'clean') ? 20 : 0;
    }
    const repo = tryRepo();
    if (!repo) {
        // Same bare carve-out as refcheck: a global dispatcher must stay
        // transparent where no worktree/index policy boundary exists.
        if (currentRepositoryIsBare()) return 0;
        console.error('aimhooman: not a git repository');
        return 30;
    }
    let commits;
    // What a fetch by address left in FETCH_HEAD holds as much as a remote-tracking ref.
    const fetchedTips = fetchHeadObjects(repo);
    try {
        // Publishing is the act being gated, so every commit a push sends is read
        // unless someone else made it and a fetch holds it: a rejected commit
        // pushed by raw oid has no local branch to vouch for its message, and one
        // a remote already has is not the developer's to fix. Reachability
        // trust stays with refs/heads/*, exactly as in refcheck: remote
        // tracking refs arrive ungated via fetch.
        commits = resolveIntroduced(repo, updates, {
            includeStagedContexts: false,
            authorship: 'received',
            fetchedTips,
        });
    }
    catch (error) {
        console.error(`aimhooman: cannot resolve pushed commits: ${error.message}`);
        return 30;
    }
    const code = scanProposedCommits(repo, commits, {
        limits: scanLimits(),
        // Reviews showed when each commit was made; a push repeats nothing.
        printReviews: false,
        receivedAdvisory: true,
        pushing: true,
        fetchedTips,
        rejectNote: (revision) =>
            `aimhooman: push of commit ${revision} was rejected before any objects were sent\n`,
    });
    if (code !== 0) return code;
    // Same last-veto-point integrity check as refcheck: if a chained
    // predecessor removed any required dispatcher, every profile stops.
    if (dispatchHooksChanged(repo, 'clean')) return 20;
    return 0;
}

// Hooks an earlier release wrote keep guarding, but repair less: their commit-msg leaves a
// message alone that this release would have cleaned before the commit was made.
function earlierHooksNote(repo) {
    try {
        return hookDiagnostics(repo, { compare: true }).some((hook) => hook.managed && hook.outdated)
            ? "aimhooman: note: this repository's hooks were written by an earlier release; run 'aimhooman init' to update them, then retry\n"
            : '';
    } catch {
        return '';
    }
}

function cmdRefcheck(args) {
    const { positionals } = parseArguments(args, {
        minPositionals: 1,
        maxPositionals: 1,
    });
    const phase = positionals[0];
    if (!['preparing', 'prepared', 'committed', 'aborted'].includes(phase)) {
        throw new ArgumentError('refcheck phase must be preparing, prepared, committed, or aborted');
    }
    // Git 2.54 added an earlier `preparing` callback. At that point references
    // are not locked and symbolic refs are not resolved, so keep the full scan
    // at `prepared`. Do not return before checking dispatcher integrity, though:
    // a chained hook could otherwise delete this hook between the two phases.
    if (phase === 'committed' || phase === 'aborted') return 0;

    const repo = tryRepo();
    if (phase === 'preparing') {
        // This phase never scans, and without a repository there is no
        // dispatcher directory to inspect either. Git fires it while `git init`
        // is still building the repository, so refusing here would only stop
        // repository creation on behalf of a phase with nothing to say.
        return repo && dispatchHooksChanged(repo, 'clean') ? 20 : 0;
    }
    let input;
    try { input = readFileSync(0, 'utf8'); }
    catch (error) {
        console.error(`aimhooman: cannot read proposed reference updates: ${error.message}`);
        return 30;
    }
    const updates = [];
    // HEAD can name a ref outside refs/heads, and a commit made there moves
    // that ref alone. Read HEAD only for such a line, so a branch never pays.
    let headRef = null;
    // What the same transaction writes to remote-tracking refs counts as
    // fetched, as does FETCH_HEAD: a fetch into a local branch writes both.
    const remoteTips = [];
    for (const line of input.split(/\r?\n/).filter(Boolean)) {
        const match = /^(\S+) (\S+) (.+)$/.exec(line);
        if (!match) {
            console.error('aimhooman: malformed reference-transaction input; update stopped');
            return 30;
        }
        const [, oldObjectId, newObjectId, ref] = match;
        if (ref.startsWith('refs/remotes/') && /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/.test(newObjectId)
            && !/^0+$/.test(newObjectId)) {
            remoteTips.push(newObjectId);
        }
        if (ref !== 'HEAD' && !ref.startsWith('refs/heads/')) {
            headRef ??= repo ? symbolicHead(repo) : '';
            if (ref !== headRef) continue;
        }
        // A symbolic ref (HEAD, or a branch made with git symbolic-ref) names another
        // ref and holds no commit of its own: the branch it names was scanned when it
        // moved. Pointing one elsewhere, or deleting it, introduces nothing; turning
        // one into a direct ref (update-ref --no-deref) does, and is not skipped.
        if (newObjectId.startsWith('ref:') || (oldObjectId.startsWith('ref:') && /^0+$/.test(newObjectId))) continue;
        const validNew = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/.test(newObjectId);
        const symrefConverted = oldObjectId.startsWith('ref:') && validNew;
        const effectiveOld = symrefConverted ? '0'.repeat(newObjectId.length) : oldObjectId;
        if (!/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/.test(effectiveOld) || !validNew) {
            console.error('aimhooman: malformed object ID in reference transaction; update stopped');
            return 30;
        }
        if (/^0+$/.test(newObjectId)) continue;
        // Detaching HEAD writes it as a direct ref for the first time, so the
        // old value arrives as zeros. That transition only navigates to a
        // commit that already exists (fetched history, a tag, FETCH_HEAD); it
        // introduces nothing to any branch, and a commit made while detached
        // still arrives with the previous position as its old value. Scanning
        // the detach as a branch creation vetoed plain `git checkout <sha>`
        // over fetched history and prescribed index repairs that do not apply.
        // A commit minted by plumbing can hide here only until it touches a
        // branch or a push, where the other guards still scan it.
        if (ref === 'HEAD' && /^0+$/.test(oldObjectId)) continue;
        updates.push({ oldObjectId: effectiveOld, newObjectId, ref });
    }

    if (!repo) {
        // Git writes the initial HEAD inside a reference transaction and fires
        // this hook while the repository is still being built: GIT_DIR is
        // exported but nothing can be queried yet, so every rev-parse fails,
        // --is-bare-repository included. The bare carve-out below therefore
        // cannot speak for `git init` or `git init --bare`, and reading the
        // silence as "not a git repository" aborted the transaction and left a
        // half-built .git behind that a second `git init` could not repair.
        // That payload is `0000..0000 ref:refs/heads/<name> HEAD`, which the
        // symref filter above already dropped, so no policy-relevant update
        // survives and there is nothing to scan. The scope is "the payload
        // carries nothing", never "git failed to answer": a transaction holding
        // a real object still demands a repository, so no one can disable the
        // last veto by arranging for openRepo to fail.
        if (!updates.length) return 0;
        // Global hooks also run in bare repositories. Bare repositories have no
        // worktree/index policy boundary and are intentionally unsupported, so
        // a global dispatcher must remain transparent there instead of making
        // every receive-pack or update-ref fail merely because --show-toplevel
        // is unavailable.
        if (currentRepositoryIsBare()) return 0;
        console.error('aimhooman: not a git repository');
        return 30;
    }

    // A forced update (`switch -C`, `branch -f`, update-ref with no old value)
    // arrives with the same zero old value as a creation. At prepared the
    // branch still holds what it held, so read it: only a branch that does not
    // exist yet is new.
    for (const update of updates) {
        if (update.ref === 'HEAD' || !/^0+$/.test(update.oldObjectId)) continue;
        try {
            const current = refObjectId(repo, update.ref);
            if (current) Object.assign(update, { oldObjectId: current, forced: true });
        } catch (error) {
            console.error(`aimhooman: cannot read ${update.ref}: ${error.message}`);
            return 30;
        }
    }

    let commits;
    const fetchedTips = [...remoteTips, ...fetchHeadObjects(repo)];
    try {
        commits = resolveIntroduced(repo, updates, { firstBranchFromRemotes: true, fetchedTips });
    }
    catch (error) {
        console.error(`aimhooman: cannot resolve proposed commits: ${error.message}`);
        return 30;
    }
    // git am keeps its state in the same directory but runs no pre-commit.
    const rebasing = ['rebase-merge', join('rebase-apply', 'rebasing')].some((path) => existsSync(join(repo.gitDir, path)));
    const code = scanProposedCommits(repo, commits, {
        limits: scanLimits(),
        afterPrecommit: true,
        fetchedTips,
        receivedAdvisory: true,
        // A rebase replays commits whose reviews showed when they were made, and it
        // moves HEAD onto what came in before it replays anything: the note for that
        // history was printed then, not again for the branch update that ends it.
        printReviews: !rebasing,
        receivedNote: !(rebasing && updates.every(({ ref }) => ref.startsWith('refs/heads/'))),
        rejectNote: (revision) =>
            `aimhooman: proposed commit ${revision} was rejected before refs changed\n`
            // The vetoed commit stays in the object store: the ref never
            // moved, but the bytes — including whatever triggered the block —
            // are still on disk. Whether gc collects it depends on other refs,
            // so phrase the cleanup as conditional; rotating an exposed secret
            // stays the operator's call either way.
            + 'aimhooman: note: the rejected commit object remains in the local object store; '
            + "if nothing else references it, 'git gc --prune=now' removes it when you are done inspecting\n"
            // Git writes the work tree and the index before it asks for the ref.
            + "aimhooman: note: the work tree and index may already show the rejected commit; 'git status' shows what is left, "
            + "'git merge --abort', 'git rebase --abort', 'git cherry-pick --abort', 'git revert --abort' or "
            + "'git am --abort' ends the operation under way, and 'git reset --hard HEAD' returns the files "
            + 'to the current commit and discards uncommitted changes\n'
            + earlierHooksNote(repo),
    });
    if (code !== 0) return code;
    // The reference-transaction hook is the last veto point. If its chained
    // predecessor removed any required dispatcher, every profile stops: there
    // is no downstream guard that can repair the lost boundary safely.
    if (dispatchHooksChanged(repo, 'clean')) return 20;
    return 0;
}

function cmdCheck(args) {
    const { options: o } = parseArguments(args, {
        options: {
            staged: { names: ['--staged'], type: 'boolean' },
            tracked: { names: ['--tracked'], type: 'boolean' },
            json: { names: ['--json'], type: 'boolean' },
            message: { names: ['--message', '-m'], type: 'string' },
            profile: { names: ['--profile'], type: 'string', choices: [...PROFILES] },
            commit: { names: ['--commit'], type: 'string' },
            range: { names: ['--range'], type: 'string' },
            advisoryReviews: { names: ['--advisory-reviews'], type: 'boolean' },
        },
        conflicts: [['staged', 'tracked', 'commit', 'range']],
        maxPositionals: 0,
    });
    if (o.message && (o.commit || o.range)) {
        throw new ArgumentError('--message cannot be combined with --commit or --range; Git object messages are scanned automatically');
    }
    const repo = tryRepo();
    if (!repo) {
        console.error('aimhooman: not a git repository');
        return 30;
    }
    let messageText;
    if (o.message) {
        try {
            messageText = keptMessage(repo, readFileSync(o.message)).text;
        } catch (e) {
            console.error(`aimhooman: cannot read message file: ${e.message}`);
            return 30;
        }
    }
    const limits = scanLimits();
    let scan;
    try {
        if (o.message && !o.staged && !o.tracked) {
            scan = scanMessage(repo, messageText, {
                target: 'staged',
                explicitProfile: o.profile,
            });
        } else {
            scan = scanGitTarget(repo, {
                kind: o.tracked ? 'tracked' : o.commit ? 'commit' : o.range ? 'range' : 'staged',
                revision: o.commit,
                range: o.range,
                explicitProfile: o.profile,
                limits,
                ...(o.message ? { messageText } : {}),
            });
        }
    } catch (e) {
        console.error(`aimhooman: scan failed: ${e.message}`);
        return expectedErrorCode(e);
    }
    emitDiagnostics(scan.diagnostics);
    const { findings } = scan;
    if (o.json) {
        process.stdout.write(jsonReport(findings, {
            tool_version: VERSION,
            target: scan.target,
            profile: scan.profile,
            policy_source: scan.policy_source,
            policy_object_id: scan.policy_object_id,
            ...(scan.policy_enforced_object_ids ? {
                policy_enforced_object_ids: scan.policy_enforced_object_ids,
            } : {}),
            complete: scan.complete,
            stats: scan.stats,
            message_scanned: scan.message_scanned,
            ...(scan.commit ? { commit: scan.commit } : {}),
            ...(scan.range ? { range: scan.range } : {}),
        }) + '\n');
    }
    else {
        process.stderr.write(human(findings, tone()));
        if (!scan.complete) process.stderr.write(incompleteMessage(scan, { blocking: scan.profile === 'strict' }));
    }
    return exitCode(
        findings,
        scan.profile,
        scan.complete,
        o.advisoryReviews ? { advisoryCategories: ['ambiguous-instructions', 'policy-config'] } : undefined,
    );
}

function cmdInit(args) {
    const { options } = parseArguments(args, {
        options: {
            profile: { names: ['--profile'], type: 'string', choices: [...PROFILES] },
            global: { names: ['--global'], type: 'boolean' },
            yes: { names: ['--yes'], type: 'boolean' },
            gitignore: { names: ['--gitignore'], type: 'boolean' },
        },
        conflicts: [['profile', 'global'], ['gitignore', 'global']],
        maxPositionals: 0,
    });
    if (rejectUnsupportedGit()) return 20;
    if (options.global) {
        if (!options.yes) {
            console.error('aimhooman: init --global changes inherited Git hook behavior; review the warning and rerun with --yes');
            return 20;
        }
        return withLock(join(globalHooksDir(), 'lifecycle.lock'), () => {
            const aimDir = globalHooksDir();
            // The raw value is what a rollback writes back; the applied one is
            // what decides whether the hooks path is already ours.
            let existing = '';
            try {
                existing = execFileSync('git', ['config', '--global', '--no-includes', '--get', 'core.hooksPath'], { encoding: 'utf8', ...childLimit() }).trim();
            } catch { /* unset */ }
            const applied = globalHooksPath();
            if (applied && !isGlobalHooksDir(applied)) {
                console.error(
                    `aimhooman: core.hooksPath is already set to '${applied}'; refusing to overwrite. ` +
                    'Unset it (git config --global --unset core.hooksPath) or choose a different setup.'
                );
                return 20;
            }
            // A --system hooksPath would be shadowed by the --global write below and
            // could silently disable a system-wide hook manager, so refuse here too.
            let systemHooksPath = '';
            try {
                systemHooksPath = execFileSync('git', ['config', '--system', '--get', 'core.hooksPath'], { encoding: 'utf8', ...childLimit() }).trim();
            } catch { /* unset or no system config */ }
            if (systemHooksPath) {
                console.error(
                    `aimhooman: core.hooksPath is set at --system scope to '${systemHooksPath}'; ` +
                    'a --global install would shadow it. Unset it or choose a different setup.'
                );
                return 20;
            }
            const localRepo = tryRepo();
            const localHooksPath = localRepo ? gitConfigAtScope(localRepo.root, '--local', 'core.hooksPath') : '';
            if (localHooksPath) {
                console.error(`aimhooman: warning: this repository has local core.hooksPath="${localHooksPath}", which overrides the global guard here`);
            }
            const hookSnapshots = MANAGED_HOOKS
                .map((name) => snapshotFile(join(aimDir, name)));
            let rep;
            let globalConfigTouched = false;
            try {
                rep = installGlobalHooks(CLI_PATH);
                if (rep.skipped?.length) {
                    for (const warning of rep.warnings || []) console.error(`aimhooman: ${warning}`);
                    console.error('aimhooman: global hook installation aborted; core.hooksPath was not changed');
                    return 20;
                }
                execFileSync('git', ['config', '--global', 'core.hooksPath', rep.dir], { ...childLimit() });
                globalConfigTouched = true;
                const verified = globalHooksPath();
                if (!verified || !isGlobalHooksDir(verified)) {
                    throw new Error('post-install verification could not confirm global core.hooksPath');
                }
            } catch (error) {
                const rollbackFailures = [];
                for (const snapshot of hookSnapshots.reverse()) {
                    try { restoreSnapshot(snapshot); }
                    catch (rollbackError) {
                        rollbackFailures.push(`${snapshot.path}: ${rollbackError.message}`);
                    }
                }
                if (globalConfigTouched) {
                    try {
                        if (existing) execFileSync('git', ['config', '--global', 'core.hooksPath', existing], { ...childLimit() });
                        else execFileSync('git', ['config', '--global', '--unset', 'core.hooksPath'], { stdio: 'ignore', ...childLimit() });
                    } catch (rollbackError) {
                        rollbackFailures.push(`global core.hooksPath: ${rollbackError.message}`);
                    }
                }
                console.error(`aimhooman: global hook installation failed: ${error.message}`);
                if (rollbackFailures.length) {
                    console.error(`aimhooman: rollback incomplete: ${rollbackFailures.join('; ')}`);
                }
                return 30;
            }
            console.log(`aimhooman: global hooks at ${rep.dir} (core.hooksPath set)`);
            for (const w of rep.warnings || []) console.log(`  warning: ${w}`);
            console.log('  note: this replaces the default .git/hooks directory in non-bare repositories that inherit the global setting; local/worktree core.hooksPath overrides it.');
            return 0;
        }, LIFECYCLE_LOCK_OPTIONS);
    }
    if (options.yes) throw new ArgumentError('--yes is only valid with --global');
    let profile = options.profile || 'clean';
    const profileExplicit = Boolean(options.profile);
    const repo = tryRepo();
    if (!repo) {
        console.error('aimhooman: not a git repository');
        return 30;
    }
    const code = withLock(join(repo.commonDir, 'aimhooman-lifecycle.lock'), () => {
        let kept;
        let projectPolicy;
        try {
            projectPolicy = loadProjectPolicy(repo.root);
        } catch (e) {
            console.error(`aimhooman: cannot load project policy: ${e.message}`);
            return 20;
        }
        if (projectPolicy) {
            if (profileExplicit && profile !== projectPolicy.profile) {
                console.error(
                    `aimhooman: project policy requires profile "${projectPolicy.profile}"; ` +
                    'edit .aimhooman.json to change the team baseline'
                );
                return 20;
            }
            profile = projectPolicy.profile;
            // A plain init repairs the hooks. The strict profile this clone chose stays what
            // it is under a weaker policy file, since the floor against that file reads it.
            if (!profileExplicit && profile !== 'strict') {
                try {
                    const saved = loadConfig(repo.stateDir);
                    if (saved.source === 'local' && saved.profile === 'strict') kept = 'strict';
                } catch {
                    // An unreadable local config is written again below, as a plain init always did.
                }
            }
        } else if (!profileExplicit) {
            // Re-running init repairs the hooks, as the refusals that ask for it
            // say. It keeps the profile this clone chose instead of resetting a
            // strict repository to clean.
            try {
                const saved = loadConfig(repo.stateDir).profile;
                if ([...PROFILES].includes(saved)) profile = saved;
            } catch (error) {
                // The hooks refuse while the file cannot be read. Writing the default
                // over it would turn a strict clone into a clean one without a word, so
                // the profile is asked for instead.
                console.error(`aimhooman: ${error.message}`);
                console.error('aimhooman: the profile this clone chose cannot be read; run init with --profile clean, strict or compliance to set it again');
                return 20;
            }
        }
        let eng;
        try {
            eng = configuredEngine(kept ?? profile, repo);
        } catch (e) {
            console.error(`aimhooman: cannot initialise policy: ${e.message}`);
            return 20;
        }
        const hookState = hookDiagnostics(repo);
        const hookFiles = hookState.some((hook) => hook.shared)
            ? []
            : [...new Set(hookState.flatMap((hook) => [
                hook.path,
                `${hook.path}.legacy`,
                hook.chainedPath,
                `${hook.chainedPath}.legacy`,
            ]))];
        // --gitignore opts the clone into the committed variant of the managed
        // block. A plain re-init keeps a previously recorded choice instead of
        // silently dropping a block a teammate may already have committed. The
        // record lives in the local config: whether this clone created its
        // .gitignore is per-clone state, never team policy.
        let previousGitignore;
        try {
            previousGitignore = loadConfig(repo.stateDir).gitignore;
        } catch {
            // An unreadable local config is rewritten by saveConfig below, the
            // same recovery a plain init has always had.
            previousGitignore = undefined;
        }
        const configPath = join(repo.stateDir, 'config.json');
        const gitignoreFile = join(repo.root, '.gitignore');
        const gitignoreWanted = Boolean(options.gitignore) || Boolean(previousGitignore?.enabled);
        let snapshots = [];
        let rep;
        let configTouched = false;
        let gitignoreTouched = false;
        let excludeTouched = false;
        try {
            snapshots = [configPath, repo.excludeFile, ...hookFiles]
                .concat(gitignoreWanted ? [gitignoreFile] : [])
                .map(snapshotFile);
            rep = installHooks(repo, CLI_PATH);
            const activeHooks = installedHooks(repo);
            if (!REQUIRED_GIT_HOOKS.every((name) => activeHooks.includes(name))) {
                // installHooks declines rather than throws when the hooks directory is
                // not ours, and its warnings are the only record of why. They are
                // printed on the success path only, so carry them into the failure or
                // the user is told nothing but "incomplete". That holds for every
                // refusal — a shared hooks path, but equally a symlinked or foreign
                // hook that installHooksLocked declines with shared:false — so the
                // cause is never gated on rep.shared. The prefix is load-bearing:
                // the exit-code branch below matches on it.
                const cause = rep.warnings.length ? `${rep.warnings.join('; ')}; ` : '';
                // When the decline is because the hooks path is shared/tracked (or,
                // worktree content the next add would commit), name the two
                // ways out so the user is not stuck: let aimhooman use the default
                // .git/hooks, or — for a worktree hooks path kept local — exclude it
                // first. A refused install leaves earlier dispatchers in place, so
                // there is nothing to undo, and uninstall would remove those too.
                const remedy = rep.shared
                    ? ' To proceed, either unset core.hooksPath so aimhooman uses the default .git/hooks, or (for a worktree hooks path you keep local) add it to .gitignore or .git/info/exclude and retry.'
                    : '';
                throw new Error(`hook installation incomplete; ${cause}repository guard is not active.${remedy}`);
            }
            const patterns = patternsForRules(eng.rules);
            // created is sticky: once aimhooman introduced the file it stays
            // recorded as ours, so uninstall can remove an emptied husk it made.
            const gitignore = gitignoreWanted
                ? { enabled: true, created: Boolean(previousGitignore?.created) || !existsSync(gitignoreFile) }
                : undefined;
            configTouched = true;
            saveConfig(repo.stateDir, gitignore ? { profile: kept ?? profile, gitignore } : { profile: kept ?? profile });
            // The opt-in worktree file goes first, so every later failure —
            // including the core exclude write — rolls it back with the rest.
            if (gitignore) {
                gitignoreTouched = true;
                applyExclude(gitignoreFile, patterns);
            }
            excludeTouched = true;
            applyExclude(repo.excludeFile, patterns);
            const saved = loadConfig(repo.stateDir);
            const excludes = inspectExclude(repo.excludeFile, patterns);
            if (saved.profile !== (kept ?? profile) || !excludes.current
                || (gitignore && !inspectExclude(gitignoreFile, patterns).current)) {
                throw new Error('post-install state verification failed');
            }
        } catch (error) {
            const rollbackFailures = [];
            const hookSet = new Set(hookFiles);
            const restoreHooks = Boolean(rep?.installed?.length || rep?.chained?.length);
            // Only hooks this run installed are ours to take back. A refused
            // install wrote none, and uninstalling anyway removed the dispatchers
            // and chained originals an earlier init had left in .git/hooks.
            if (restoreHooks) {
                try {
                    const uninstalled = uninstallHooks(repo);
                    rollbackFailures.push(...(uninstalled.failures || []));
                } catch (rollbackError) {
                    rollbackFailures.push(`hook uninstall: ${rollbackError.message}`);
                }
            }
            for (const snapshot of snapshots.reverse()) {
                if (!restoreHooks && hookSet.has(snapshot.path)) continue;
                if (!configTouched && snapshot.path === configPath) continue;
                if (!gitignoreTouched && snapshot.path === gitignoreFile) continue;
                if (!excludeTouched && snapshot.path === repo.excludeFile) continue;
                try { restoreSnapshot(snapshot); }
                catch (rollbackError) {
                    rollbackFailures.push(`${snapshot.path}: ${rollbackError.message}`);
                }
            }
            if (rollbackFailures.length) {
                console.error(`aimhooman: initialisation failed: ${error.message}`);
                console.error(`aimhooman: rollback incomplete: ${rollbackFailures.join('; ')}`);
                return 30;
            }
            console.error(`aimhooman: initialisation failed and prior files were restored: ${error.message}`);
            return /hook installation incomplete/.test(error.message) ? 20 : expectedErrorCode(error);
        }
        console.log(`aimhooman: initialised (profile: ${kept ?? profile})`);
        if (kept) console.log(`  note:     the project policy file names ${profile}; this clone keeps the ${kept} profile it chose`);
        console.log(`  state:    ${repo.stateDir}`);
        console.log(`  excludes: ${repo.excludeFile}`);
        console.log(`  note:     known AI artifacts are now ignored locally; see them with 'git status --ignored'`);
        if (options.gitignore) {
            console.log('aimhooman: wrote AI-artifact ignores to .gitignore — commit it to share them with every clone');
            console.log('  note:     gitignore matching is case-sensitive; the commit hooks still catch case variants');
        }
        if (rep.installed.length) console.log(`  hooks:    ${rep.installed.join(', ')}`);
        if (rep.chained.length) console.log(`  chained:  ${rep.chained.join(', ')} (existing hooks preserved)`);
        for (const warning of rep.warnings) console.log(`  warning:  ${warning}`);
        console.log('  undo:     aimhooman uninstall');
        return 0;
    }, LIFECYCLE_LOCK_OPTIONS);
    return code;
}

function cmdStatus(args) {
    parseNoArguments(args);
    const repo = tryRepo();
    if (!repo) {
        console.error('aimhooman: not a git repository');
        return 30;
    }
    let policy;
    let staged;
    let overrides;
    try {
        // `policy` describes the worktree file as written; `staged.policy` is
        // the one the enforcing hooks actually apply (they resolve from the
        // index, so a worktree profile that has not been staged is invisible
        // to them, and HEAD's strict policy holds a weaker staged one at
        // strict until a review records it). Reporting the worktree value
        // alone used to advertise a profile the guard was not applying, so
        // the two are compared below and the mismatch is named when they
        // disagree.
        policy = resolvePolicy(repo, { target: 'worktree' });
        staged = resolveStagedPolicy(repo);
        overrides = loadOverrides(repo.stateDir);
    } catch (e) {
        console.error(`aimhooman: cannot load enforcement state: ${e.message}`);
        return 20;
    }
    const hooks = hookDiagnostics(repo, { compare: true });
    const installed = hooks.filter((hook) => hook.managed && hook.executable && hook.reachable)
        .map((hook) => hook.name);
    const hooksComplete = REQUIRED_GIT_HOOKS.every((name) => installed.includes(name));
    const { engine, errors } = newEngineWithDiagnostics('clean', repo.stateDir);
    const builtin = engine.rules.filter((rule) => rule.source === 'builtin').length;
    const local = engine.rules.filter((rule) => rule.source === 'local').length;
    let excludes;
    let excludeError = null;
    try {
        excludes = inspectExclude(repo.excludeFile, patternsForRules(engine.rules));
    } catch (e) {
        // A malformed managed-exclude marker must not crash status; degrade like
        // `doctor` and surface the problem instead of returning a raw stack trace.
        excludeError = e.message;
        excludes = { current: false, installed: false };
    }
    // The committed variant is reported only when the local config records the
    // opt-in; anything else in a worktree .gitignore is the user's own file.
    let gitignoreRecord;
    try {
        gitignoreRecord = loadConfig(repo.stateDir).gitignore;
    } catch {
        gitignoreRecord = undefined;
    }
    let gitignoreExcludes;
    let gitignoreError = null;
    if (gitignoreRecord?.enabled) {
        try {
            gitignoreExcludes = inspectExclude(join(repo.root, '.gitignore'), patternsForRules(engine.rules));
        } catch (e) {
            gitignoreError = e.message;
            gitignoreExcludes = { current: false, installed: false };
        }
    }
    // The pre-commit and reference-transaction guards resolve the policy from
    // the index, so the staged profile is what is actually enforced. Report it
    // first; the worktree file is shown alongside so an edit that has not been
    // staged (or a file that was never `git add`ed) cannot masquerade as active.
    const policyLabelOf = (resolved) => (
        resolved.source === 'worktree-policy'
        || resolved.source === 'staged-policy'
        || resolved.source === 'commit-policy'
    ) ? 'project' : resolved.source;
    const stagedPolicy = staged.policy;
    const enforced = stagedPolicy.profile;
    const enforcedLabel = policyLabelOf(stagedPolicy);
    const worktreeLabel = policyLabelOf(policy);
    const policyDrift = policy.profile !== stagedPolicy.profile
        || policy.policy_object_id !== stagedPolicy.policy_object_id;
    console.log(`profile:  ${enforced}${policyDrift ? ` (worktree: ${policy.profile})` : ''}`);
    console.log(`policy:   ${enforcedLabel} (${stagedPolicy.source}, object=${stagedPolicy.policy_object_id || 'none'})${policyDrift ? `; worktree ${worktreeLabel} (${policy.source}, object=${policy.policy_object_id || 'none'})` : ''}`);
    if (policy.profile !== staged.rawPolicy.profile || policy.policy_object_id !== staged.rawPolicy.policy_object_id) {
        console.log(`warning:  worktree .aimhooman.json is not staged, so the hooks enforce ${enforced}; stage it with \`git add .aimhooman.json\``);
    }
    if (staged.localFloor) {
        console.log(
            `warning:  this clone's strict profile holds the hooks at strict against the staged ${staged.rawPolicy.profile} .aimhooman.json; `
            + `unstage .aimhooman.json to keep strict, or run \`aimhooman init --profile ${staged.rawPolicy.profile}\` to adopt it`,
        );
    } else if (staged.floor) {
        console.log("warning:  HEAD's .aimhooman.json holds the hooks at strict until `aimhooman policy-review` records the staged change");
    }
    const outdatedHooks = hooks.filter((hook) => hook.managed && hook.outdated);
    console.log(`hooks:    ${hooksComplete ? installed.join(', ') : installed.length ? `${installed.join(', ')} (incomplete; run: aimhooman init)` : 'not installed (run: aimhooman init)'}${outdatedHooks.length ? ' (written by an earlier release; run: aimhooman init)' : ''}`);
    for (const hook of hooks) {
        console.log(`hook ${hook.name}: ${hook.managed ? 'managed' : 'not managed'}, ${hook.executable ? 'executable' : 'not executable'}, ${hook.reachable ? `reachable${hook.reason ? `, ${hook.reason}` : ''}` : hook.reason}`);
    }
    console.log(`rules:    ${builtin} built-in${local ? ` + ${local} local` : ''}`);
    console.log(`overrides: ${overrides.allow.length} allow, ${overrides.deny.length} deny`);
    console.log(`excludes: ${excludeError ? `unknown (malformed markers: ${excludeError}; run: aimhooman init)` : excludes.current ? 'current' : excludes.installed ? 'out of date (run: aimhooman init)' : 'not installed (run: aimhooman init)'}`);
    if (gitignoreRecord?.enabled) {
        console.log(`gitignore: ${gitignoreError ? `unknown (malformed markers: ${gitignoreError}; run: aimhooman init)` : gitignoreExcludes.current ? 'current' : gitignoreExcludes.installed ? 'out of date (run: aimhooman init)' : 'not installed (run: aimhooman init --gitignore)'}`);
    }
    for (const error of errors) console.log(`warning:  ${error.message}`);
    const localHooks = gitConfigAtScope(repo.root, '--local', 'core.hooksPath');
    const globalHooks = gitConfigAtScope(repo.root, '--global', 'core.hooksPath');
    console.log(`hooks path: local=${localHooks || 'unset'}, global=${globalHooks || 'unset'}`);
    console.log(`runtime:  Node ${process.versions.node}; ${gitVersion()}`);
    console.log(`state:    ${repo.stateDir}`);
    return 0;
}

function cmdExplain(args) {
    const { positionals } = parseArguments(args, { minPositionals: 1, maxPositionals: 1 });
    const id = positionals[0];
    const repo = tryRepo();
    let eng;
    try {
        eng = configuredEngine('clean', repo);
    } catch (e) {
        console.error(`aimhooman: cannot load policy rules: ${e.message}`);
        return 20;
    }
    const r = eng.lookup(id);
    if (!r) {
        console.error(`aimhooman: no rule with id "${id}"`);
        return 20;
    }
    const af = (p) => r.actions[p] || r.actions.clean || 'review';
    console.log(`Rule:        ${r.id} (v${r.version || 1})`);
    console.log(`Category:    ${r.category}`);
    console.log(`Provider:    ${r.provider}`);
    console.log(`Confidence:  ${r.confidence}`);
    console.log(`Actions:     clean=${af('clean')} strict=${af('strict')} compliance=${af('compliance')}`);
    console.log(`Reason:      ${r.reason}`);
    if (r.match?.paths) console.log(`Paths:       ${r.match.paths.join(', ')}`);
    if (r.match?.except) console.log(`Except:      ${r.match.except.join(', ')}`);
    if (r.match?.content) console.log(`Content:     ${r.match.content.join(', ')}`);
    if (r.remediation?.length) {
        console.log('Remediation:');
        for (const s of r.remediation) console.log(`  - ${s}`);
    }
    if (r.references?.length) console.log(`References:  ${r.references.join(', ')}`);
    return 0;
}

function cmdOverride(args, allow) {
    const { options, positionals } = parseArguments(args, {
        options: {
            reason: { names: ['--reason'], type: 'string', nonEmpty: false },
            scope: { names: ['--scope'], type: 'string', choices: ['path', 'rule'] },
        },
        minPositionals: 1,
        maxPositionals: 1,
    });
    const target = normalizeOverrideTarget(positionals[0]);
    if (!target) throw new ArgumentError('override target must not be empty');
    const repo = tryRepo();
    if (!repo) {
        console.error('aimhooman: not a git repository');
        return 30;
    }
    const { engine } = newEngineWithDiagnostics('clean', repo.stateDir);
    const scope = options.scope || (engine.lookup(target) ? 'rule' : 'path');
    if (scope === 'rule' && !engine.lookup(target)) {
        throw new ArgumentError(`unknown rule ID "${target}"; use --scope path for a path with this spelling`);
    }
    if (scope === 'path' && (isAbsolute(target) || target.split('/').includes('..'))) {
        throw new ArgumentError(`"${target}" matches nothing: a path is named from the root of the repository, as a finding prints it`);
    }
    const entry = {
        target,
        scope,
        reason: options.reason || '',
        actor: gitConfig(repo.root, 'user.email'),
        at: new Date().toISOString(),
    };
    // Hold an advisory lock across load-modify-save so concurrent override
    // writes (e.g. two worktrees) cannot lose each other's entries.
    return withLock(join(repo.stateDir, 'overrides.json.lock'), () => {
        const ov = loadOverrides(repo.stateDir);
        if (allow) {
            ov.allow = upsert(ov.allow, entry, (candidate) => (
                candidate.target === target && effectiveOverrideScope(candidate, engine) === scope
            ));
            ov.deny = ov.deny.filter((candidate) => !(
                candidate.target === target && effectiveOverrideScope(candidate, engine) === scope
            ));
        } else {
            ov.deny = upsert(ov.deny, entry, (candidate) => (
                candidate.target === target && effectiveOverrideScope(candidate, engine) === scope
            ));
            ov.allow = ov.allow.filter((candidate) => !(
                candidate.target === target && effectiveOverrideScope(candidate, engine) === scope
            ));
        }
        saveOverrides(repo.stateDir, ov);
        console.log(`aimhooman: ${allow ? 'allowed' : 'denied'} "${target}"`);
        return 0;
    });
}

function cmdOverrideLifecycle(args) {
    const [action, ...rest] = args;
    if (!action) throw new ArgumentError('override requires list, remove, or reset');
    if (!['list', 'remove', 'reset'].includes(action)) {
        throw new ArgumentError(`unknown override action "${action}"`);
    }
    const repo = tryRepo();
    if (!repo) {
        console.error('aimhooman: not a git repository');
        return 30;
    }
    if (action === 'list') {
        const overrides = loadOverrides(repo.stateDir);
        const { options } = parseArguments(rest, {
            options: { json: { names: ['--json'], type: 'boolean' } },
            maxPositionals: 0,
        });
        if (options.json) {
            process.stdout.write(JSON.stringify({ schema_version: 1, ...overrides }, null, 2) + '\n');
        } else if (!overrides.allow.length && !overrides.deny.length) {
            console.log('aimhooman: no overrides');
        } else {
            const { engine } = newEngineWithDiagnostics('clean', repo.stateDir);
            for (const kind of ['allow', 'deny']) {
                for (const entry of overrides[kind]) {
                    const scope = effectiveOverrideScope(entry, engine);
                    const binding = entry.head ? ` @ ${entry.head}` : '';
                    const targetState = entry.newObjectId ? `${entry.newMode}:${entry.newObjectId}` : 'deletion';
                    const reviewBinding = entry.transition
                        ? entry.oldObjectId
                            ? ` [${entry.transition}: ${entry.oldObjectId} -> ${targetState}]`
                            : ` [${entry.transition} -> ${targetState}]`
                        : '';
                    console.log(`${kind.padEnd(5)} ${entry.target} (${scope})${binding}${reviewBinding}${entry.reason ? ` — ${entry.reason}` : ''}`);
                }
            }
        }
        return 0;
    }
    if (action === 'remove') {
        const { options, positionals } = parseArguments(rest, {
            options: {
                scope: {
                    names: ['--scope'],
                    type: 'string',
                    choices: ['path', 'rule', 'reviewed-instruction', 'reviewed-policy-file', 'policy-migration'],
                },
            },
            minPositionals: 1,
            maxPositionals: 1,
        });
        const target = normalizeOverrideTarget(positionals[0]);
        const engine = options.scope ? newEngineWithDiagnostics('clean', repo.stateDir).engine : null;
        const matches = (entry) => entry.target === target
            && (!options.scope || effectiveOverrideScope(entry, engine) === options.scope);
        return withLock(join(repo.stateDir, 'overrides.json.lock'), () => {
            const overrides = loadOverrides(repo.stateDir);
            const before = overrides.allow.length + overrides.deny.length;
            overrides.allow = overrides.allow.filter((entry) => !matches(entry));
            overrides.deny = overrides.deny.filter((entry) => !matches(entry));
            if (before === overrides.allow.length + overrides.deny.length) {
                console.error(
                    options.scope
                        ? `aimhooman: no override for "${target}" with scope "${options.scope}"`
                        : `aimhooman: no override for "${target}"`
                );
                return 20;
            }
            saveOverrides(repo.stateDir, overrides);
            console.log(
                options.scope
                    ? `aimhooman: removed override "${target}" (scope: ${options.scope})`
                    : `aimhooman: removed override "${target}"`
            );
            return 0;
        });
    }
    if (action === 'reset') {
        const { options } = parseArguments(rest, {
            options: {
                allow: { names: ['--allow'], type: 'boolean' },
                deny: { names: ['--deny'], type: 'boolean' },
                all: { names: ['--all'], type: 'boolean' },
            },
            conflicts: [['allow', 'deny', 'all']],
            maxPositionals: 0,
        });
        return withLock(join(repo.stateDir, 'overrides.json.lock'), () => {
            const overrides = loadOverrides(repo.stateDir);
            if (options.allow) overrides.allow = [];
            else if (options.deny) overrides.deny = [];
            else overrides.allow = overrides.deny = [];
            saveOverrides(repo.stateDir, overrides);
            console.log(`aimhooman: reset ${options.allow ? 'allow' : options.deny ? 'deny' : 'all'} overrides`);
            return 0;
        });
    }
    throw new Error('unreachable override action');
}

function cmdReview(args) {
    const { options, positionals } = parseArguments(args, {
        options: {
            head: { names: ['--head'], type: 'string' },
            commit: { names: ['--commit'], type: 'string' },
            reason: { names: ['--reason'], type: 'string', nonEmpty: false },
        },
        minPositionals: 1,
        maxPositionals: 1,
    });
    if (!options.head) throw new ArgumentError('review requires --head <commit>');
    const repo = tryRepo();
    if (!repo) {
        console.error('aimhooman: not a git repository');
        return 30;
    }
    const target = normalizeOverrideTarget(positionals[0]);
    if (!target) throw new ArgumentError('review target must not be empty');
    // The first commit of a branch is made on a HEAD that names nothing: the review of the
    // change staged for it names the all-zero ID Git gives the hooks for that branch.
    const unborn = !options.commit && options.head === 'HEAD' ? unbornHead(repo) : null;
    const head = unborn ?? resolveCommit(repo, options.head);
    const { engine } = newEngineWithDiagnostics('strict', repo.stateDir);
    const finding = engine.checkPaths([target])[0];
    const instruction = finding?.matchedRuleIds?.includes('generic.agent-instructions');
    const projectPolicy = finding?.matchedRuleIds?.includes('generic.project-policy');
    if (!instruction && !projectPolicy) {
        throw new ArgumentError('review accepts only a covered agent instruction or project policy path');
    }
    let reviewed;
    let transition;
    let tombstone = false;
    if (options.commit) {
        transition = resolveCommit(repo, options.commit);
        reviewed = readCommitPath(repo, transition, target);
        if (reviewed.status === 'missing') {
            const { parents } = commitParents(repo, transition);
            const existedInParent = parents.some((parent) => (
                readCommitPath(repo, parent, target).status === 'present'
            ));
            if (existedInParent) tombstone = true;
        }
    } else {
        transition = 'staged';
        reviewed = readStagedPath(repo, target);
        if (reviewed.status === 'missing' && !unborn) {
            const baseline = readCommitPath(repo, head, target);
            if (baseline.status === 'present') tombstone = true;
        }
    }
    if ((!tombstone && reviewed.status !== 'present') || (!tombstone && !reviewed.oid)) {
        throw new ArgumentError(`review target "${target}" is missing from the selected Git snapshot`);
    }
    if (!tombstone && !['100644', '100755'].includes(reviewed.mode)) {
        throw new ArgumentError(
            `review target "${target}" must be a regular Git file, not mode ${reviewed.mode || 'unknown'}`,
        );
    }
    const entry = {
        target,
        scope: instruction ? 'reviewed-instruction' : 'reviewed-policy-file',
        head,
        transition,
        newObjectId: tombstone ? null : reviewed.oid,
        newMode: tombstone ? null : reviewed.mode,
        reason: options.reason || '',
        actor: gitConfig(repo.root, 'user.email'),
        at: new Date().toISOString(),
    };
    return withLock(join(repo.stateDir, 'overrides.json.lock'), () => {
        const overrides = loadOverrides(repo.stateDir);
        overrides.allow = upsert(overrides.allow, entry, (candidate) => (
            candidate.target === target
            && candidate.scope === entry.scope
            && candidate.head === head
            && candidate.transition === transition
            && candidate.newObjectId === entry.newObjectId
            && candidate.newMode === entry.newMode
        ));
        saveOverrides(repo.stateDir, overrides);
        const object = entry.newObjectId ? `${entry.newMode} blob ${entry.newObjectId}` : 'deletion';
        console.log(`aimhooman: recorded review for "${target}" at ${head} (${object}, ${transition})`);
        return 0;
    });
}

function cmdPolicyReview(args) {
    const { options } = parseArguments(args, {
        options: {
            head: { names: ['--head'], type: 'string' },
            transition: { names: ['--transition'], type: 'string' },
            staged: { names: ['--staged'], type: 'boolean' },
            old: { names: ['--old'], type: 'string' },
            new: { names: ['--new'], type: 'string' },
            reason: { names: ['--reason'], type: 'string', nonEmpty: false },
        },
        conflicts: [['transition', 'staged']],
        maxPositionals: 0,
    });
    for (const name of ['head', 'old', 'new']) {
        if (!options[name]) throw new ArgumentError(`policy-review requires --${name}`);
    }
    if (!options.staged && !options.transition) {
        throw new ArgumentError('policy-review requires --staged or --transition <commit>');
    }
    const repo = tryRepo();
    if (!repo) {
        console.error('aimhooman: not a git repository');
        return 30;
    }
    const head = resolveCommit(repo, options.head);
    const transition = options.staged ? 'staged' : resolveCommit(repo, options.transition);
    const expectedOld = normalizeObjectId(options.old, false);
    const expectedNew = normalizeObjectId(options.new, true);
    // The guards floor an unreadable baseline policy like a strict one, so the
    // review that clears that floor has to be able to name it.
    let oldPolicies;
    let newPolicy;
    if (options.staged) {
        // A merge waiting for its commit replaces the policy of every commit it merges, not only HEAD's.
        oldPolicies = [head, ...mergeHeads(repo)].map((revision) => (
            resolvePolicy(repo, { target: 'commit', revision, tolerant: true })
        ));
        newPolicy = resolvePolicy(repo, { target: 'staged' });
    } else {
        const transitionInfo = commitParents(repo, transition);
        oldPolicies = transitionInfo.parents.map((parent) => (
            resolvePolicy(repo, { target: 'commit', revision: parent, tolerant: true })
        ));
        newPolicy = resolvePolicy(repo, { target: 'commit', revision: transition });
    }
    const oldPolicy = oldPolicies.find((policy) => policy.policy_object_id === expectedOld);
    if (!oldPolicy || (oldPolicy.profile !== 'strict' && !oldPolicy.unparseable)) {
        throw new ArgumentError('--old must identify a strict or unreadable policy object in the reviewed transition baseline');
    }
    if ((newPolicy.policy_object_id ?? null) !== expectedNew) {
        throw new ArgumentError('--new does not identify the policy object at the reviewed transition');
    }
    const newMode = newPolicy.policy_mode;
    if (newMode !== null && !['100644', '100755'].includes(newMode)) {
        throw new ArgumentError(
            `policy-review target must be a regular Git file, not mode ${newMode || 'unknown'}`,
        );
    }
    if (newPolicy.profile === 'strict' && newPolicy.policy_object_id) {
        throw new ArgumentError('policy-review is only for an intentional strict policy downgrade or removal');
    }
    const entry = {
        target: '.aimhooman.json',
        scope: 'policy-migration',
        head,
        transition,
        oldObjectId: expectedOld,
        newObjectId: expectedNew,
        newMode,
        reason: options.reason || '',
        actor: gitConfig(repo.root, 'user.email'),
        at: new Date().toISOString(),
    };
    return withLock(join(repo.stateDir, 'overrides.json.lock'), () => {
        const overrides = loadOverrides(repo.stateDir);
        overrides.allow = upsert(overrides.allow, entry, (candidate) => (
            candidate.scope === entry.scope
            && candidate.head === head
            && candidate.transition === transition
            && candidate.oldObjectId === expectedOld
            && (candidate.newObjectId ?? null) === expectedNew
            && (candidate.newMode ?? null) === newMode
        ));
        saveOverrides(repo.stateDir, overrides);
        console.log(`aimhooman: recorded policy review for ${transition} at ${head}`);
        return 0;
    });
}

function normalizeObjectId(value, allowMissing) {
    if (allowMissing && value === 'missing') return null;
    if (!/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/i.test(value || '')) {
        throw new ArgumentError(`object ID must be a full SHA-1/SHA-256 value${allowMissing ? ' or "missing"' : ''}`);
    }
    return value.toLowerCase();
}

function upsert(list, entry, matches = (candidate) => candidate.target === entry.target) {
    const i = list.findIndex(matches);
    if (i >= 0) {
        list[i] = entry;
        return list;
    }
    return [...list, entry];
}

function cmdFix(args) {
    const { options } = parseArguments(args, {
        options: {
            message: { names: ['--message', '-m'], type: 'string' },
            apply: { names: ['--apply'], type: 'boolean' },
        },
        maxPositionals: 0,
    });
    if (!options.message) throw new ArgumentError('fix requires --message <file>');
    const file = options.message;
    let sourceBytes;
    try {
        sourceBytes = readFileSync(file);
    } catch (e) {
        console.error(`aimhooman: cannot read message file: ${e.message}`);
        return 30;
    }
    const repo = tryRepo();
    if (!repo) {
        console.error('aimhooman: not a git repository');
        return 30;
    }
    const { cut, text: data, validUtf8 } = keptMessage(repo, sourceBytes);
    let scan;
    try {
        scan = scanMessage(repo, data, { target: 'staged' });
    } catch (e) {
        console.error(`aimhooman: cannot inspect message: ${e.message}`);
        return expectedErrorCode(e);
    }
    emitDiagnostics(scan.diagnostics);
    if (!scan.complete) process.stderr.write(incompleteMessage(scan, { blocking: scan.profile === 'strict' }));
    if (scan.profile === 'compliance') {
        if (options.apply) throw new ArgumentError('--apply is only valid when the active profile is strict');
        if (scan.findings.length) process.stderr.write(human(scan.findings, tone()));
        console.log('aimhooman: compliance policy preserves attribution disclosures; no changes made');
        return exitCode(scan.findings, scan.profile, scan.complete);
    }
    let repair = scan.repair;
    if (scan.profile === 'strict') {
        const previewPolicy = {
            profile: 'clean',
            source: scan.policy_source,
            target: scan.target,
            policy_object_id: scan.policy_object_id,
        };
        try {
            const { head } = resolveStagedPolicy(repo);
            repair = engineForPolicy(repo, previewPolicy, head).engine.fixMessage(data);
        } catch (error) {
            console.error(`aimhooman: cannot prepare safe repair: ${error.message}`);
            return expectedErrorCode(error);
        }
        if (!options.apply) {
            if (repair.removed.length && !validUtf8) {
                console.error('aimhooman: message is not valid UTF-8; no bytes were changed because a safe repair cannot be proved');
                if (scan.findings.length) process.stderr.write(human(scan.findings, tone()));
                return 10;
            }
            let remaining = scan.findings;
            let remainingComplete = scan.complete;
            if (repair.removed.length) {
                try {
                    const recheck = scanMessage(repo, repair.cleaned, { target: 'staged' });
                    remaining = recheck.findings;
                    remainingComplete = recheck.complete;
                } catch (error) {
                    console.error(`aimhooman: cannot verify repair preview: ${error.message}`);
                    return expectedErrorCode(error);
                }
            }
            if (remaining.length) process.stderr.write(human(remaining, tone()));
            console.error(
                repair.removed.length
                    ? `aimhooman: strict policy would remove ${repair.removed.length} exact attribution line(s); rerun with --apply to write the repair`
                    : 'aimhooman: strict policy found no automatically repairable attribution lines'
            );
            // 11 asks a human to review the lines a repair would remove, which is
            // only honest when the recheck saw the whole message. An incomplete
            // recheck on strict fails closed (31) — the same verdict --apply
            // reaches below for the same content.
            return remaining.some((finding) => finding.decision === 'block')
                ? 10
                : repair.removed.length && remainingComplete ? 11 : exitCode(remaining, scan.profile, remainingComplete);
        }
    } else if (options.apply) {
        throw new ArgumentError('--apply is only needed when the active profile is strict');
    }
    const { cleaned, removed } = repair;
    if (!removed.length) {
        if (scan.findings.length) process.stderr.write(human(scan.findings, tone()));
        console.log('aimhooman: nothing to fix');
        return exitCode(scan.findings, scan.profile, scan.complete);
    }
    if (!validUtf8) {
        console.error('aimhooman: message is not valid UTF-8; no bytes were changed because a safe repair cannot be proved');
        if (scan.findings.length) process.stderr.write(human(scan.findings, tone()));
        return 10;
    }
    try {
        writeRepaired(file, sourceBytes, cleaned, cut);
    } catch (e) {
        console.error(`aimhooman: cannot write fixed message: ${e.message}`);
        return 30;
    }
    console.log(`aimhooman: removed ${removed.length} attribution line(s); backup at ${file}.aimhooman-bak`);
    let verified;
    try {
        verified = scanMessage(repo, cleaned, { target: 'staged' });
    } catch (error) {
        console.error(`aimhooman: repair was written but verification failed: ${error.message}`);
        return expectedErrorCode(error);
    }
    emitDiagnostics(verified.diagnostics);
    if (verified.findings.length) process.stderr.write(human(verified.findings, tone()));
    return exitCode(verified.findings, verified.profile, verified.complete);
}

function cmdDoctor(args) {
    parseNoArguments(args);
    const repo = tryRepo();
    if (!repo) {
        console.error('aimhooman: not a git repository');
        return 30;
    }
    let ok = true;
    try {
        const worktree = resolvePolicy(repo, { target: 'worktree' });
        const staged = resolvePolicy(repo, { target: 'staged' });
        let head = 'unborn';
        try {
            const committed = resolvePolicy(repo, { target: 'commit', revision: 'HEAD' });
            head = `${committed.profile}/${committed.source}`;
        } catch (error) {
            if (!(error instanceof GitRevisionError)) throw error;
        }
        console.log(`ok policy loads (worktree=${worktree.profile}/${worktree.source}, staged=${staged.profile}/${staged.source}, HEAD=${head})`);
    } catch (e) {
        console.log(`x project policy: ${e.message}`);
        ok = false;
    }
    try {
        const { engine, errors } = newEngineWithDiagnostics('clean', repo.stateDir);
        console.log(`ok rule pack loads (${engine.rules.length} rules)`);
        for (const error of errors) {
            console.log(`x local rule pack: ${error.message}`);
            ok = false;
        }
        const patterns = patternsForRules(engine.rules);
        const excludes = inspectExclude(repo.excludeFile, patterns);
        if (excludes.current) console.log('ok managed excludes are current');
        else {
            console.log('x managed excludes missing or out of date (run: aimhooman init)');
            ok = false;
        }
        let gitignoreRecord;
        try {
            gitignoreRecord = loadConfig(repo.stateDir).gitignore;
        } catch {
            gitignoreRecord = undefined;
        }
        if (gitignoreRecord?.enabled) {
            try {
                const gitignoreExcludes = inspectExclude(join(repo.root, '.gitignore'), patterns);
                if (gitignoreExcludes.current) console.log('ok managed .gitignore excludes are current');
                else {
                    console.log('x managed .gitignore excludes missing or out of date (run: aimhooman init --gitignore)');
                    ok = false;
                }
            } catch (e) {
                console.log(`x managed .gitignore excludes: ${e.message}`);
                ok = false;
            }
        }
    } catch (e) {
        console.log(`x rule pack: ${e.message}`);
        ok = false;
    }
    try {
        const overrides = loadOverrides(repo.stateDir);
        const overrideEngine = newEngineWithDiagnostics('clean', repo.stateDir).engine;
        const duplicate = duplicateOverride(overrides.allow, overrideEngine)
            || duplicateOverride(overrides.deny, overrideEngine);
        const allowTargets = new Set(overrides.allow
            .filter((entry) => !entry.head)
            .map((entry) => overrideIdentity(entry, overrideEngine)));
        const conflict = overrides.deny.find((entry) => (
            !entry.head && allowTargets.has(overrideIdentity(entry, overrideEngine))
        ));
        if (duplicate || conflict) {
            console.log(`x overrides contain ${duplicate ? `duplicate "${duplicate}"` : `allow/deny conflict "${conflict.target}"`}`);
            ok = false;
        } else {
            console.log(`ok overrides load (${overrides.allow.length} allow, ${overrides.deny.length} deny)`);
        }
    } catch (error) {
        console.log(`x overrides: ${error.message}`);
        ok = false;
    }
    const hooks = hookDiagnostics(repo, { compare: true });
    const incompleteHooks = hooks.filter((hook) => !hook.managed || !hook.executable || !hook.reachable);
    if (incompleteHooks.length) console.log(`x hooks incomplete (${incompleteHooks.map((hook) => hook.name).join(', ')}; run: aimhooman init)`);
    for (const hook of hooks) {
        if (!hook.managed || !hook.executable || !hook.reachable || hook.stale || hook.outdated) {
            console.log(`x ${hook.name} hook: ${hook.reason || 'not active'} (${hook.path})`);
            ok = false;
        } else {
            console.log(`ok ${hook.name} hook v${hook.version} is fingerprint-valid and reachable`);
        }
    }
    const localHooks = gitConfigAtScope(repo.root, '--local', 'core.hooksPath');
    const globalHooks = gitConfigAtScope(repo.root, '--global', 'core.hooksPath');
    console.log(`ok hook paths inspected (local=${localHooks || 'unset'}, global=${globalHooks || 'unset'})`);
    const adapters = adapterStatus();
    if (adapters.missing.length) {
        console.log(`x host adapters missing: ${adapters.missing.join(', ')}`);
        ok = false;
    } else {
        console.log(`ok host adapters present (${adapters.present}/${adapters.total})`);
    }
    const gitRuntime = supportedGitVersion();
    if (gitRuntime.supported) {
        console.log(`ok runtime Node ${process.versions.node}; ${gitRuntime.display}`);
    } else {
        console.log(`x runtime Node ${process.versions.node}; ${gitRuntime.display} (Git 2.28.0+ required)`);
        ok = false;
    }
    console.log(`ok state directory ${repo.stateDir}`);
    if (!ok) return 20;
    console.log('aimhooman: healthy');
    return 0;
}

function duplicateOverride(entries, engine) {
    const seen = new Set();
    for (const entry of entries) {
        const key = [
            entry.target,
            effectiveOverrideScope(entry, engine),
            entry.head || '',
            entry.transition || '',
            entry.oldObjectId || '',
            entry.newObjectId ?? '',
            entry.newMode ?? '',
        ].join('\0');
        if (seen.has(key)) return entry.target;
        seen.add(key);
    }
    return '';
}

function effectiveOverrideScope(entry, engine) {
    return entry.scope ?? (engine.lookup(entry.target) ? 'rule' : 'path');
}

function overrideIdentity(entry, engine) {
    return `${effectiveOverrideScope(entry, engine)}\0${entry.target}`;
}

function adapterStatus() {
    try {
        const registry = JSON.parse(readFileSync(join(PACKAGE_ROOT, 'docs/hosts.json'), 'utf8'));
        const paths = [...new Set((registry.hosts || []).flatMap((host) => host.files || []))];
        const missing = [];
        for (const path of paths) {
            try { readFileSync(join(PACKAGE_ROOT, path)); }
            catch { missing.push(path); }
        }
        return { total: paths.length, present: paths.length - missing.length, missing };
    } catch (error) {
        return { total: 1, present: 0, missing: [`host registry unavailable: ${error.message}`] };
    }
}

function cmdUninstall(args) {
    const { options } = parseArguments(args, {
        options: {
            global: { names: ['--global'], type: 'boolean' },
            purgeState: { names: ['--purge-state'], type: 'boolean' },
        },
        conflicts: [['global', 'purgeState']],
        maxPositionals: 0,
    });
    if (options.global) {
        return withLock(join(globalHooksDir(), 'lifecycle.lock'), () => {
            const current = globalHooksPath();
            const ours = isGlobalHooksDir(current);
            let unsetAttempted = false;
            if (ours) {
                unsetAttempted = true;
                try {
                    execFileSync('git', ['config', '--global', '--unset', 'core.hooksPath'], { stdio: ['ignore', 'ignore', 'ignore'], ...childLimit() });
                } catch { /* may have failed; re-verify below */ }
                // A read-only or locked ~/.gitconfig can make --unset fail silently,
                // and a value from an included file is not there to unset. Do not
                // remove the dispatchers while core.hooksPath still resolves to
                // them, or every repository inheriting this setting would run zero
                // hooks with no warning. Preserve the working dispatchers until the
                // config can be cleaned.
                if (isGlobalHooksDir(globalHooksPath())) {
                    console.error('aimhooman: could not unset global core.hooksPath (read-only or locked ~/.gitconfig, or set in an included file); leaving dispatchers in place.');
                    console.error('  Remove the setting and run `aimhooman uninstall --global` again.');
                    return 30;
                }
            }
            const rep = uninstallGlobalHooks();
            console.log('aimhooman: global hooks uninstalled');
            if (current && !ours) {
                console.log(`  core.hooksPath kept at "${current}" (not owned by aimhooman)`);
            } else {
                console.log(`  core.hooksPath ${unsetAttempted ? 'unset' : 'was already unset'}`);
            }
            if (rep.removed.length) console.log(`  dispatchers removed: ${rep.removed.join(', ')}`);
            for (const w of rep.warnings || []) console.log(`  warning: ${w}`);
            console.log(`  dir kept at ${rep.dir}`);
            return 0;
        }, LIFECYCLE_LOCK_OPTIONS);
    }
    const purge = Boolean(options.purgeState);
    const repo = tryRepo();
    if (!repo) {
        console.error('aimhooman: not a git repository');
        return 30;
    }
    const lifecycleLock = join(repo.commonDir, 'aimhooman-lifecycle.lock');
    let shouldPurgeState = false;
    const exitStatus = withLock(lifecycleLock, () => {
        const rep = uninstallHooks(repo);
        // The irreversible work is already done above, and the report is still
        // below. A throw from here unwound past all of it, so a damaged marker was
        // the only thing the user heard while four dispatchers kept guarding every
        // commit. Report the failure beside the removal report instead of in place
        // of it. Nothing is swallowed: this is also where the symlink and permission
        // guards surface, and their messages still reach the user and still exit 30.
        let excludeFailure = '';
        try {
            removeExclude(repo.excludeFile);
        } catch (error) {
            excludeFailure = `exclude block left in ${repo.excludeFile}: ${error.message}`;
        }
        // The committed variant of the block is only touched while the local
        // config says this clone opted in; without that record the worktree
        // .gitignore is treated as user-authored and left alone.
        let gitignoreRecord;
        try {
            gitignoreRecord = loadConfig(repo.stateDir).gitignore;
        } catch {
            gitignoreRecord = undefined;
        }
        if (gitignoreRecord?.enabled) {
            const gitignoreFile = join(repo.root, '.gitignore');
            try {
                removeExclude(gitignoreFile);
                // We introduced the file: once the block is gone and nothing
                // else remains, delete it rather than leave an empty husk. A
                // file with any other content is user-authored and stays.
                if (gitignoreRecord.created
                    && existsSync(gitignoreFile)
                    && readFileSync(gitignoreFile, 'utf8').trim() === '') {
                    rmSync(gitignoreFile, { force: true });
                }
            } catch (error) {
                const gitignoreFailure = `gitignore block left in ${gitignoreFile}: ${error.message}`;
                excludeFailure = excludeFailure ? `${excludeFailure}; ${gitignoreFailure}` : gitignoreFailure;
            }
        }
        // Trust the directory, not the report. Every refusal below leaves a working
        // dispatcher behind, and one printed under "uninstalled" reads as done.
        const remaining = remainingDispatchers(repo);
        if (remaining.length) {
            console.error('aimhooman: NOT uninstalled; leaving dispatchers in place:');
            for (const path of remaining) console.error(`  ${path}`);
            console.error('  These still guard every commit. Remove them by hand to finish uninstalling.');
        } else {
            console.log('aimhooman: uninstalled');
        }
        if (rep.removed.length) console.log(`  hooks removed:  ${rep.removed.join(', ')}`);
        if (rep.restored.length) console.log(`  hooks restored: ${rep.restored.join(', ')}`);
        for (const w of rep.warnings || []) console.log(`  warning: ${w}`);
        for (const f of rep.failures || []) console.error(`  failure: ${f}`);
        if (excludeFailure) console.error(`  failure: ${excludeFailure}`);
        const unrestored = purge ? unrestoredChainedBackups(repo) : [];
        shouldPurgeState = purge && !unrestored.length && !rep.failures?.length && !remaining.length && !excludeFailure;
        if (shouldPurgeState) {
            rmSync(repo.stateDir, { recursive: true, force: true });
            console.log('  state purged');
        } else if (purge) {
            // Never wipe stateDir while a predecessor hook backup is still on disk
            // or while uninstall did not finish cleanly.
            if (unrestored.length || rep.failures?.length) {
                console.error(
                    'aimhooman: state NOT purged — '
                    + `${unrestored.length} chained hook backup(s) remain unrestored`
                    + `${rep.failures?.length ? ` (failures: ${rep.failures.join('; ')})` : ''}; `
                    + "re-run 'aimhooman uninstall' to retry restore before purging."
                );
            } else {
                console.error(
                    'aimhooman: state NOT purged — uninstall did not complete cleanly; '
                    + "resolve the errors above and re-run 'aimhooman uninstall --purge-state'."
                );
            }
        } else {
            console.log(`  state kept at ${repo.stateDir} (use --purge-state to remove)`);
        }
        // Surface when a global core.hooksPath still enforces aimhooman, so a local
        // uninstall cannot be mistaken for full removal. Foreign hooksPath values
        // are left to the generic "not modified" warning emitted above.
        if (isGlobalHooksDir(globalHooksPath())) {
            console.log('aimhooman: global Git guard is still active');
            console.log('  eligible non-bare repositories that inherit core.hooksPath are still guarded.');
            console.log('  run `aimhooman uninstall --global` to remove it.');
        }
        // The managed block is still in the exclude file and still ignoring paths, so
        // the uninstall is genuinely incomplete and 30 is the honest answer.
        return remaining.length || rep.failures?.length || unrestored.length || excludeFailure ? 30 : 0;
    }, LIFECYCLE_LOCK_OPTIONS);
    // Sweep the operational residue the guard authored in .git, so uninstall leaves
    // no aimhooman fingerprints behind — the same tooling residue this tool exists
    // to remove. rmdirSync deletes only an empty directory, so a live contender's
    // queue is never touched; the lifecycle queue becomes removable only now, after
    // its own lock above has released.
    for (const queue of [
        `${lifecycleLock}.queue`,
        `${repo.excludeFile}.aimhooman.lock.queue`,
        `${join(repo.root, '.gitignore')}.aimhooman.lock.queue`,
        join(effectiveHooksDir(repo), '.aimhooman-hooks.lock.queue'),
    ]) {
        try { rmdirSync(queue); } catch { /* held by another aimhooman, or already gone */ }
    }
    if (shouldPurgeState) {
        // The attribution backup is the user's only copy of the lines stripped from
        // their last message — commit-msg already clears the previous one, so what
        // survives here is current, not stale. A plain uninstall says "state kept"
        // and must not delete it; only --purge-state, which promises to remove
        // everything and actually purged state, sweeps it.
        const messageDirs = [repo.commonDir];
        try {
            const linked = join(repo.commonDir, 'worktrees');
            for (const name of readdirSync(linked)) messageDirs.push(join(linked, name));
        } catch { /* no linked worktrees */ }
        for (const dir of messageDirs) {
            try {
                for (const name of readdirSync(dir)) {
                    // A commit killed while its message was judged leaves its temporary index.
                    if (name.endsWith('.aimhooman-bak') || name.startsWith('aimhooman-index-')) {
                        rmSync(join(dir, name), { recursive: true, force: true });
                    }
                }
            } catch { /* directory missing or unreadable */ }
        }
    }
    return exitStatus;
}

function usage() {
    process.stdout.write(`aimhooman ${VERSION} - AI works. Hoomans ship.

Usage:
  aimhooman init [--profile clean|strict|compliance] [--gitignore]
  aimhooman init --global --yes
  aimhooman check [--staged] [-m <file>|--message <file>] [--profile ...] [--advisory-reviews] [--json]
  aimhooman check --commit <rev> | --range <base>...<head> | --tracked [--profile ...] [--advisory-reviews] [--json]
  aimhooman audit|scan [--json] [--profile ...] [--advisory-reviews]
  aimhooman status
  aimhooman explain <rule-id>
  aimhooman allow <path|rule-id> [--scope path|rule] [--reason "..."]
  aimhooman deny <path|rule-id> [--scope path|rule] [--reason "..."]
  aimhooman override list [--json]
  aimhooman override remove <target> [--scope path|rule|reviewed-instruction|reviewed-policy-file|policy-migration]
  aimhooman override reset [--allow|--deny|--all]
  aimhooman review <instruction-path> --head <commit> [--commit <source>] [--reason "..."]
  aimhooman policy-review --head <commit> (--staged|--transition <commit>) --old <oid> --new <oid|missing> [--reason "..."]
  aimhooman fix (-m <file>|--message <file>) [--apply (strict only)]
  aimhooman doctor
  aimhooman uninstall [--purge-state]
  aimhooman uninstall --global
  aimhooman version

Exit codes: 0 clean, 10 blocked, 11 review required, 20 invalid input or policy,
30 Git or I/O failure, 31 incomplete scan on strict or at the final ref guard
(clean/compliance warn and continue).
`);
}
