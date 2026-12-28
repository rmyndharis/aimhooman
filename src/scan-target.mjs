import { Engine, newEngineWithDiagnostics } from './scan.mjs';
import { loadConfig, loadOverrides } from './state.mjs';
import { applyExplicitProfile, applyStrictFloor, localFallback, resolvePolicy } from './policy-resolver.mjs';
import {
    GitRevisionError,
    mergeHeads,
    stagedEntries,
    stagedEntriesAgainst,
    stagedPathsDifferingFrom,
    trackedEntries,
    unbornHead,
    unmergedPaths,
} from './gitx.mjs';
import {
    commitChanges,
    commitMessage,
    commitSnapshot,
    historyRange,
    parentsDivergedOnPaths,
} from './history-scan.mjs';
import { DEFAULT_SCAN_LIMITS, FATAL_SKIP_REASONS, scanEntries } from './scan-session.mjs';
import { loadRulesWithDiagnostics } from './rules.mjs';

// A tiebreak for the one profile a range report has to name, not a strength
// lattice. Clean and compliance are not ordered against each other: compliance
// allows the attribution rules clean blocks or reviews, no shipped rule runs
// the other way, and applyExplicitProfile refuses to move between them in either
// direction. No single profile is truthful for a mixed range, so this only
// settles which policy object gets reported — clean outranks compliance because
// a value read as the strongest must not name the profile that allows what the
// other blocks. Enforcement never reads this: each commit is scanned under its
// own policy and the exit code uses each finding's own scanProfile.
const PROFILE_RANK = { compliance: 0, clean: 1, strict: 2 };

class PolicyRulesError extends Error {
    constructor(errors) {
        super(errors.map((error) => error.message).join('; '));
        this.name = 'PolicyRulesError';
        this.errors = errors;
    }
}

export function scanGitTarget(repo, options = {}) {
    const kind = options.kind || 'staged';
    if (kind === 'range') return scanRange(repo, options);
    if (kind === 'commit') return scanCommit(repo, options);
    if (kind === 'staged' || kind === 'tracked') return scanIndex(repo, options);
    throw new TypeError(`unsupported scan target "${kind}"`);
}

export function scanMessage(repo, text, options = {}) {
    const protectHead = options.target === 'staged' && options.protectHead !== false;
    const resolved = protectHead
        ? resolveStagedPolicy(repo, options.explicitProfile)
        : {
            policy: effectivePolicy(
                resolvePolicy(repo, { target: options.target || 'worktree' }),
                options.explicitProfile,
                null,
            ),
            head: null,
        };
    const { policy, head } = resolved;
    const loaded = engineForPolicy(repo, policy, options.overrideHead || head);
    const accumulator = createAccumulator(options.limits);
    accumulator.addSkipped(loaded.skipped);
    accumulator.add(loaded.engine.checkMessage(text).map((finding) => decorate(finding, null, policy)));
    accumulator.addSkipped(loaded.engine.takeSkipped());
    const repair = loaded.engine.fixMessage(text);
    const remaining = repair.removed.length
        ? loaded.engine.checkMessage(repair.cleaned).map((finding) => decorate(finding, null, policy))
        : null;
    return {
        ...result({
        target: 'message',
        policy,
        accumulator,
        diagnostics: loaded.diagnostics,
        messageScanned: true,
        }),
        repair,
        ...(remaining ? { remaining } : {}),
    };
}

function scanIndex(repo, options) {
    const kind = options.kind || 'staged';
    const {
        rawPolicy, floor, localFloor, policy, head, acknowledged,
        baselineObjectId, baselineObjectIds, diagnostics: policyDiagnostics,
    } = resolveStagedPolicy(repo, options.explicitProfile);
    const loaded = engineForPolicy(repo, policy, options.overrideHead || head);
    const accumulator = createAccumulator(options.limits);
    accumulator.addSkipped(loaded.skipped);
    let entries = kind === 'tracked' ? trackedEntries(repo) : stagedEntries(repo);
    const stagedHeadPaths = kind === 'staged' ? new Set(entries.map((entry) => entry.path)) : null;
    // A merge stages what the commit it merges holds. That is the other side's
    // history, read commit by commit where the final guard sees it, so the merge
    // answers for what it adds beyond both sides. Strict still reads all of it.
    if (kind === 'staged' && policy.profile !== 'strict') entries = withoutMergeInherited(repo, entries, head);
    // A conflict resolved by picking HEAD (--ours, or git merge -s ours) leaves
    // the path absent from git diff --cached HEAD even though both parents
    // diverged from their merge base; include those paths (and clear modeOnly
    // when a merge head differs in content) so pre-merge-commit matches commitChanges.
    if (kind === 'staged') entries = entries.concat(mergeDivergedOursEntries(repo, entries, stagedHeadPaths, head));
    const conflicts = unmergedPaths(repo);
    const diagnostics = [...policyDiagnostics, ...loaded.diagnostics];

    if (conflicts.length) {
        if (kind === 'staged') {
            const conflictPaths = new Set(conflicts);
            entries = entries.concat(trackedEntries(repo).filter((entry) => (
                entry.stage > 0 && conflictPaths.has(entry.path)
            )));
        }
        diagnostics.push({
            level: 'warning',
            message: `index contains ${conflicts.length} unresolved path(s); all conflict stages were scanned, but no single staged snapshot exists`,
        });
        // A reviewed-path override can suppress a matching path rule, but it
        // cannot turn an unresolved index into a complete commit snapshot.
        accumulator.markIncomplete('index-unresolved');
    }

    if (floor && !isVersionedStrict(rawPolicy)) {
        const oldObjectIds = baselineObjectIds?.length
            ? baselineObjectIds
            : (baselineObjectId ? [baselineObjectId] : []);
        accumulator.add([protectedPolicyFinding(rawPolicy, policy, null, {
            oldObjectIds,
            transition: 'staged',
            local: localFloor,
        })]);
    }
    scanEntryGroup(repo, loaded.engine, entries, policy, accumulator, {
        allowMissingPolicy: acknowledged && !rawPolicy.policy_object_id,
        transition: 'staged',
    });
    if (options.messageText !== undefined) {
        accumulator.add(loaded.engine.checkMessage(options.messageText)
            .map((finding) => decorate(finding, null, policy)));
        accumulator.addSkipped(loaded.engine.takeSkipped());
    }
    return result({
        target: kind,
        policy,
        accumulator,
        diagnostics,
        messageScanned: options.messageText !== undefined,
    });
}

// withoutMergeInherited drops the staged entries that a commit being merged holds
// unchanged, unless both HEAD and that merge parent diverged from their merge base
// on the path (a conflict resolved by picking one side). Anything the merge itself
// changed differs from every commit it merges and stays. A merge head Git cannot
// read keeps every entry, so a gap only widens what is scanned.
function withoutMergeInherited(repo, entries, head) {
    const heads = mergeHeads(repo);
    if (!heads.length || !entries.length) return entries;
    let differing;
    try {
        differing = heads.map((mergeHead) => new Set(stagedPathsDifferingFrom(repo, mergeHead)));
    } catch {
        return entries;
    }
    const hasHeadCommit = typeof head === 'string' && !/^0+$/.test(head);
    const caches = { mergeBaseCache: new Map(), baseDiffCache: new Map() };
    return entries.filter((entry) => {
        const matchingHeads = [];
        const differingParents = hasHeadCommit ? [head] : [];
        for (let i = 0; i < heads.length; i += 1) {
            if (!differing[i].has(entry.path)) matchingHeads.push(heads[i]);
            else differingParents.push(heads[i]);
        }
        if (!matchingHeads.length) return true;
        if (!differingParents.length) return false;
        const pathsToCheck = entry.status === 'R' && entry.sourcePath
            ? [entry.path, entry.sourcePath]
            : [entry.path];
        try {
            return matchingHeads.every((mergeHead) => differingParents.some((diffParent) => (
                parentsDivergedOnPaths(repo, mergeHead, diffParent, pathsToCheck, caches)
            )));
        } catch {
            return true;
        }
    });
}

// mergeDivergedOursEntries recovers staged merge resolutions that match HEAD
// (absent from `git diff --cached HEAD`) when both HEAD and a differing
// MERGE_HEAD diverged from their merge base on that path. It also clears
// modeOnly on existing staged entries whenever a merge head differs in content,
// and recovers rename-away sources even when the destination is already staged.
function mergeDivergedOursEntries(repo, existingEntries, stagedHeadPaths, head) {
    const heads = mergeHeads(repo);
    if (!heads.length || typeof head !== 'string' || /^0+$/.test(head)) return [];
    let differingByHead;
    try {
        differingByHead = heads.map((mergeHead) => {
            const byPath = new Map();
            for (const entry of stagedEntriesAgainst(repo, mergeHead)) {
                byPath.set(entry.path, entry);
            }
            return byPath;
        });
    } catch {
        return [];
    }
    // Clear modeOnly on staged entries when any merge parent differs in content
    // (e.g., --ours conflict resolution combined with chmod +x).
    for (const entry of existingEntries) {
        if (!entry.modeOnly) continue;
        for (const byPath of differingByHead) {
            const mergeEntry = byPath.get(entry.path);
            if (mergeEntry && !mergeEntry.modeOnly) {
                delete entry.modeOnly;
                break;
            }
        }
    }
    const coveredSources = new Set();
    for (const entry of existingEntries) {
        if (entry.status === 'D') coveredSources.add(entry.path);
        else if (entry.status === 'R' && entry.sourcePath) coveredSources.add(entry.sourcePath);
    }
    const candidatePaths = new Set();
    const renameAwayCandidates = [];
    const seenRenameAway = new Set();
    for (let i = 0; i < differingByHead.length; i += 1) {
        for (const [path, entry] of differingByHead[i].entries()) {
            if (!stagedHeadPaths.has(path)) {
                candidatePaths.add(path);
            } else if (entry.status === 'R' && entry.sourcePath && !coveredSources.has(entry.sourcePath)) {
                const key = `${path}\0${entry.sourcePath}`;
                if (!seenRenameAway.has(key)) {
                    seenRenameAway.add(key);
                    renameAwayCandidates.push({ path, sourcePath: entry.sourcePath, entry });
                }
            }
        }
    }
    if (!candidatePaths.size && !renameAwayCandidates.length) return [];
    const caches = { mergeBaseCache: new Map(), baseDiffCache: new Map() };
    const recovered = [];
    for (const path of [...candidatePaths].sort()) {
        const matchingParents = [head];
        const differingParents = [];
        let chosen = null;
        for (let i = 0; i < heads.length; i += 1) {
            const entry = differingByHead[i].get(path);
            if (entry) {
                differingParents.push(heads[i]);
                if (!chosen) chosen = { ...entry };
                else if (chosen.modeOnly && !entry.modeOnly) delete chosen.modeOnly;
            } else {
                matchingParents.push(heads[i]);
            }
        }
        if (!chosen) continue;
        const pathsToCheck = chosen.status === 'R' && chosen.sourcePath
            ? [chosen.path, chosen.sourcePath]
            : [chosen.path];
        try {
            const keep = matchingParents.every((matchParent) => differingParents.some((diffParent) => (
                parentsDivergedOnPaths(repo, matchParent, diffParent, pathsToCheck, caches)
            )));
            if (keep) recovered.push(chosen);
        } catch {
            recovered.push(chosen);
        }
    }
    for (const { path, sourcePath, entry } of renameAwayCandidates) {
        const matchingParents = [head];
        const differingParents = [];
        for (let i = 0; i < heads.length; i += 1) {
            const mergeEntry = differingByHead[i].get(path);
            if (mergeEntry && mergeEntry.status === 'R' && mergeEntry.sourcePath === sourcePath) {
                differingParents.push(heads[i]);
            } else {
                matchingParents.push(heads[i]);
            }
        }
        try {
            const keep = matchingParents.every((matchParent) => differingParents.some((diffParent) => (
                parentsDivergedOnPaths(repo, matchParent, diffParent, [path, sourcePath], caches)
            )));
            if (keep) recovered.push({ ...entry });
        } catch {
            recovered.push({ ...entry });
        }
    }
    return recovered;
}

export function resolveStagedPolicy(repo, explicitProfile) {
    const rawPolicy = resolvePolicy(repo, { target: 'staged' });
    // HEAD's policy is what this commit replaces, not what it applies, so one
    // this version cannot read must not stop the commit that repairs it. It
    // might have said strict: it floors like a strict policy, and a weaker
    // replacement needs the same bound review, named by its object ID.
    // A merge waiting for its commit also replaces the policy of every commit
    // in MERGE_HEAD.
    const baseline = headPolicy(repo, true);
    const head = baseline?.target?.startsWith('commit:')
        ? baseline.target.slice('commit:'.length)
        : unbornHead(repo);
    const mergeHeadPolicies = mergeHeads(repo).map((revision) => (
        resolvePolicy(repo, { target: 'commit', revision, tolerant: true })
    ));
    const allBaselines = [baseline, ...mergeHeadPolicies].filter(Boolean);
    const floorPolicies = allBaselines.filter((candidate) => (
        isVersionedStrict(candidate) || candidate?.unparseable
    ));
    const differingFloorObjectIds = [...new Set(
        floorPolicies
            .map((candidate) => candidate.policy_object_id)
            .filter((oid) => oid && oid !== rawPolicy.policy_object_id)
    )].sort();
    const acknowledged = differingFloorObjectIds.length > 0 && policyMigrationAllowed(repo, {
        head,
        transition: 'staged',
        oldObjectIds: differingFloorObjectIds,
        newObjectId: rawPolicy.policy_object_id,
        newMode: rawPolicy.policy_mode,
    });
    const headFloor = differingFloorObjectIds.length > 0 && !acknowledged && !isVersionedStrict(rawPolicy)
        ? 'head-strict-floor'
        : null;
    // A versioned strict (or unreadable) policy at HEAD or MERGE_HEAD has its own floor
    // and its own bound review. Before a merge is written, as in pre-merge-commit,
    // a locally chosen strict cannot distinguish a newly staged policy from a merged one.
    const localFloor = !floorPolicies.length && process.env.AIMHOOMAN_ACTIVE_HOOK !== 'pre-merge-commit'
        && lowersChosenStrict(repo, rawPolicy, allBaselines.map((candidate) => candidate.policy_object_id).filter(Boolean));
    const floor = headFloor ?? (localFloor ? 'local-strict-floor' : null);
    return {
        rawPolicy,
        floor,
        localFloor,
        head,
        acknowledged,
        baselineObjectId: differingFloorObjectIds[0] ?? floorPolicies[0]?.policy_object_id ?? null,
        baselineObjectIds: differingFloorObjectIds,
        diagnostics: allBaselines
            .filter((candidate) => candidate?.unparseable)
            .map((candidate) => ({
                level: 'warning',
                message: `${candidate.unparseable}; it counts as strict until a readable policy replaces it`,
            })),
        policy: effectivePolicy(
            rawPolicy,
            explicitProfile,
            floor,
            differingFloorObjectIds.length
                ? differingFloorObjectIds
                : floorPolicies.map((candidate) => candidate.policy_object_id),
        ),
    };
}

function scanCommit(repo, options) {
    if (!options.revision) throw new TypeError('commit scan needs a revision');
    const snapshot = commitSnapshot(repo, options.revision);
    // The final ref guard scans history the developer did not write, so a policy
    // this version cannot parse must not turn every pull, merge and reset into a
    // refusal. It asks for tolerance; the profile then comes from local config,
    // floored to strict when a parent carries the unreadable policy, and the
    // reason is reported. Direct questions (check --commit, audit) still get the
    // loud error.
    const tolerant = Boolean(options.tolerateUnreadablePolicy);
    const unreadablePolicies = [];
    const resolvedPolicy = resolvePolicy(repo, { target: 'commit', revision: snapshot.commit, tolerant });
    if (resolvedPolicy.unparseable) unreadablePolicies.push(resolvedPolicy.unparseable);
    const rawPolicy = resolvedPolicy.unparseable
        ? {
            ...localFallback(repo, resolvedPolicy.target),
            policy_object_id: resolvedPolicy.policy_object_id,
            policy_mode: resolvedPolicy.policy_mode,
        }
        : resolvedPolicy;
    // Bind policy-migration acks to the repository's current HEAD — the state an
    // ack is recorded against (policy-review --head <repo HEAD> --transition X) —
    // matching scanRange and resolveStagedPolicy. Probing with snapshot.commit
    // almost never matched a real ack, so `check --commit X` spuriously blocked
    // transitions that `check --range` honored. Exact-match security on every
    // ack field is unchanged; a null head simply fails closed (no ack honored).
    const headBaseline = headPolicy(repo, tolerant);
    const head = headBaseline?.target?.startsWith('commit:')
        ? headBaseline.target.slice('commit:'.length) : null;
    const parentPolicies = snapshot.parents
        .map((parent) => resolvePolicy(repo, { target: 'commit', revision: parent, tolerant }));
    for (const parent of parentPolicies) {
        if (parent.unparseable) unreadablePolicies.push(parent.unparseable);
    }
    // A parent whose policy cannot be read might have been strict. It floors
    // like a strict one, which keeps an unreadable file from switching strict
    // enforcement off, and its object ID binds the review that can clear it.
    // A commit that carries the parent's file forward unchanged is still
    // scanned under that floor; it only has no downgrade to answer for.
    const floorParents = parentPolicies.filter((parent) => isVersionedStrict(parent) || parent.unparseable);
    const policyMigrationContexts = options.policyMigrationContexts ?? (head ? [{
        head,
        transition: snapshot.commit,
    }] : []);
    const acknowledged = floorParents.length > 0 && policyMigrationContexts.some((context) => (
        policyMigrationAllowed(repo, {
            head: context?.head,
            transition: context?.storedTransition ?? context?.transition,
            oldObjectIds: floorParents.map((policy) => policy.policy_object_id),
            newObjectId: rawPolicy.policy_object_id,
            newMode: rawPolicy.policy_mode,
        })
    ));
    const changed = floorParents.some((parent) => parent.policy_object_id !== rawPolicy.policy_object_id);
    const parentFloor = floorParents.length > 0 && !acknowledged && !isVersionedStrict(rawPolicy)
        ? 'parent-strict-floor'
        : null;
    // Only for a commit made here: history received from others keeps the policy it carries.
    // The caller answers last, since it takes a look at the refs.
    const localFloor = !floorParents.length
        && lowersChosenStrict(repo, rawPolicy, parentPolicies.map((parent) => parent.policy_object_id).filter(Boolean))
        && Boolean(options.localStrictFloor?.());
    const floor = parentFloor ?? (localFloor ? 'local-strict-floor' : null);
    const policy = effectivePolicy(
        rawPolicy,
        options.explicitProfile,
        floor,
        floorParents.map((candidate) => candidate.policy_object_id),
    );
    const reviewContexts = options.reviewContexts ?? (head ? [{
        head,
        transition: snapshot.commit,
    }] : []);
    const loaded = engineForPolicy(
        repo,
        policy,
        head,
        undefined,
        undefined,
        reviewContexts,
    );
    const accumulator = createAccumulator(options.limits);
    accumulator.addSkipped(loaded.skipped);
    const diagnostics = [...loaded.diagnostics];
    for (const message of unreadablePolicies) {
        diagnostics.push({
            level: 'warning',
            message: `${message}; scanned ${snapshot.commit} under the ${policy.profile} profile instead`,
        });
    }

    if (snapshot.shallowBoundary) {
        const message = 'shallow repository: commit scan cannot prove parent policy; fetch full history (e.g. fetch-depth: 0)';
        if (options.explicitProfile === 'strict' || rawPolicy.profile === 'strict') {
            throw new GitRevisionError(options.revision, message);
        }
        diagnostics.push({ level: 'warning', message });
        accumulator.markIncomplete('shallow-repository');
    }

    if (localFloor) {
        accumulator.add([protectedPolicyFinding(rawPolicy, policy, snapshot, { local: true })]);
    } else if (floor && changed) {
        // The final guard accepts a review that names HEAD, and HEAD is what the developer
        // types; where it does not, the printed command names the tip the update leads to.
        const named = policyMigrationContexts
            .filter((context) => (context?.storedTransition ?? context?.transition) === snapshot.commit);
        const bound = named.some((context) => context.head === head) ? null : named[0]?.head;
        // A commit made here is made again on a retry, so only the review of the change
        // staged for it can acknowledge it; one that came in stays as it is, and is named.
        const staged = Boolean(options.madeHere) && policyMigrationContexts.some((context) => (
            (context?.storedTransition ?? context?.transition) === 'staged' && context.head === head
        ));
        accumulator.add([protectedPolicyFinding(rawPolicy, policy, snapshot, {
            oldObjectIds: [...new Set(floorParents.map((parent) => parent.policy_object_id).filter(Boolean))],
            transition: snapshot.commit,
            staged,
            ...(bound ? { head: bound } : {}),
        })]);
    }
    // A commit is judged by what it changes, not by the whole tree it inherits.
    // Scanning the full tree re-applied path rules to
    // every file the commit merely carried forward from its parent, so a path
    // allowed into history once (under an override that was later removed, or
    // before the guard existed) blocked every later commit on the branch. The
    // change set already drives content scanning; routing path rules through it
    // too means a newly added `.env` still fires while an inherited one stays
    // silent, matching how scanRange has always judged history.
    scanEntryGroup(repo, loaded.engine, snapshot.changes, policy, accumulator, {
        allowMissingPolicy: acknowledged && !rawPolicy.policy_object_id,
        transition: snapshot.commit,
    });
    // The message is the author's words, so it is scanned for attribution and
    // markers only when the commit was written here. Fetched history (a PR
    // checked out for review, a branch pulled from a remote) carries other
    // people's commit text that a local developer cannot edit, so flagging it
    // only blocks the review. cmdRefcheck passes messageScope='changes-only'
    // for commits that were imported rather than authored; a direct `aimhooman
    // check --commit` still defaults to scanning the message. A push passes
    // 'changes-unless-strict': what it names leaves for other people, so strict
    // reads every message of it, wherever the commit says it came from.
    const scanMessageText = options.messageScope !== 'changes-only'
        && !(options.messageScope === 'changes-unless-strict' && policy.profile !== 'strict' && !chosenStrict(repo));
    if (scanMessageText) {
        accumulator.add(loaded.engine.checkMessage(snapshot.message)
            .map((finding) => decorate(finding, snapshot, policy)));
        accumulator.addSkipped(loaded.engine.takeSkipped());
    }
    return result({
        target: `commit:${snapshot.commit}`,
        policy,
        accumulator,
        diagnostics,
        messageScanned: scanMessageText,
        commit: snapshot.commit,
    });
}

function scanRange(repo, options) {
    if (!options.range) throw new TypeError('range scan needs a range');
    const history = historyRange(repo, options.range);
    const basePolicy = history.bootstrap
        ? null
        : resolvePolicy(repo, { target: 'commit', revision: history.scanBase });
    const baseStrict = isVersionedStrict(basePolicy);
    const strictLineage = new Map();
    const rawPolicies = new Map();
    if (!history.bootstrap) {
        strictLineage.set(history.scanBase, new Set(baseStrict ? [basePolicy.policy_object_id] : []));
        rawPolicies.set(history.scanBase, basePolicy);
    }
    const accumulator = createAccumulator(options.limits);
    const diagnostics = [];
    if (history.reversed) {
        diagnostics.push({
            level: 'warning',
            message: 'range selected zero commits because the head is an ancestor of the base; the range endpoints may be reversed',
        });
    }
    if (history.shallow) {
        // A shallow clone (e.g. CI fetch-depth: 1) may omit commits in the range,
        // so completeness cannot be proven. Fail closed under strict; under
        // clean/compliance proceed but mark the scan incomplete so the report's
        // `complete` flag and exit code (31) signal the gap machine-readably,
        // matching the documented CI guidance (fetch-depth: 0).
        const message = 'shallow repository: range scan cannot prove completeness; fetch full history (e.g. fetch-depth: 0)';
        if (options.explicitProfile === 'strict' || baseStrict) {
            throw new GitRevisionError(options.range, message);
        }
        diagnostics.push({ level: 'warning', message });
        accumulator.markIncomplete('shallow-repository');
    }
    const policies = [];
    let usedStrictFloor = false;
    // Rule packs are read and compiled once for the whole range; per-commit work
    // only constructs an Engine and applies overrides (see engineForPolicy).
    const preloaded = loadRulesWithDiagnostics(repo.stateDir);
    const preloadedOverrides = loadOverrides(repo.stateDir);
    // Counted once for the range, not once per commit: the same packs back every
    // commit's engine, so the per-commit loaded.skipped would inflate the tally.
    accumulator.addSkipped(packSkipped(preloaded.errors));

    for (const commit of history.commits) {
        const changes = commitChanges(repo, commit.commit, commit.commit, commit.parents);
        const { message } = commitMessage(repo, commit.commit, commit.commit);
        const rawPolicy = resolvePolicy(repo, { target: 'commit', revision: commit.commit });
        rawPolicies.set(commit.commit, rawPolicy);
        const parentStrictObjects = new Set();
        const directStrictOldObjectIds = new Set();
        for (const parent of commit.parents) {
            let parentPolicy = rawPolicies.get(parent);
            if (!parentPolicy) {
                parentPolicy = resolvePolicy(repo, { target: 'commit', revision: parent });
                rawPolicies.set(parent, parentPolicy);
            }
            if (isVersionedStrict(parentPolicy)
                && parentPolicy.policy_object_id
                && parentPolicy.policy_object_id !== rawPolicy.policy_object_id) {
                directStrictOldObjectIds.add(parentPolicy.policy_object_id);
            }
            if (strictLineage.has(parent)) {
                for (const objectId of strictLineage.get(parent)) parentStrictObjects.add(objectId);
            } else if (isVersionedStrict(parentPolicy)) {
                parentStrictObjects.add(parentPolicy.policy_object_id);
            }
        }
        const acknowledged = parentStrictObjects.size > 0 && policyMigrationAllowed(repo, {
            head: history.head,
            transition: commit.commit,
            oldObjectIds: [...parentStrictObjects],
            newObjectId: rawPolicy.policy_object_id,
            newMode: rawPolicy.policy_mode,
        }, preloadedOverrides);
        const floor = parentStrictObjects.size > 0 && !acknowledged && !isVersionedStrict(rawPolicy)
            ? 'parent-strict-floor'
            : null;
        usedStrictFloor ||= Boolean(floor);
        const policy = effectivePolicy(rawPolicy, options.explicitProfile, floor, [...parentStrictObjects]);
        policies.push(policy);
        strictLineage.set(commit.commit, new Set(
            isVersionedStrict(rawPolicy)
                ? [rawPolicy.policy_object_id]
                : acknowledged ? [] : parentStrictObjects
        ));
        const loaded = engineForPolicy(repo, policy, history.head, preloaded, preloadedOverrides);
        diagnostics.push(...loaded.diagnostics);

        if (floor && !isVersionedStrict(rawPolicy) && directStrictOldObjectIds.size > 0) {
            accumulator.add([protectedPolicyFinding(rawPolicy, policy, commit, {
                oldObjectIds: [...directStrictOldObjectIds].sort(),
                transition: commit.commit,
            })]);
        }
        scanEntryGroup(repo, loaded.engine, changes.entries, policy, accumulator, {
            allowMissingPolicy: acknowledged && !rawPolicy.policy_object_id,
            transition: commit.commit,
        });
        accumulator.add(loaded.engine.checkMessage(message)
            .map((finding) => decorate(finding, commit, policy)));
        accumulator.addSkipped(loaded.engine.takeSkipped());
    }

    const policy = rangeReportPolicy(basePolicy, policies, usedStrictFloor, options.explicitProfile);
    return result({
        target: `range:${options.range}`,
        policy,
        accumulator,
        diagnostics,
        messageScanned: true,
        commit: history.head,
        range: {
            base: history.base,
            scan_base: history.scanBase,
            head: history.head,
            commits_scanned: history.commits.length,
        },
    });
}

function scanEntryGroup(repo, engine, entries, policy, accumulator, options = {}) {
    scanReviewPathChanges(engine, entries, policy, accumulator, options);
    const scannable = entries.filter((entry) => entry.status !== 'D' && entry.type !== 'deleted');
    const checkedPathObjects = new Set();
    for (const entry of scannable) {
        const pathObject = `${entry.path}\0${entry.oid || ''}\0${entry.mode || ''}`;
        if (checkedPathObjects.has(pathObject)) continue;
        checkedPathObjects.add(pathObject);
        accumulator.add(engine.checkPaths([entry.path], {
            objectId: entry.oid,
            mode: entry.mode,
            transition: options.transition ?? entry.commit,
        })
            .map((finding) => decorate(finding, entry, policy)));
    }
    const remaining = accumulator.remaining();
    const scanned = scanEntries(repo, engine, scannable, {
        maxFileBytes: accumulator.limits.maxFileBytes,
        maxTotalBytes: accumulator.remainingBytes(),
        maxFindings: remaining,
    });
    accumulator.addScan(scanned, policy);
}

function scanReviewPathChanges(engine, entries, policy, accumulator, options = {}) {
    for (const entry of entries) {
        // A deleted path is gone, so only structural policy rules (agent
        // instructions, project policy) can still matter: deleting a flagged
        // file is hygiene, not a violation. A renamed-away path is different —
        // its content survives under a new name, so a path-only secret-category
        // rule from a local pack must still fire or a `git mv` to a neutral
        // name would slip past the destination scan, which only catches
        // content-shaped matches. That finding is reported on the destination
        // path (where the bytes now live) so clean-profile repair unstages the
        // blob that carries the match rather than the old name.
        const deleted = entry.status === 'D' || entry.type === 'deleted';
        const renamed = entry.status === 'R' && entry.sourcePath && entry.sourcePath !== entry.path;
        if (!deleted && !renamed) continue;
        const sourcePath = deleted ? entry.path : entry.sourcePath;
        const context = {
            objectId: null,
            mode: null,
            transition: options.transition ?? entry.commit,
            ...(options.allowMissingPolicy && sourcePath === '.aimhooman.json'
                ? { transientAllowRules: new Set(['generic.project-policy']) }
                : {}),
        };
        const findings = engine.checkPaths([sourcePath], context).filter((finding) => {
            if (finding.matchedRuleIds?.some((ruleId) => (
                ruleId === 'generic.agent-instructions' || ruleId === 'generic.project-policy'
            ))) return true;
            return renamed && finding.category === 'secret';
        });
        accumulator.add(findings.map((finding) => decorate(
            renamed && finding.category === 'secret' ? { ...finding, path: entry.path } : finding,
            entry,
            policy,
        )));
    }
}

export function engineForPolicy(
    repo,
    policy,
    overrideHead,
    preloaded,
    preloadedOverrides,
    reviewContexts,
) {
    const loaded = preloaded
        ? { engine: new Engine(policy.profile, preloaded.rules), errors: preloaded.errors }
        : newEngineWithDiagnostics(policy.profile, repo.stateDir);
    if (loaded.errors.length && policy.profile === 'strict') {
        throw new PolicyRulesError(loaded.errors);
    }
    // Overrides can grant exceptions, so malformed state is never equivalent
    // to an empty set. Every profile fails closed rather than silently changing
    // the repository's effective policy.
    const overrides = preloadedOverrides ?? loadOverrides(repo.stateDir);
    const active = (entries) => entries.filter((entry) => (
        !entry.head || entry.head === overrideHead
    ));
    const activeAllow = active(overrides.allow);
    const ordinaryAllow = activeAllow.filter((entry) => (
        !['reviewed-instruction', 'reviewed-policy-file', 'policy-migration'].includes(entry.scope)
    ));
    const normalizedReviewContexts = reviewContexts === undefined
        ? null
        : reviewContexts.flatMap((context) => {
            const storedTransition = context?.storedTransition ?? context?.transition;
            const scanTransition = context?.scanTransition ?? context?.transition;
            if (typeof context?.head !== 'string'
                || typeof storedTransition !== 'string'
                || typeof scanTransition !== 'string') return [];
            return [{ head: context.head, storedTransition, scanTransition }];
        });
    const reviewed = (scope, ruleId) => {
        const candidates = overrides.allow.filter((entry) => entry.scope === scope);
        if (normalizedReviewContexts === null) {
            return active(candidates).map((entry) => reviewedEngineEntry(entry, ruleId, entry.transition));
        }
        return candidates.flatMap((entry) => normalizedReviewContexts
            .filter((context) => (
                context.head === entry.head && context.storedTransition === entry.transition
            ))
            .map((context) => reviewedEngineEntry(entry, ruleId, context.scanTransition)));
    };
    const reviewedInstructions = reviewed('reviewed-instruction', 'generic.agent-instructions');
    const reviewedPolicies = reviewed('reviewed-policy-file', 'generic.project-policy');
    loaded.engine.setOverrides(
        ordinaryAllow,
        active(overrides.deny),
        [...reviewedInstructions, ...reviewedPolicies],
    );
    const diagnostics = loaded.errors.map((error) => ({ level: 'warning', message: `${error.message}; pack skipped` }));
    return { engine: loaded.engine, diagnostics, skipped: packSkipped(loaded.errors) };
}

// packSkipped turns rule-pack load failures into a counted skip reason. A pack
// that never loaded is a hole in coverage, not an empty result: strict throws
// above, and clean/compliance proceed but must not report a complete scan.
function packSkipped(errors) {
    return errors.length ? { 'local-pack-error': errors.length } : {};
}

function reviewedEngineEntry(entry, ruleId, transition) {
    return {
        target: entry.target,
        ruleId,
        transition,
        newObjectId: entry.newObjectId,
        newMode: entry.newMode,
    };
}

function policyMigrationAllowed(repo, expected, preloadedOverrides) {
    if (!expected.head || !expected.oldObjectIds.length) return false;
    const overrides = preloadedOverrides ?? loadOverrides(repo.stateDir);
    const migrations = overrides.allow.filter((entry) => entry.scope === 'policy-migration');
    return expected.oldObjectIds.every((oldObjectId) => migrations.some((entry) => (
        entry.target === '.aimhooman.json'
        && entry.head === expected.head
        && entry.transition === expected.transition
        && entry.oldObjectId === oldObjectId
        && (entry.newObjectId ?? null) === (expected.newObjectId ?? null)
        && (entry.newMode ?? null) === (expected.newMode ?? null)
    )));
}

function effectivePolicy(raw, explicitProfile, floorSource, enforcedObjectIds = []) {
    const objectIds = [...new Set(enforcedObjectIds.filter(Boolean))].sort();
    const floored = floorSource
        ? {
            ...applyStrictFloor(raw, floorSource),
            ...(objectIds.length ? {
                policy_object_id: objectIds[0],
                enforced_policy_object_ids: objectIds,
            } : {}),
        }
        : raw;
    return applyExplicitProfile(floored, explicitProfile);
}

function headPolicy(repo, tolerant = false) {
    try {
        return resolvePolicy(repo, { target: 'commit', revision: 'HEAD', tolerant });
    } catch (error) {
        if (error instanceof GitRevisionError) return null;
        throw error;
    }
}

// Whether this clone chose strict for itself (init --profile strict). A policy
// file that a commit brings in is judged by the profile it names, so without a
// floor one commit could add the file and lower the profile it is judged by. The
// floor holds a locally chosen strict against a policy that is new in the commit
// being made; one already committed was the team's decision and still rules.
export function chosenStrict(repo) {
    try {
        const config = loadConfig(repo.stateDir);
        return config.profile === 'strict' && config.source === 'local';
    } catch {
        return false;
    }
}

function lowersChosenStrict(repo, rawPolicy, committedObjectIds) {
    return Boolean(rawPolicy.policy_object_id) && rawPolicy.profile !== 'strict'
        && !committedObjectIds.includes(rawPolicy.policy_object_id)
        && chosenStrict(repo);
}

function isVersionedStrict(policy) {
    return Boolean(policy?.policy_object_id && policy.profile === 'strict' && (
        policy.source === 'commit-policy' || policy.source === 'staged-policy' || policy.source === 'worktree-policy'
    ));
}

function protectedPolicyFinding(rawPolicy, policy, entry, migration = {}) {
    const removed = !rawPolicy.policy_object_id;
    const reason = migration.local
        ? 'A project policy that is not strict cannot replace the strict profile this clone chose.'
        : removed
            ? 'A versioned strict project policy cannot be deleted or renamed away without a bound review acknowledgment.'
            : 'A versioned strict project policy cannot be downgraded without a bound review acknowledgment.';
    // Name the exact command, oids included: "use the reviewed migration
    // command" sent developers to the docs for a three-flag incantation they
    // could not guess. The staged form binds to the live
    // index; the transition form binds to the commit that carries the change.
    const remediation = migration.local
        ? [
            'Unstage .aimhooman.json to keep the strict profile.',
            'or, to adopt the team policy, set the profile yourself first: aimhooman init --profile <profile named in the policy>.',
        ]
        : ['Restore the strict policy, or unstage the change to keep the current baseline.'];
    // For a locally chosen strict the way out is the profile of the clone, which
    // only its user sets; there is no policy object to bind a review to.
    if (!migration.local && migration.oldObjectIds?.length && migration.transition) {
        const newOid = rawPolicy.policy_object_id ?? 'missing';
        // Every strict policy the commit replaces needs its own review.
        const reviews = (form, lead) => migration.oldObjectIds.map((oldObjectId, index) => (
            `${index ? 'and for the next policy it replaces' : lead}: aimhooman policy-review --head ${migration.head ?? 'HEAD'} ${form} --old ${oldObjectId} --new ${newOid} --reason "reviewed policy migration"`
        ));
        if (migration.transition === 'staged') {
            remediation.push(...reviews('--staged', 'or acknowledge the migration'));
        } else {
            if (migration.staged) remediation.push(...reviews('--staged', 'or acknowledge the migration'));
            remediation.push(...reviews(
                `--transition ${migration.transition}`,
                migration.staged ? 'or, to keep the commit in brackets above as it is' : 'or acknowledge the migration',
            ));
        }
    } else if (!migration.local) {
        remediation.push('or acknowledge the migration with a reviewed aimhooman policy-review invocation.');
    }
    return decorate({
        ruleId: 'generic.project-policy',
        ruleVersion: 1,
        matchedRuleIds: ['generic.project-policy'],
        matchedRules: [{
            ruleId: 'generic.project-policy',
            ruleVersion: 1,
            kind: 'path',
            category: 'policy-config',
            provider: 'aimhooman',
            confidence: 'high',
            decision: 'block',
            reason,
            remediation,
            source: 'builtin',
        }],
        provider: 'aimhooman',
        category: 'policy-config',
        kind: 'path',
        confidence: 'high',
        source: 'builtin',
        decision: 'block',
        path: '.aimhooman.json',
        reason,
        remediation,
    }, entry, policy);
}

function decorate(finding, entry, policy) {
    const commit = entry?.commit;
    const parents = entry?.parents;
    const objectId = entry?.objectId || entry?.oid;
    return {
        ...finding,
        ...(commit ? { commit } : {}),
        ...(parents?.length ? { parents } : {}),
        ...(objectId ? { objectId } : {}),
        ...(entry?.sourcePath ? { sourcePath: entry.sourcePath } : {}),
        ...(entry?.status ? { status: entry.status } : {}),
        scanProfile: policy.profile,
        policySource: policy.source,
        policyObjectId: policy.policy_object_id,
        ...(policy.enforced_policy_object_ids?.length ? {
            policyEnforcedObjectIds: policy.enforced_policy_object_ids,
        } : {}),
    };
}

function rangeReportPolicy(basePolicy, policies, usedStrictFloor, explicitProfile) {
    if (!policies.length) {
        if (!basePolicy) throw new Error('bootstrap range did not contain a commit');
        // An empty range yields no findings, so the exit code is unaffected, but
        // the reported profile should still honor an explicit --profile request.
        // Apply it only here, after the isVersionedStrict check on the raw base.
        const base = isVersionedStrict(basePolicy) ? applyStrictFloor(basePolicy, 'range-base-strict') : basePolicy;
        return explicitProfile ? applyExplicitProfile(base, explicitProfile) : base;
    }
    const strongest = policies.reduce((selected, policy) => (
        PROFILE_RANK[policy.profile] > PROFILE_RANK[selected.profile] ? policy : selected
    ));
    if (!usedStrictFloor) return { ...strongest, source: policies.length === 1 ? strongest.source : 'per-commit' };
    const enforced = [...new Set(
        policies.flatMap((policy) => policy.enforced_policy_object_ids || [])
    )].sort();
    return {
        ...strongest,
        profile: 'strict',
        source: 'parent-strict-floor',
        ...(enforced.length ? {
            policy_object_id: enforced[0],
            enforced_policy_object_ids: enforced,
        } : {}),
    };
}

// The canonical set of fatal skip reasons lives in scan-session.mjs
// (FATAL_SKIP_REASONS); the accumulator records which of them fired so callers
// can tell "only an oversized file went unscanned" apart from gaps that must
// stay fail-closed.
function createAccumulator(limits = {}) {
    const effectiveLimits = { ...DEFAULT_SCAN_LIMITS, ...limits };
    const findings = [];
    const findingKeys = new Map();
    const stats = {
        entries: 0,
        blob_files: 0,
        objects_read: 0,
        files_scanned: 0,
        bytes_scanned: 0,
        findings_total: 0,
        findings_returned: 0,
        skipped: {},
        skippedPaths: {},
    };
    let complete = true;
    const incompleteReasons = new Set();

    function flagIncomplete(reason) {
        complete = false;
        incompleteReasons.add(reason);
    }

    function add(values, total = values.length) {
        stats.findings_total += total;
        for (const finding of values) {
            const key = findingKey(finding);
            if (findingKeys.has(key)) {
                mergeFindingEvidence(findings[findingKeys.get(key)], finding);
                continue;
            }
            if (findings.length >= effectiveLimits.maxFindings) {
                flagIncomplete('finding-limit');
                increment(stats.skipped, 'finding-limit');
                continue;
            }
            findingKeys.set(key, findings.length);
            findings.push(finding);
        }
        stats.findings_returned = findings.length;
        if (total > values.length) flagIncomplete('finding-limit');
    }

    return {
        limits: effectiveLimits,
        findings,
        stats,
        add,
        addScan(scanned, policy) {
            const decorated = scanned.findings.map((finding) => decorate(finding, finding, policy));
            add(decorated, scanned.stats.findings_total);
            for (const key of ['entries', 'blob_files', 'objects_read', 'files_scanned', 'bytes_scanned']) {
                stats[key] += scanned.stats[key] || 0;
            }
            for (const [reason, count] of Object.entries(scanned.stats.skipped || {})) {
                stats.skipped[reason] = (stats.skipped[reason] || 0) + count;
            }
            for (const [reason, paths] of Object.entries(scanned.stats.skippedPaths || {})) {
                if (!stats.skippedPaths[reason]) stats.skippedPaths[reason] = [];
                for (const entry of paths) {
                    if (stats.skippedPaths[reason].length < 10) stats.skippedPaths[reason].push(entry);
                }
            }
            for (const reason of scanned.incompleteReasons || []) incompleteReasons.add(reason);
            if (!scanned.complete) complete = false;
        },
        addSkipped(skipped = {}) {
            for (const [reason, count] of Object.entries(skipped)) {
                stats.skipped[reason] = (stats.skipped[reason] || 0) + count;
                if (FATAL_SKIP_REASONS.has(reason)) flagIncomplete(reason);
            }
        },
        markIncomplete(reason = 'target-unverifiable') {
            flagIncomplete(reason);
        },
        remaining() {
            return Math.max(0, effectiveLimits.maxFindings - findings.length);
        },
        remainingBytes() {
            return Math.max(0, effectiveLimits.maxTotalBytes - stats.bytes_scanned);
        },
        isComplete() {
            return complete;
        },
        get incompleteReasons() {
            return [...incompleteReasons];
        },
    };
}

function result({ target, policy, accumulator, diagnostics, messageScanned, commit, range }) {
    return {
        target,
        profile: policy.profile,
        policy_source: policy.source,
        policy_object_id: policy.policy_object_id,
        ...(policy.enforced_policy_object_ids?.length ? {
            policy_enforced_object_ids: policy.enforced_policy_object_ids,
        } : {}),
        complete: accumulator.isComplete(),
        incomplete_reasons: accumulator.incompleteReasons,
        stats: accumulator.stats,
        findings: accumulator.findings,
        diagnostics,
        message_scanned: messageScanned,
        ...(commit ? { commit } : {}),
        ...(range ? { range } : {}),
    };
}

function findingKey(finding) {
    return [
        finding.commit || '', finding.path || '', finding.objectId || '', finding.line || '', finding.ruleId,
        finding.decision, finding.text || '',
    ].join('\0');
}

function mergeFindingEvidence(target, source) {
    const parents = [...new Set([...(target.parents || []), ...(source.parents || [])])].sort();
    if (parents.length) target.parents = parents;
    const statuses = [...new Set([
        ...(target.statuses || (target.status ? [target.status] : [])),
        ...(source.statuses || (source.status ? [source.status] : [])),
    ])].sort();
    if (statuses.length > 1) target.statuses = statuses;
    const sourcePaths = [...new Set([
        ...(target.sourcePaths || (target.sourcePath ? [target.sourcePath] : [])),
        ...(source.sourcePaths || (source.sourcePath ? [source.sourcePath] : [])),
    ])].sort();
    if (sourcePaths.length > 1) target.sourcePaths = sourcePaths;
}

function increment(record, key) {
    record[key] = (record[key] || 0) + 1;
}
