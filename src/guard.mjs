// The Git-boundary guard engine shared by the hook-facing commands
// (precommit, commitmsg, refcheck, pushcheck). These pieces decide, repair,
// and deduplicate; argument parsing, stderr summaries, and exit-code plumbing
// stay with the CLI surface in bin/aimhooman.mjs, so this logic can be
// exercised without spawning it.
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { atomicWrite, withLock } from './atomic-write.mjs';
import { gitEnvironment, childLimit } from './git-environment.mjs';
import {
    GitRevisionError,
    introducedCommits,
    stagedPaths,
    stagedRenameSources,
    stagedTreeSha,
    committerAddresses,
    fetchEvidence,
    fetchHeld,
    fetchedCommit,
    localCommitters,
    onLocalBranch,
    symbolicHead,
    unbornHead,
    unstagePaths,
} from './gitx.mjs';
import { installedHooks } from './githooks.mjs';
import { commitParents, resolveCommit } from './history-scan.mjs';
import { chosenStrict, scanGitTarget } from './scan-target.mjs';
import {
    emitDiagnostics,
    exitCode,
    expectedErrorCode,
    human,
    incompleteMessage,
    tone,
} from './report.mjs';

export const REQUIRED_GIT_HOOKS = ['pre-commit', 'pre-merge-commit', 'commit-msg', 'reference-transaction', 'pre-push'];

export function dispatchHooksChanged(repo, profile) {
    if (!process.env.AIMHOOMAN_ACTIVE_HOOK) return false;
    const finalBoundary = process.env.AIMHOOMAN_ACTIVE_HOOK === 'reference-transaction';
    const activeHooks = installedHooks(repo);
    const missingHooks = REQUIRED_GIT_HOOKS.filter((name) => !activeHooks.includes(name));
    if (!missingHooks.length) return false;
    // A predecessor can remove a later dispatcher before it has a chance to
    // run. Every profile must stop at the first hook that notices; otherwise a
    // clean/compliance pre-commit predecessor could delete the final ref guard
    // and leave no downstream boundary at all.
    const boundary = finalBoundary ? 'final' : profile === 'strict' ? 'strict' : 'required';
    process.stderr.write(
        `aimhooman: ${boundary} Git guards changed while ${process.env.AIMHOOMAN_ACTIVE_HOOK} was running; ` +
        `${missingHooks.join(', ')} ${missingHooks.length === 1 ? 'is' : 'are'} unavailable. ` +
        "The commit was stopped; run 'aimhooman init' and retry.\n"
    );
    return true;
}

// The rule of the finding a policy change raises: it is acknowledged, not allowed or repaired.
const POLICY_RULE = 'generic.project-policy';

// One oversized file trips the same non-blocking "scan incomplete" warning in
// up to three hooks of a single commit (pre-commit, commit-msg, the final ref
// guard) and again in pre-push. Print it once per tree and gap: the first
// guard to warn records the tree plus the skip signature, later guards stay
// silent for the identical gap. State failures degrade to printing — a
// duplicate warning is noise, a swallowed one is a miss.
const INCOMPLETE_NOTICE_VERSION = 1;
export function warnIncompleteOnce(repo, treeSha, scan) {
    const signature = createHash('sha256')
        .update(JSON.stringify([scan.stats?.skipped || {}, scan.stats?.skippedPaths || {}]))
        .digest('hex');
    if (treeSha) {
        try {
            const statePath = join(repo.stateDir, 'incomplete-notice.json');
            let previous = null;
            try { previous = JSON.parse(readFileSync(statePath, 'utf8')); } catch { /* first run or corrupt state */ }
            if (previous?.version === INCOMPLETE_NOTICE_VERSION
                && previous.tree === treeSha
                && previous.signature === signature) return;
            mkdirSync(repo.stateDir, { recursive: true });
            writeFileSync(statePath, JSON.stringify({ version: INCOMPLETE_NOTICE_VERSION, tree: treeSha, signature }));
        } catch { /* fall through to printing */ }
    }
    process.stderr.write(incompleteMessage(scan, { blocking: false }));
}

// pre-commit/commit-msg marker dedup. pre-commit writes a marker after a
// clean, complete scan of the staged tree; commit-msg reads it and skips its
// duplicate ~170ms tree scan when the staged tree sha, profile, and
// completeness all match. The marker lives in stateDir (gitignored plumbing).
// It is self-invalidating: any index mutation between the two hooks changes the
// tree sha, so a stale marker never matches. A missing/corrupt/mismatched
// marker makes commit-msg fall back to the full scan, so this is purely an
// optimization and never weakens the guard.
const PRECOMMIT_CLEAN_VERSION = 1;
function precommitCleanPath(repo) {
    return join(repo.stateDir, 'precommit-clean.json');
}
function precommitHeadState(repo) {
    try {
        return resolveCommit(repo, 'HEAD');
    } catch (error) {
        if (error instanceof GitRevisionError && unbornHead(repo)) return 'unborn';
        throw error;
    }
}
function precommitCleanDigest(repo) {
    try {
        const head = precommitHeadState(repo);
        const hash = createHash('sha256');
        const feed = (tag, bytes) => {
            hash.update(`${tag}:${bytes.length}:`);
            hash.update(bytes);
            hash.update('\0');
        };
        feed('head', Buffer.from(head, 'utf8'));

        const mergeHeadPath = join(repo.gitDir, 'MERGE_HEAD');
        try {
            feed('merge-head', readFileSync(mergeHeadPath));
        } catch (error) {
            if (error?.code !== 'ENOENT') return null;
            feed('merge-head-absent', Buffer.alloc(0));
        }

        const overridesPath = join(repo.stateDir, 'overrides.json');
        try {
            feed('overrides', readFileSync(overridesPath));
        } catch (error) {
            if (error?.code !== 'ENOENT') return null;
            feed('overrides-absent', Buffer.alloc(0));
        }

        const rulesDir = join(repo.stateDir, 'rules');
        let ruleFiles = [];
        try {
            ruleFiles = readdirSync(rulesDir).filter((name) => name.endsWith('.json')).sort();
        } catch (error) {
            if (error?.code !== 'ENOENT') return null;
        }
        for (const name of ruleFiles) {
            feed(`rule:${name}`, readFileSync(join(rulesDir, name)));
        }
        return hash.digest('hex');
    } catch {
        return null;
    }
}
export function recordPrecommitClean(repo, profile) {
    let treeSha;
    try {
        treeSha = stagedTreeSha(repo);
    } catch {
        return; // cannot compute the sha → do not record; commit-msg will scan
    }
    const digest = precommitCleanDigest(repo);
    if (!digest) return;
    try {
        mkdirSync(repo.stateDir, { recursive: true });
        writeFileSync(precommitCleanPath(repo), JSON.stringify({
            version: PRECOMMIT_CLEAN_VERSION,
            tree: treeSha,
            profile,
            digest,
            complete: true,
        }));
    } catch {
        // best effort; a missing marker just means commit-msg scans normally
    }
}
export function precommitCleanMatches(repo, treeSha, profile) {
    let marker;
    try {
        marker = JSON.parse(readFileSync(precommitCleanPath(repo), 'utf8'));
    } catch {
        return false; // missing/corrupt → fall back to full scan
    }
    if (marker?.version !== PRECOMMIT_CLEAN_VERSION
        || marker.complete !== true
        || marker.tree !== treeSha
        || marker.profile !== profile
        || typeof marker.digest !== 'string') {
        return false;
    }
    const digest = precommitCleanDigest(repo);
    return Boolean(digest) && marker.digest === digest;
}

// The tree whose reviews a hook has printed. The final guard prints a review
// only where no hook did (--no-verify, a cherry-pick). Separate from the clean
// marker, which stays unwritten for a repaired or incomplete scan that still
// printed its reviews. It speaks for one commit: the next one with this tree,
// an --amend --no-verify with a new message, ran no hook.
function reviewsShownPath(repo) {
    return join(repo.stateDir, 'reviews-shown.json');
}
export function recordReviewsShown(repo, tree = null) {
    try {
        mkdirSync(repo.stateDir, { recursive: true });
        writeFileSync(reviewsShownPath(repo), JSON.stringify({ tree: tree ?? stagedTreeSha(repo) }));
    } catch {
        // best effort; the final guard then names the review once more
    }
}
function reviewsShown(repo, tree) {
    try {
        const parsed = JSON.parse(readFileSync(reviewsShownPath(repo), 'utf8'));
        if (typeof tree !== 'string' || parsed?.tree !== tree) return false;
        rmSync(reviewsShownPath(repo), { force: true });
        return true;
    } catch {
        return false;
    }
}

// The commits the final guard refused. Nothing else tells one apart once it has
// a ref or the identity has changed. It stays a commit made here, so only its
// bytes decide: one refused for a gap in the scan can still pass later.
const MAX_REFUSED_COMMITS = 1000;
function readRefusedCommitsList(repo) {
    try {
        return readFileSync(join(repo.stateDir, 'refused-commits'), 'utf8').split(/\r?\n/).filter(Boolean);
    } catch {
        return [];
    }
}
function refusedCommits(repo) {
    return new Set(readRefusedCommitsList(repo));
}
function recordRefusedCommit(repo, revision) {
    try {
        mkdirSync(repo.stateDir, { recursive: true });
        withLock(join(repo.stateDir, 'refused-commits.lock'), () => {
            const existing = readRefusedCommitsList(repo);
            if (existing.length > 0
                && existing[existing.length - 1] === revision
                && existing.length <= MAX_REFUSED_COMMITS
                && new Set(existing).size === existing.length) {
                return;
            }
            const unique = [];
            const seen = new Set();
            for (let index = existing.length - 1; index >= 0; index -= 1) {
                const item = existing[index];
                if (item === revision || seen.has(item)) continue;
                seen.add(item);
                unique.push(item);
            }
            unique.reverse();
            unique.push(revision);
            const capped = unique.length > MAX_REFUSED_COMMITS
                ? unique.slice(unique.length - MAX_REFUSED_COMMITS)
                : unique;
            atomicWrite(join(repo.stateDir, 'refused-commits'), `${capped.join('\n')}\n`);
        });
    } catch {
        // best effort; the committer check in authoredHere still applies
    }
}

// repairStagedBlocks unstages every blocked path plus the rename sources that
// would re-materialize one, retries under load, and reports whether the repair
// emptied the index. Throws when the unstage itself fails; the caller decides
// what that means for the commit.
export function repairStagedBlocks(repo, blocks, paths) {
    const unstageTargets = new Set(paths);
    for (const finding of blocks) {
        if (finding.status === 'R' && finding.sourcePath && unstageTargets.has(finding.path)) {
            unstageTargets.add(finding.sourcePath);
        }
    }
    for (const source of stagedRenameSources(repo, paths)) unstageTargets.add(source);
    // Whether the repair empties the index is derived from the staged paths
    // captured before repair, not from a second git read after
    // `git restore --staged`. That post-repair read followed an index write
    // and could transiently report the wrong state under heavy CI load,
    // flaking the repair tests. unstagePaths is atomic (it throws on
    // failure), so when every staged path is a repair target the index
    // matches HEAD afterward. The capture is best-effort and runs before the
    // repair: if this read fails the unstage still runs and the commit is
    // left to proceed rather than blocked on a state we could not read.
    let stagedBefore;
    try {
        stagedBefore = stagedPaths(repo);
    } catch {
        stagedBefore = null;
    }
    unstagePaths(repo, [...unstageTargets]);
    // Under heavy CI load a `git restore --staged` or the rename-source
    // detection above can transiently leave a target staged, which flakes
    // the repair tests and would let an artifact ride through. Re-detect
    // rename sources and re-unstage any still-staged target until every
    // target is gone or the budget is reached.
    for (let attempt = 0; attempt < 4; attempt += 1) {
        let stillStaged;
        try {
            for (const source of stagedRenameSources(repo, paths)) unstageTargets.add(source);
            stillStaged = new Set(stagedPaths(repo));
        } catch {
            break;
        }
        const pending = [...unstageTargets].filter((path) => stillStaged.has(path));
        if (!pending.length) break;
        unstagePaths(repo, pending);
    }
    // collateral is what the repair took beyond the blocked paths themselves:
    // staged deletions kept as possible rename sources. The caller has to name
    // them, or the developer commits a message describing a removal the commit
    // no longer carries.
    const blocked = new Set(paths);
    return {
        emptied: stagedBefore !== null && stagedBefore.every((path) => unstageTargets.has(path)),
        collateral: [...unstageTargets].filter((path) => !blocked.has(path)),
    };
}

// The heads a review of the staged change can name for the commit that becomes the
// tip: the tip it is made on top of, or, for an amend, the tip it replaces and the
// parent the two rest on. A root rests on nothing, and the review of the first commit
// of a branch names the all-zero ID Git gives the hooks for it.
function stagedHeads(repo, update, revision) {
    const { parents } = commitParents(repo, revision);
    if (/^0+$/.test(update.oldObjectId)) {
        const unborn = !parents.length && update.ref === symbolicHead(repo) ? unbornHead(repo) : null;
        return unborn ? [unborn] : [];
    }
    if (parents.includes(update.oldObjectId)) return [update.oldObjectId];
    try {
        const replaced = commitParents(repo, update.oldObjectId).parents;
        return replaced.length === parents.length && replaced.every((parent) => parents.includes(parent))
            ? [update.oldObjectId, ...(parents.length ? parents : ['0'.repeat(update.oldObjectId.length)])]
            : [];
    } catch {
        return [];
    }
}

// resolveIntroduced maps each proposed update to the commits it introduces,
// with the review contexts and local-authorship flags the scan needs. Shared
// by refcheck (local ref updates) and pushcheck (about-to-be-pushed refs).
// includeStagedContexts carries a staged review into the direct tip's scan;
// pushcheck leaves it off because a pushed commit is judged as an object, not
// against the live index it may never have passed through.
export function resolveIntroduced(repo, updates, {
    includeStagedContexts = true,
    firstBranchFromRemotes = false,
    fetchedTips = [],
    authorship = true,
} = {}) {
    const contextsByCommit = new Map();
    // A commit's message belongs to whoever wrote it. Attribution and marker
    // rules police the text a local developer can edit, so they are scoped
    // to commits authored here (see authoredHere for how each is told). A
    // new branch pulled in by `gh pr checkout` or `git fetch`, a merge of
    // fetched history, imports other people's commit text the developer cannot
    // change, and scanning it only blocks the review. authorship off skips the
    // lookups for a caller that reads every message. 'received' is for a push,
    // which sends everything it introduces: a commit is the developer's unless
    // someone else made it and a fetch holds it.
    const authored = new Set();
    const received = new Set();
    const refused = refusedCommits(repo);
    let currentHead;
    const knownTips = ({ oldObjectId }) => {
        if (currentHead === undefined) {
            try { currentHead = resolveCommit(repo, 'HEAD'); } catch { currentHead = null; }
        }
        return [/^0+$/.test(oldObjectId) ? null : oldObjectId, currentHead].filter(Boolean);
    };
    for (const update of updates) {
        const introduced = introducedCommits(repo, [update], { firstBranchFromRemotes });
        if (authorship) {
            const told = provenance(repo, update, introduced, fetchedTips);
            if (authorship === 'received') {
                for (const revision of introduced) if (!told.received.has(revision)) authored.add(revision);
            } else {
                for (const revision of told.authored) authored.add(revision);
            }
            for (const revision of told.received) received.add(revision);
        }
        for (const revision of introduced) {
            // A commit this clone refused keeps its place whoever committed it.
            if (refused.has(revision)) {
                authored.add(revision);
                received.delete(revision);
            }
            const contexts = contextsByCommit.get(revision) || [];
            // The new tip of a merge or a rebase is written again each time it is tried,
            // so nobody can name it ahead of the update. The tip the ref held and the
            // HEAD the developer sees stay where they are, and a review may name them.
            for (const head of new Set([update.newObjectId, ...knownTips(update)])) {
                contexts.push({ head, storedTransition: revision, scanTransition: revision });
            }
            // A staged review is bound to the exact old tip. It can be
            // carried into the final full-snapshot scan only for the direct
            // proposed tip whose parent is that old tip, never for an
            // intermediate commit or a newly created branch ancestry. An
            // amend builds on the parents of the tip it replaces: a review of
            // the staged change names that tip, or the parent both rest on.
            // The first commit of a branch has no ancestry at all.
            if (includeStagedContexts && revision === update.newObjectId) {
                for (const head of stagedHeads(repo, update, revision)) {
                    contexts.push({ head, storedTransition: 'staged', scanTransition: revision });
                }
            }
            contextsByCommit.set(revision, contexts);
        }
    }
    return [...contextsByCommit].map(([revision, reviewContexts]) => [
        revision,
        reviewContexts,
        authored.has(revision),
        received.has(revision),
    ]);
}

// authoredHere lists the commits an update introduces that were written in this
// clone, whatever the shape of the update: one commit, several made in a row by
// plumbing or with the hooks off, a merge, a root, a branch started at a commit,
// a forced move. One new commit on top of a non-zero old tip (a plain commit, an
// --amend) is, unless someone else committed it and a fetch holds it: a commit
// the final guard refused can be given a local branch or a remote-tracking ref,
// but it keeps the committer it was made with. Any other commit is when this
// identity committed it and no fetch holds it. Fetched history can outlive
// FETCH_HEAD and need not have a remote-tracking ref, so someone else's is
// enough there. A commit whose committer cannot be read counts as made here, and
// without an identity here nothing is told apart by committer, so a fetch decides.
export function authoredHere(repo, update, introduced, fetchedTips) {
    return provenance(repo, update, introduced, fetchedTips).authored;
}

// receivedHere names the commits an update introduces that came in from elsewhere:
// someone else committed them and a fetch holds them. Narrower than "not written
// here": a commit whose committer does not match this clone is still the
// developer's to answer for unless a remote already has it, and a commit this
// identity made, held by a fetch from another machine of its own, is still its
// developer's to answer for. Without an identity here nothing is told apart by
// committer, so a fetch decides.
export function receivedHere(repo, update, introduced, fetchedTips) {
    return provenance(repo, update, introduced, fetchedTips).received;
}

// One look at who committed what an update introduces and what a fetch holds,
// for the two questions above: a pull can bring in hundreds of commits, and each
// question would run the same git calls.
function provenance(repo, { oldObjectId }, introduced, fetchedTips) {
    if (!introduced.length) return { authored: [], received: new Set() };
    const local = localCommitters(repo);
    const addresses = local.size ? committerAddresses(repo, introduced) : new Map();
    const elsewhere = (revision) => addresses.has(revision) && !local.has(addresses.get(revision));
    const old = /^0+$/.test(oldObjectId) ? null : oldObjectId;
    // A commit this identity made on top of the old tip needs no word from the fetch: it
    // is the developer's either way, so an ordinary commit costs no look at the refs.
    const single = old && introduced.length === 1;
    const asked = single ? introduced.filter((revision) => !local.size || elsewhere(revision)) : introduced;
    const held = asked.length ? fetchHeld(repo, asked, fetchedTips, old) : new Set();
    const received = new Set(introduced.filter((revision) => (!local.size || elsewhere(revision)) && held.has(revision)));
    if (single) return { authored: received.size ? [] : introduced, received };
    return { authored: introduced.filter((revision) => !elsewhere(revision) && !held.has(revision)), received };
}

// Whether a review can acknowledge a finding: a policy change, or a rule whose advice has a line
// for one bound to a commit. Such a path is never let through with a bare allow, which would
// exempt it from every later commit too.
export const acknowledgedByReview = (finding) => finding.ruleId === POLICY_RULE
    || (finding.remediation || []).some((line) => line.includes('<commit>'));

// What a finding's advice can honestly say for one commit. A review of the staged
// path needs the change in the index, which the guard binds only for a commit made
// here on top of the tip HEAD names (or the first one of a branch); a commit someone
// else made, or one that already exists, is acknowledged by naming it. Where HEAD
// names no tip yet, that review names the tip the update leads to. Advice with no
// such line is left as the rule wrote it for a commit made here, and dropped for one
// made elsewhere, except a policy change, which keeps the review that acknowledges it.
function adviceFor(repo, revision, contexts, authoredLocally) {
    const known = Array.isArray(contexts) ? contexts : [];
    let head = null;
    try { head = resolveCommit(repo, 'HEAD'); } catch { /* HEAD names no commit yet */ }
    const stored = (context) => context?.storedTransition ?? context?.transition;
    const here = head ?? unbornHead(repo);
    const staged = authoredLocally && known.some((context) => stored(context) === 'staged' && context.head === here);
    const tip = head ? null : known.find((context) => stored(context) === revision)?.head;
    const named = (line) => line.includes('<commit>');
    return (finding) => {
        const lines = finding.remediation || [];
        if (!lines.some(named)) {
            return authoredLocally || finding.ruleId === POLICY_RULE ? finding : { ...finding, remediation: [] };
        }
        const kept = staged ? lines : lines.filter(named);
        return {
            ...finding,
            remediation: tip ? kept.map((line) => (named(line) ? line.replaceAll('--head HEAD', `--head ${tip}`) : line)) : kept,
        };
    };
}

// scanProposedCommits scans each introduced commit and returns the first
// non-zero verdict. rejectNote(revision) supplies the caller-specific veto
// line(s) printed after the findings; callers without a note pass null. The
// scan budget comes from the caller: it is CLI environment input, parsed and
// validated at the surface. afterPrecommit marks the final guard of a commit,
// whose tree pre-commit may already have reported, and fetchedTips what it
// knows came in by a fetch; printReviews off keeps advisory reviews quiet where
// they were shown when the commit was made. receivedAdvisory is for the guard on
// a ref update: off strict, what a commit made elsewhere carries is named and the
// update goes on, since nothing here can change that commit. pushing is for the
// guard on a push, which hands what it names to others: strict reads every message
// of it, where the guard on a ref update leaves out those of history it received.
// receivedNote off keeps that note quiet where the update repeats what an earlier one
// of the same operation already named.
export function scanProposedCommits(repo, commits, {
    rejectNote,
    limits = {},
    afterPrecommit = false,
    printReviews = true,
    fetchedTips = [],
    receivedAdvisory = false,
    receivedNote = true,
    pushing = false,
}) {
    const reviews = [];
    const received = [];
    // A clone that chose strict for itself is not told otherwise by the policy a commit
    // from elsewhere carries: that commit is judged by its own, and what it brings in
    // still stops here.
    const strictHere = receivedAdvisory && chosenStrict(repo);
    let evidence;
    const remoteRefs = () => (evidence ??= fetchEvidence(repo));
    // The first refusal. Commits that came in from elsewhere and that only a review can
    // acknowledge are read on after it, so that an update over several of them is refused
    // once, naming each, instead of once per commit.
    let refused = null;
    const conclude = () => {
        if (rejectNote) process.stderr.write(rejectNote(refused.revision));
        return refused.code;
    };
    // A commit tuple names whether the developer wrote it and whether it came in from
    // elsewhere; a caller that says only the first takes every other commit as received.
    for (const [revision, reviewContexts, authoredLocally, receivedFlag = !authoredLocally] of commits) {
        let scan;
        try {
            scan = scanGitTarget(repo, {
                kind: 'commit',
                revision,
                reviewContexts,
                policyMigrationContexts: reviewContexts,
                madeHere: authoredLocally,
                limits,
                messageScope: authoredLocally ? 'commit' : pushing ? 'changes-unless-strict' : 'changes-only',
                // A policy file that a commit made here adds cannot lower a strict
                // profile this clone chose. What a fetch brought in was not made
                // here, whoever committed it: a pull of the user's own commits from
                // another machine is history, and it still rules.
                localStrictFloor: () => Boolean(afterPrecommit && authoredLocally)
                    && !fetchedCommit(repo, revision, fetchedTips, remoteRefs()),
                // This guard runs over history the developer is receiving, not
                // writing. A policy it cannot parse must not wedge every pull,
                // merge and reset with no way forward.
                tolerateUnreadablePolicy: true,
            });
        }
        catch (error) {
            console.error(`aimhooman: cannot scan proposed commit ${revision}: ${error.message}`);
            return refused ? conclude() : expectedErrorCode(error);
        }
        emitDiagnostics(scan.diagnostics);
        // A veto leaves the work tree and index half written for a commit nobody here
        // can reword or revert, so off strict the blocks of a commit someone else made
        // and a fetch holds are named once the update is through.
        const blocked = receivedAdvisory && receivedFlag && !authoredLocally && scan.profile !== 'strict' && !strictHere
            ? scan.findings.filter((finding) => finding.decision === 'block')
            : [];
        const named = blocked.length && fetchedCommit(repo, revision, fetchedTips, remoteRefs()) ? blocked : [];
        const stopping = named.length ? scan.findings.filter((finding) => !named.includes(finding)) : scan.findings;
        // The reference transaction is the final boundary --no-verify cannot
        // skip, so an incomplete scan vetoes the update on every profile, even
        // though earlier guards let frictionless profiles through with a
        // warning. The single carve-out (a size-limit-only gap, see exitCode)
        // warns here instead of vetoing.
        const code = exitCode(stopping, scan.profile, scan.complete, {
            failClosedIncomplete: true,
            incompleteReasons: scan.incomplete_reasons,
            advisoryReviews: true,
        });
        if (code !== 0) {
            // A commit a fetch holds was made elsewhere; ledgering it would close every other
            // route to it, and it can only be reworded where it was made.
            const fetched = afterPrecommit && authoredLocally && fetchedCommit(repo, revision, fetchedTips, remoteRefs());
            if (afterPrecommit && authoredLocally && !fetched) recordRefusedCommit(repo, revision);
            // The repair advice assumes a staged path, and a commit made elsewhere has none
            // here; a policy change keeps the review that acknowledges it.
            const advise = adviceFor(repo, revision, reviewContexts, authoredLocally);
            process.stderr.write(human(stopping.map(advise), tone()));
            if (!scan.complete) process.stderr.write(incompleteMessage(scan));
            if (fetched) {
                process.stderr.write(
                    'aimhooman: this commit came in with a fetch; its message has to be reworded where it was made\n',
                );
            }
            const blocks = authoredLocally
                ? []
                : stopping.filter((finding) => finding.decision === 'block' && finding.ruleId !== POLICY_RULE);
            if (blocks.length) {
                const open = blocks.filter((finding) => !acknowledgedByReview(finding));
                const way = !open.length
                    ? 'the review above acknowledges it here'
                    : open.length === blocks.length
                        ? "'aimhooman allow <path>' lets a path through here"
                        : "the review above acknowledges the paths it covers, and 'aimhooman allow <path>' lets another path through here";
                process.stderr.write(`aimhooman: this commit was made elsewhere and can only be changed there; ${way}\n`);
            }
            refused ??= { code, revision };
            const reviewable = !authoredLocally && scan.complete
                && stopping.every((finding) => finding.decision !== 'block' || acknowledgedByReview(finding));
            if (!reviewable) break;
            continue;
        }
        received.push(...named);
        // What is left is advisory reviews, and they are still named. pre-commit
        // prints them, but a commit made with --no-verify or by cherry-pick never
        // ran it. Commits brought in from elsewhere are not the developer's to
        // review, and a tree pre-commit passed was reported there already.
        if (printReviews && authoredLocally && scan.findings.length
            && !(afterPrecommit && (reviewsShown(repo, commitTree(repo, revision))
                || onLocalBranch(repo, revision)
                || fetchedCommit(repo, revision, fetchedTips, remoteRefs())))) {
            reviews.push(...scan.findings);
        }
        if (!scan.complete) {
            // The commit's tree is the staged tree pre-commit already warned
            // about, so this is usually the duplicate the once-guard swallows.
            warnIncompleteOnce(repo, commitTree(repo, revision), scan);
        }
    }
    if (refused) return conclude();
    if (reviews.length) process.stderr.write(human(reviews, tone()));
    if (received.length && receivedNote) process.stderr.write(receivedNotice(received));
    return 0;
}

// receivedNotice names what history that came in from elsewhere carries. Shown as
// reviews and without repair advice: the update went through, and the commits can
// only be changed where they were made.
function receivedNotice(findings) {
    return 'aimhooman: note: history that came in from elsewhere carries paths kept out of commits made here; it was not stopped\n'
        + human(findings.map((finding) => ({ ...finding, decision: 'review', remediation: [] })), tone())
        + "aimhooman: note: 'aimhooman allow <path>' stops this note for a path\n";
}

// commitTree reads a commit's tree for the notice dedup above, or null when
// Git cannot say; the notice then prints. It runs only on those rare paths.
function commitTree(repo, revision) {
    try {
        return execFileSync('git', ['rev-parse', `${revision}^{tree}`], {
            cwd: repo.root,
            env: gitEnvironment(),
            encoding: 'utf8',
            stdio: ['ignore', 'pipe', 'ignore'],
            ...childLimit(),
        }).trim();
    } catch {
        return null;
    }
}
