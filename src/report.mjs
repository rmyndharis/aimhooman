// Human-facing and JSON reporting for aimhooman findings.
import { ArgumentError } from './args.mjs';

// HUMAN_FINDING_CAP bounds the per-invocation stderr output. A scan that fires
// many findings of the same rule (a vendored OpenSSL corpus can produce 99) used
// to emit hundreds of near-identical lines with no truncation marker. The cap
// prints the first HUMAN_FINDING_CAP finding blocks, then a single summary line
// for the rest. The JSON report (aimhooman check --json) is not held to this cap.
const HUMAN_FINDING_CAP = 20;

export function human(findings, tone) {
    if (!findings.length) return '';
    let block = 0;
    let review = 0;
    for (const f of findings) {
        if (f.decision === 'block') block += 1;
        else if (f.decision === 'review') review += 1;
    }
    // The banner means "aimhooman stopped or reshaped your operation". A pure
    // advisory (review findings only, the commit proceeds untouched) prints
    // without it — otherwise the banner fires on allowed work and stops
    // meaning anything when a real block lands.
    let out = tone === 'professional' || block === 0 ? '\n' : '\nnot very hooman.\n\n';
    // Render findings in order up to the cap, then collapse the rest into one
    // summary line. Keeps the first findings fully visible (the actionable ones)
    // while bounding stderr for repeated-rule scans.
    const shown = findings.slice(0, HUMAN_FINDING_CAP);
    const hidden = findings.length - shown.length;
    const fixesPrinted = new Set();
    for (const f of shown) {
        const loc = f.path
            ? `${visible(f.path)}${f.line ? `:${f.line}` : ''}`
            : (f.line ? `commit message line ${f.line}` : '');
        const related = (f.matchedRuleIds || []).filter((id) => id !== f.ruleId);
        const identity = related.length ? `${f.ruleId} (+ ${related.join(', ')})` : f.ruleId;
        const commit = f.commit ? ` [commit ${String(f.commit).slice(0, 12)}]` : '';
        out += `${f.decision.toUpperCase().padEnd(6)} ${identity}${commit}\n       ${loc}\n       ${f.reason}\n`;
        if (f.text && f.text.trim()) {
            out += `       > ${isSensitive(f) ? '[redacted]' : visible(f.text.trim())}\n`;
        }
        // Render the whole remediation array, not just the first entry. Several
        // rules carry a second line (e.g. "or unstage if it is personal" on
        // generic.agent-instructions) that the previous single-index render
        // dropped silently. Print a rule's fix once: a repeated rule
        // (20 hits of the same path rule) used to reprint the identical fix
        // block for every finding.
        // A staged path names no commit, so advice that points at one in brackets has nothing to point at.
        const remedies = (f.remediation || []).filter((line) => f.commit || !line.includes('<commit>'));
        // The same rule can carry different advice (a policy change has two), so the
        // pointer stands only for advice that was printed.
        const advice = `${f.ruleId}\0${remedies.join('\0')}`;
        if (remedies.length && fixesPrinted.has(advice)) {
            out += `       fix: as above for ${f.ruleId}\n`;
        } else {
            if (remedies.length) fixesPrinted.add(advice);
            for (const remedy of remedies) {
                out += `       fix: ${remedy}\n`;
            }
        }
        out += '\n';
    }
    if (hidden > 0) {
        out += `… and ${hidden} more ${hidden === 1 ? 'finding' : 'findings'} (run 'aimhooman check --json' on the same target to list them)\n\n`;
    }
    const findingWord = findings.length === 1 ? 'finding' : 'findings';
    const blockWord = block === 1 ? 'block' : 'blocks';
    const reviewWord = review === 1 ? 'review' : 'reviews';
    out += `${findings.length} ${findingWord}: ${block} ${blockWord}, ${review} ${reviewWord}\n`;
    return out;
}

export function visible(value) {
    return String(value).replace(/[\u0000-\u001f\u007f-\u009f]/g, (character) => {
        if (character === '\n') return '\\n';
        if (character === '\r') return '\\r';
        if (character === '\t') return '\\t';
        return `\\x${character.charCodeAt(0).toString(16).padStart(2, '0')}`;
    });
}

export function jsonReport(findings, metadata = {}) {
    const safe = findings.map((finding) => (
        isSensitive(finding) && finding.text
            ? { ...finding, text: '[redacted]' }
            : finding
    ));
    return JSON.stringify({ schema_version: 1, ...metadata, findings: safe }, null, 2);
}

// Built-in secret scanning is gone, but a local rule pack can still declare
// category "secret"; findings from such a rule keep their matched text out of
// every report, the same courtesy the built-in rules got.
function isSensitive(finding) {
    return finding?.category === 'secret'
        || finding?.matchedRules?.some((match) => match.category === 'secret') === true;
}

// Exit codes: 0 clean, 10 blocked, 11 review required, 31 incomplete scan.
// An incomplete scan stops the operation only where no later guard can vouch
// for the skipped content: on the strict profile, or when the caller is the
// final ref boundary (failClosedIncomplete). Frictionless profiles warn and
// continue — the reference-transaction guard still scans introduced commits
// with failClosedIncomplete set, so the skipped content is checked before any
// ref moves. One exception at that final boundary: a scan whose only gap is
// 'size-limit' (a file over maxFileBytes went unscanned for content rules —
// path rules still ran) warns and continues on frictionless profiles. Blocking
// the whole commit there cost developers a legit large file for a marker risk
// that clean/compliance treat as advisory anyway. Strict stays fail-closed on
// any gap, size-limit included.
export function exitCode(findings, profile, complete = true, {
    failClosedIncomplete = false,
    incompleteReasons = [],
    advisoryReviews = false,
    advisoryCategories = null,
} = {}) {
    const delegated = advisoryCategories ? new Set(advisoryCategories) : null;
    const hasDelegated = Boolean(delegated && delegated.size > 0);
    let block = false;
    let review = false;
    const blockingReviews = [];
    for (const f of findings) {
        if (hasDelegated && Array.isArray(f?.matchedRules) && f.matchedRules.length) {
            const active = f.matchedRules.filter(
                (m) => m?.decision !== 'allow' && !(m?.category && delegated.has(m.category)),
            );
            if (!active.length) continue;
            const decisions = active.map((m) => m?.decision ?? f.decision);
            if (decisions.includes('block')) block = true;
            else if (decisions.includes('review')) {
                review = true;
                blockingReviews.push(f);
            }
            continue;
        }
        if (hasDelegated && f?.category && delegated.has(f.category)) continue;
        if (f.decision === 'block') block = true;
        else if (f.decision === 'review') {
            review = true;
            blockingReviews.push(f);
        }
    }
    if (block) return 10;
    if (!complete && (profile === 'strict' || failClosedIncomplete)) {
        const sizeLimitOnly = incompleteReasons.length > 0
            && incompleteReasons.every((reason) => reason === 'size-limit');
        if (profile === 'strict' || !sizeLimitOnly) return 31;
    }
    // `check` reports a review off clean as 11. The commit hooks pass
    // advisoryReviews: there a review stops only on strict, as pre-commit does.
    const stops = (scanProfile) => (advisoryReviews ? scanProfile === 'strict' : scanProfile !== 'clean');
    if (review && blockingReviews.some((finding) => stops(finding.scanProfile || profile))) return 11;
    return 0;
}

// tone selects the human() voice: playful for a developer terminal,
// professional under CI or by request.
export function tone() {
    return process.env.AIMHOOMAN_TONE === 'professional' || process.env.CI ? 'professional' : 'playful';
}

export function emitDiagnostics(diagnostics = []) {
    const seen = new Set();
    for (const diagnostic of diagnostics) {
        const message = diagnostic.message || String(diagnostic);
        if (seen.has(message)) continue;
        seen.add(message);
        process.stderr.write(`aimhooman: warning: ${message}\n`);
    }
}

// expectedErrorCode maps a thrown error to the CLI exit-code contract: 20 for
// usage/configuration mistakes the caller can correct, 30 for everything else.
export function expectedErrorCode(error) {
    if (error instanceof ArgumentError) return 20;
    if (/^(?:ProjectPolicy|LocalConfig|LocalOverrides|PolicyProfile|PolicyTarget|PolicyRules|RulePack)/.test(error?.name || '')) {
        return 20;
    }
    if (error?.name === 'GitRevisionError') return 20;
    return 30;
}

export function incompleteMessage(scan, { blocking = true } = {}) {
    const reasons = scan.stats?.skipped || {};
    // Each count is how many items were skipped, not the limit that fired:
    // "(size-limit=1)" read as a one-byte budget. Name the noun so the number
    // cannot be mistaken for the budget it tripped.
    const skipped = Object.entries(reasons)
        .map(([reason, count]) => `${reason}=${count} ${skipCountNoun(reason, count)}`)
        .join(', ');
    // Every other reason is a size or budget the caller can shrink. A pack that
    // will not compile is not, and the warning above already names the file and
    // the error, so point at that instead of misdirecting to the limits. When a
    // byte budget is what stopped the scan, name the budget: the caller whose own
    // tree outgrew it needs to raise one, and "reduce the limits" sends them the
    // wrong way down a road they cannot leave. A blocking stop says "and retry";
    // a warning names what to change so the next run covers what this one
    // skipped — this run is already through.
    const tail = blocking ? 'and retry' : 'so the next scan covers it';
    const budgeted = reasons['size-limit'] || reasons['total-byte-limit'];
    const hint = reasons['local-pack-error']
        ? `fix the reported rule pack ${tail}`
        : budgeted
            ? `reduce the target, or raise AIMHOOMAN_MAX_FILE_BYTES / AIMHOOMAN_MAX_TOTAL_BYTES, ${tail}`
            : `reduce the target or limits ${tail}`;
    let message = `aimhooman: ${blocking ? '' : 'warning: '}scan incomplete${skipped ? ` (skipped: ${skipped})` : ''}; ${hint}\n`;
    const skippedPaths = scan.stats?.skippedPaths || {};
    const pathLines = [];
    for (const [reason, entries] of Object.entries(skippedPaths)) {
        for (const entry of entries.slice(0, 5)) {
            const sizeStr = formatBytes(entry.size);
            pathLines.push(`  skipped: ${visible(entry.path)} (${reason}, ${sizeStr})\n`);
        }
        if (entries.length > 5) pathLines.push(`  ... and ${entries.length - 5} more\n`);
    }
    return message + pathLines.join('');
}

// Most skip reasons tally files; the three below tally something else, so the
// noun travels with the reason instead of reading "local-pack-error=1 file".
function skipCountNoun(reason, count) {
    const noun = {
        'finding-limit': 'finding',
        'local-input-limit': 'input',
        'local-pack-error': 'pack',
    }[reason] || 'file';
    return `${noun}${count === 1 ? '' : 's'}`;
}

function formatBytes(bytes) {
    if (bytes == null || bytes < 0) return '?';
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}
