import { execFileSync } from 'node:child_process';
import { gitBuf } from './gitx.mjs';
import { gitEnvironment, childLimit } from './git-environment.mjs';

export const DEFAULT_SCAN_LIMITS = Object.freeze({
    maxFileBytes: 2 << 20,
    maxTotalBytes: 64 << 20,
    maxFindings: 1000,
});

// Skip reasons that mean a rule never ran on its input, so the scan cannot
// claim full coverage. What that costs is the caller's call: strict stops on
// any of them; the final ref guard stops on all but 'size-limit' (see
// exitCode in report.mjs). 'local-pack-error' never originates here — it is
// tallied by scan-target — but it belongs to the same contract.
export const FATAL_SKIP_REASONS = new Set([
    'metadata-unavailable', 'size-limit', 'total-byte-limit',
    'missing-object', 'unexpected-object', 'finding-limit',
    'local-input-limit', 'local-pack-error',
]);

const PROBE_CAP = 16 * 1024 * 1024;
const PROBE_BYTES = 8000;

export function scanEntries(repo, engine, entries, options = {}) {
    const limits = { ...DEFAULT_SCAN_LIMITS, ...options };
    const stats = {
        entries: entries.length,
        blob_files: 0,
        objects_read: 0,
        files_scanned: 0,
        bytes_scanned: 0,
        findings_total: 0,
        findings_returned: 0,
        skipped: {},
        skippedPaths: {},
    };
    const candidates = [];
    let selectedBytes = 0;
    const oversized = [];

    for (const entry of entries) {
        if (entry.type !== 'blob') {
            if (entry.type && entry.type !== 'deleted') increment(stats.skipped, `type:${entry.type}`);
            continue;
        }
        if (entry.modeOnly === true) {
            increment(stats.skipped, 'mode-only');
            continue;
        }
        stats.blob_files += 1;
        if (!entry.oid || !Number.isSafeInteger(entry.size) || entry.size < 0) {
            increment(stats.skipped, 'metadata-unavailable');
            continue;
        }
        if (entry.size === 0) {
            increment(stats.skipped, 'empty');
            continue;
        }
        if (entry.size > limits.maxFileBytes) {
            oversized.push(entry);
            continue;
        }
        if (selectedBytes + entry.size > limits.maxTotalBytes) {
            increment(stats.skipped, 'total-byte-limit');
            appendPath(stats.skippedPaths, 'total-byte-limit', entry.path, entry.size);
            continue;
        }
        selectedBytes += entry.size;
        candidates.push(entry);
    }

    // Oversized files: probe the first 8 KB to separate binary from text.
    // A binary file (PSD, WOFF, PNG) holds no text lines the content rules
    // could match, so it skips as 'binary' (complete). A text file that
    // exceeds the budget, UTF-16 with a byte-order mark included, is a
    // genuine 'size-limit' skip (incomplete) and the caller must raise the
    // limit to cover it.
    // Cap probing at 16 MiB: cat-file --batch reads the full blob into memory,
    // so probing a 500 MB file just to check for NULs is wasteful. Files above
    // the cap are classified as size-limit without probing.
    const probeBatchBytes = options.probeBatchBytes || PROBE_CAP;
    const probeable = oversized.filter((entry) => entry.size <= PROBE_CAP);
    const tooBig = oversized.filter((entry) => entry.size > PROBE_CAP);
    for (const entry of tooBig) {
        increment(stats.skipped, 'size-limit');
        appendPath(stats.skippedPaths, 'size-limit', entry.path, entry.size);
    }
    if (probeable.length) {
        const probeOids = [...new Set(probeable.map((entry) => entry.oid))];
        const { probes, failures } = probeObjects(repo, probeOids, probeable, probeBatchBytes);
        for (const entry of probeable) {
            const failure = failures.get(entry.oid);
            if (failure) {
                increment(stats.skipped, failure);
                appendPath(stats.skippedPaths, failure, entry.path, entry.size);
                continue;
            }
            const header = probes.get(entry.oid);
            if (header && decodeUtf16(header) === null && isBinary(header)) {
                increment(stats.skipped, 'binary');
                appendPath(stats.skippedPaths, 'binary', entry.path, entry.size);
            } else {
                increment(stats.skipped, 'size-limit');
                appendPath(stats.skippedPaths, 'size-limit', entry.path, entry.size);
            }
        }
    }

    const objectIds = [...new Set(candidates.map((entry) => entry.oid))];
    const batch = readObjects(repo, objectIds, selectedBytes);
    stats.objects_read = batch.objects.size;

    // Precompute changed-line ranges for all text candidates in ONE batched
    // diff per (commit, parent) pair. A missing path key means
    // "scan the whole blob" (staged/snapshot/root entries, or a diff failure).
    const lineRanges = collectLineRanges(repo, candidates);

    const findings = [];
    for (const entry of candidates) {
        const blob = batch.objects.get(entry.oid);
        if (!blob) {
            const reason = batch.failures.get(entry.oid) || 'missing-object';
            increment(stats.skipped, reason);
            appendPath(stats.skippedPaths, reason, entry.path, entry.size);
            continue;
        }
        // Binary detection still reads the blob. Count every examined byte so
        // later commits cannot reset the total budget merely by using NUL data.
        stats.bytes_scanned += blob.length;
        const utf16 = decodeUtf16(blob);
        if (utf16 === null && isBinary(blob)) {
            // Content rules match text lines, so a binary blob carries nothing
            // they could fire on. Skipping it loses no coverage: the skip is
            // recorded as 'binary', which does not mark the scan incomplete.
            increment(stats.skipped, 'binary');
            appendPath(stats.skippedPaths, 'binary', entry.path, blob.length);
            continue;
        }
        stats.files_scanned += 1;
        // Git numbers lines by 0x0A bytes, which UTF-16 also uses inside other
        // characters, so its hunks cannot narrow the decoded text: read it whole.
        // An empty array means the diff proved there are no added or modified
        // lines (pure deletion), so content rules have nothing new to inspect.
        const ranges = utf16 === null ? lineRanges.get(entry.path) : undefined;
        const matched = ranges && ranges.length === 0
            ? []
            : engine.checkContent(entry.path, utf16 ?? blob.toString('utf8'),
                ranges ? { lineRanges: ranges } : {});
        stats.findings_total += matched.length;
        for (const finding of matched) {
            if (findings.length >= limits.maxFindings) continue;
            findings.push({
                ...finding,
                objectId: entry.oid,
                ...(entry.commit ? { commit: entry.commit } : {}),
                ...(entry.parents?.length ? { parents: entry.parents } : {}),
                ...(entry.sourcePath ? { sourcePath: entry.sourcePath } : {}),
                ...(entry.status ? { status: entry.status } : {}),
            });
        }
    }
    stats.findings_returned = findings.length;
    if (stats.findings_total > findings.length) increment(stats.skipped, 'finding-limit');
    for (const [reason, count] of Object.entries(engine.takeSkipped?.() || {})) {
        stats.skipped[reason] = (stats.skipped[reason] || 0) + count;
    }

    const complete = !Object.keys(stats.skipped).some((reason) => FATAL_SKIP_REASONS.has(reason));
    const incompleteReasons = Object.keys(stats.skipped).filter((reason) => FATAL_SKIP_REASONS.has(reason));
    return { findings, complete, incompleteReasons, stats };
}

// catFileBatch spawns one `git cat-file --batch` over the given oids.
// --batch always streams every requested blob in full, so maxBuffer must
// accommodate the summed blob sizes (expectedBytes) even when the caller
// only inspects the leading bytes of each object.
function catFileBatch(repo, oids, expectedBytes) {
    return gitBuf(
        ['cat-file', '--batch'],
        repo.root,
        Buffer.from(oids.join('\n') + '\n'),
        Math.max(2 * 1024 * 1024, expectedBytes + oids.length * 256 + 1024),
    );
}

function readObjects(repo, objectIds, expectedBytes = 0) {
    const unique = [...new Set(objectIds.filter(Boolean))];
    if (!unique.length) return { objects: new Map(), failures: new Map() };
    const output = catFileBatch(repo, unique, expectedBytes);
    const objects = new Map();
    const failures = new Map();
    let offset = 0;
    for (let index = 0; index < unique.length; index += 1) {
        const requested = unique[index];
        const newline = output.indexOf(0x0a, offset);
        if (newline < 0) throw new Error('unexpected truncated output from git cat-file --batch');
        const header = output.subarray(offset, newline).toString('utf8');
        offset = newline + 1;
        const fields = header.split(' ');
        if (fields[1] === 'missing') {
            failures.set(requested, 'missing-object');
            continue;
        }
        if (fields.length !== 3 || !/^\d+$/.test(fields[2])) {
            for (let rest = index; rest < unique.length; rest += 1) {
                failures.set(unique[rest], 'unexpected-object');
            }
            break;
        }
        const size = Number(fields[2]);
        const end = offset + size;
        if (end > output.length || output[end] !== 0x0a) {
            throw new Error('unexpected object framing from git cat-file --batch');
        }
        if (fields[1] !== 'blob') {
            failures.set(requested, 'unexpected-object');
            offset = end + 1;
            continue;
        }
        objects.set(requested, output.subarray(offset, end));
        offset = end + 1;
    }
    return { objects, failures };
}

// probeObjects reads the first 8000 bytes of each blob to decide whether it is
// binary (contains a NUL); only the leading bytes are kept, and batches are
// bounded by batchLimit (default PROBE_CAP) so many large assets cannot blow up
// memory in a single cat-file --batch buffer.
function probeObjects(repo, objectIds, entries, batchLimit = PROBE_CAP) {
    const unique = [...new Set(objectIds.filter(Boolean))];
    if (!unique.length) return { probes: new Map(), failures: new Map() };
    const sizeByOid = new Map();
    for (const entry of entries) {
        if (entry.oid && entry.size > 0) sizeByOid.set(entry.oid, Math.max(sizeByOid.get(entry.oid) || 0, entry.size));
    }
    const probes = new Map();
    const failures = new Map();
    let batch = [];
    let batchBytes = 0;
    const flush = () => {
        if (!batch.length) return;
        const output = catFileBatch(repo, batch, batchBytes);
        let offset = 0;
        for (let index = 0; index < batch.length; index++) {
            const requested = batch[index];
            const newline = output.indexOf(0x0a, offset);
            if (newline < 0) {
                for (let rest = index; rest < batch.length; rest++) failures.set(batch[rest], 'unexpected-object');
                break;
            }
            const header = output.subarray(offset, newline).toString('utf8');
            offset = newline + 1;
            const fields = header.split(' ');
            if (fields[1] === 'missing') {
                failures.set(requested, 'missing-object');
                continue;
            }
            if (fields.length !== 3 || !/^\d+$/.test(fields[2])) {
                for (let rest = index; rest < batch.length; rest++) failures.set(batch[rest], 'unexpected-object');
                break;
            }
            const size = Number(fields[2]);
            const end = offset + size;
            if (end > output.length || output[end] !== 0x0a) {
                for (let rest = index; rest < batch.length; rest++) failures.set(batch[rest], 'unexpected-object');
                break;
            }
            if (fields[1] !== 'blob') {
                failures.set(requested, 'unexpected-object');
            } else {
                // Copy the probe slice so the full batch buffer can be reclaimed.
                probes.set(requested, Buffer.from(output.subarray(offset, offset + Math.min(size, PROBE_BYTES))));
            }
            offset = end + 1;
        }
        batch = [];
        batchBytes = 0;
    };
    for (const oid of unique) {
        const size = sizeByOid.get(oid) || 0;
        if (batch.length && batchBytes + size > batchLimit) flush();
        batch.push(oid);
        batchBytes += size;
    }
    flush();
    return { probes, failures };
}

function increment(record, key) {
    record[key] = (record[key] || 0) + 1;
}

function appendPath(record, reason, path, size) {
    if (!record[reason]) record[reason] = [];
    if (record[reason].length < 10) record[reason].push({ path, size });
}

function isBinary(buffer) {
    const length = Math.min(buffer.length, 8000);
    for (let index = 0; index < length; index++) if (buffer[index] === 0) return true;
    return false;
}

// A byte-order mark declares the bytes are UTF-16 text, so their NUL padding is
// not evidence of a binary file. Returns the decoded text, or null to leave the
// blob to isBinary. Only the mark is trusted: guessing at unmarked NUL data
// would decode images into garbage and hand that to the content rules.
function decodeUtf16(buffer) {
    if (buffer.length < 4) return null;
    const evenEnd = buffer.length - (buffer.length % 2);
    const [first, second] = buffer;
    // FF FE 00 00 opens UTF-32LE, which shares the UTF-16LE mark's first two bytes.
    if (first === 0xff && second === 0xfe && !(buffer[2] === 0 && buffer[3] === 0)) {
        return buffer.subarray(2, evenEnd).toString('utf16le');
    }
    // swap16 mutates in place, so byte-swap a copy and leave the read batch alone.
    if (first === 0xfe && second === 0xff) {
        return Buffer.from(buffer.subarray(2, evenEnd)).swap16().toString('utf16le');
    }
    return null;
}

// collectLineRanges builds a Map<path, ranges[]> for all entries whose content
// scan can be narrowed to changed hunks. It batches the work
// into ONE `git diff --unified=0` per (commit, parent) pair rather than one diff
// per file — a commit touching 50 files would otherwise pay ~650ms of per-file
// git subprocess startup. Entries are grouped by their first parent; a normal
// commit (single parent) is a single diff call covering every file.
//
// Entries without commit/parents (tracked snapshots, staged views, root
// commits) are omitted from the map; the caller treats a missing key as "scan
// the whole blob" — the safe side is to scan MORE, not less, so a failure to
// compute hunks falls back to the pre-W4 behaviour.
function collectLineRanges(repo, entries) {
    // Group text-candidate entries by every (commit, parent) pair so merge
    // commits accumulate changed hunks relative to all differing parents.
    const groups = new Map();
    for (const entry of entries) {
        if (entry.type === 'blob' && !entry.commit) continue; // staged/snapshot: no diff
        if (!entry.commit || !entry.parents?.length) continue; // root commit or no parent: whole-blob
        for (const parent of entry.parents) {
            if (!parent) continue;
            const key = `${entry.commit}\0${parent}`;
            let group = groups.get(key);
            if (!group) {
                group = { commit: entry.commit, parent, paths: new Set() };
                groups.set(key, group);
            }
            group.paths.add(entry.path);
        }
    }
    const byPath = new Map();
    const failedPaths = new Set();
    for (const { commit, parent, paths } of groups.values()) {
        let output;
        try {
            // --no-renames: a rename would hand over only its edited lines, so
            // the rest of a moved file escaped the rules of its new path.
            // --inter-hunk-context=0: diff.interHunkContext fuses hunks with
            // context lines, which the body budget below does not expect, and
            // GIT_DIFF_OPTS overrides --unified the same way. An external diff
            // or a textconv filter replaces the lines themselves. Only modified
            // files need hunks; any other path is scanned whole, and a large
            // move would otherwise overflow the buffer for the whole commit.
            const env = gitEnvironment();
            delete env.GIT_DIFF_OPTS;
            output = execFileSync('git', [
                '-c', 'core.quotePath=false',
                'diff', '--unified=0', '--inter-hunk-context=0', '--no-renames',
                '--no-ext-diff', '--no-textconv', '--diff-filter=M',
                '--no-color', '--no-prefix',
                parent, commit,
            ], {
                cwd: repo.root,
                env,
                encoding: 'utf8',
                ...childLimit(),
                maxBuffer: 16 * 1024 * 1024,
                stdio: ['pipe', 'pipe', 'pipe'],
            });
        } catch {
            for (const path of paths) failedPaths.add(path);
            continue; // diff failed: those paths fall back to whole-blob scan
        }
        // Parse the multi-file diff: track the current file from the `+++ path`
        // line, and attribute each `@@` hunk header to it. core.quotePath=false
        // keeps spaces and non-ASCII paths literal so they match entry.path (which
        // comes from git diff --raw -z, also unquoted). Paths containing newlines
        // are not handled, but they fall back to a whole-blob scan (safe).
        let currentPath = null;
        // Hunk bodies must never be read as headers. An added line is rendered as
        // `+` plus its content, so source starting `++ ` arrives as `+++ ...` and
        // otherwise passes for a new-file header, hiding every later hunk of that
        // file behind a path nothing scans. Each `@@` header declares how many
        // body lines follow on both sides; consume exactly that many first.
        let pending = 0;
        for (const line of output.split('\n')) {
            if (pending > 0) {
                if (line.startsWith('\\')) continue; // "\ No newline at end of file"
                if (line.startsWith('-') || line.startsWith('+')) {
                    pending -= 1;
                    continue;
                }
                pending = 0; // body ended sooner than declared: resume header parsing
            }
            // Content cannot forge this prefix, so it is the one reliable resync point.
            if (line.startsWith('diff --git ')) {
                currentPath = null;
                continue;
            }
            // With --no-prefix the +++ line is `+++ path` (no b/ prefix), and
            // git ends it with a tab when the path holds a space.
            const plusMatch = /^\+\+\+ (.+?)\t?$/.exec(line);
            if (plusMatch) {
                currentPath = plusMatch[1] === '/dev/null' ? null : plusMatch[1];
                continue;
            }
            const match = /^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/.exec(line);
            if (!match) continue;
            const removed = match[1] === undefined ? 1 : Number(match[1]);
            const count = match[3] === undefined ? 1 : Number(match[3]);
            // Set the budget before any bail below, or a skipped hunk re-exposes
            // its body to the header branches above.
            pending = removed + count;
            if (!currentPath) continue;
            if (!byPath.has(currentPath)) byPath.set(currentPath, []);
            const start = Number(match[2]);
            if (start === 0 || count === 0) continue; // pure deletion, no new content
            const range = { start, end: start + count - 1 };
            byPath.get(currentPath).push(range);
        }
    }
    for (const path of failedPaths) byPath.delete(path);
    // Ranges are kept per path, and a merge can add a path against one parent
    // while it modifies it against another. Only modified files are narrowed,
    // so a path any entry did not modify is scanned whole.
    for (const entry of entries) {
        if (entry.status !== 'M') byPath.delete(entry.path);
    }
    return byPath;
}
