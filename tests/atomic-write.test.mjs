import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import fs, {
    chmodSync,
    existsSync,
    mkdirSync,
    mkdtempSync,
    readFileSync,
    readdirSync,
    readlinkSync,
    renameSync,
    rmSync,
    statSync,
    writeFileSync,
} from 'node:fs';
import { syncBuiltinESMExports } from 'node:module';
import { hostname, tmpdir } from 'node:os';
import { join } from 'node:path';
import { Script } from 'node:vm';
import { atomicWrite, precedes, removeTransient, transient, withLock } from '../src/atomic-write.mjs';

test('atomicWrite preserves the original and removes its temp after ENOSPC', () => {
    const dir = mkdtempSync(join(tmpdir(), 'aim-atomic-enospc-'));
    const file = join(dir, 'state.json');
    writeFileSync(file, 'original\n');
    try {
        assert.throws(
            () => atomicWrite(file, 'replacement\n', {
                operations: {
                    write() {
                        throw Object.assign(new Error('disk full'), { code: 'ENOSPC' });
                    },
                },
            }),
            (error) => error.code === 'ENOSPC',
        );
        assert.equal(readFileSync(file, 'utf8'), 'original\n');
        assert.deepEqual(readdirSync(dir), ['state.json']);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

// The other users of a shared repository read this state when they commit.
test('atomicWrite creates a file with the umask mode and keeps the mode of an existing one', {
    skip: process.platform === 'win32',
}, () => {
    const dir = mkdtempSync(join(tmpdir(), 'aim-atomic-mode-'));
    try {
        const file = join(dir, 'state.json');
        const plain = join(dir, 'plain.json');
        writeFileSync(plain, '{}\n');
        atomicWrite(file, '{}\n');
        assert.equal(statSync(file).mode, statSync(plain).mode);
        // The umask has no say in the mode of a file that exists, or of one that is asked for.
        for (const mode of [0o640, 0o664, 0o666]) {
            chmodSync(file, mode);
            atomicWrite(file, '[]\n');
            assert.equal(statSync(file).mode & 0o777, mode);
            atomicWrite(plain, '[]\n', { mode });
            assert.equal(statSync(plain).mode & 0o777, mode);
        }
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

// The retry is Windows-only, so pin the platform for both branches: forcing
// win32 keeps the retry contract under test on every runner, and forcing a
// POSIX value keeps the no-retry contract honest on a real Windows runner,
// where the host value would otherwise satisfy the wrong branch.
function onPlatform(value, fn) {
    const original = Object.getOwnPropertyDescriptor(process, 'platform');
    Object.defineProperty(process, 'platform', { value, configurable: true });
    try {
        return fn();
    } finally {
        Object.defineProperty(process, 'platform', original);
    }
}

const onWin32 = (fn) => onPlatform('win32', fn);
const onPosix = (fn) => onPlatform('linux', fn);

test('atomicWrite retries a transient Windows rename and lands the complete file', () => {
    // Windows fails a rename with EPERM while an antivirus or indexer holds a
    // handle on the file just written. It clears in milliseconds, so the commit
    // point retries rather than losing the write.
    const dir = mkdtempSync(join(tmpdir(), 'aim-atomic-eperm-'));
    const file = join(dir, 'state.json');
    writeFileSync(file, 'original\n');
    try {
        let attempts = 0;
        onWin32(() => atomicWrite(file, 'replacement\n', {
            operations: {
                rename(from, to) {
                    attempts += 1;
                    if (attempts < 3) throw Object.assign(new Error('busy'), { code: 'EPERM' });
                    renameSync(from, to);
                },
            },
        }));
        assert.equal(attempts, 3);
        assert.equal(readFileSync(file, 'utf8'), 'replacement\n');
        assert.deepEqual(readdirSync(dir), ['state.json']);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('atomicWrite gives up on a persistent rename failure and keeps the original', () => {
    const dir = mkdtempSync(join(tmpdir(), 'aim-atomic-eperm-persistent-'));
    const file = join(dir, 'state.json');
    writeFileSync(file, 'original\n');
    try {
        let attempts = 0;
        assert.throws(
            () => onWin32(() => atomicWrite(file, 'replacement\n', {
                renameRetries: 3,
                operations: {
                    rename() {
                        attempts += 1;
                        throw Object.assign(new Error('busy'), { code: 'EPERM' });
                    },
                },
            })),
            (error) => error.code === 'EPERM',
        );
        assert.equal(attempts, 3);
        assert.equal(readFileSync(file, 'utf8'), 'original\n');
        assert.deepEqual(readdirSync(dir), ['state.json']);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('atomicWrite never retries a non-transient rename or a POSIX failure', () => {
    const dir = mkdtempSync(join(tmpdir(), 'aim-atomic-rename-once-'));
    const file = join(dir, 'state.json');
    writeFileSync(file, 'original\n');
    try {
        // A code that is not a transient lock (ENOSPC) must surface at once,
        // even on Windows: retrying cannot make disk space appear.
        let windowsAttempts = 0;
        assert.throws(
            () => onWin32(() => atomicWrite(file, 'replacement\n', {
                operations: {
                    rename() {
                        windowsAttempts += 1;
                        throw Object.assign(new Error('disk full'), { code: 'ENOSPC' });
                    },
                },
            })),
            (error) => error.code === 'ENOSPC',
        );
        assert.equal(windowsAttempts, 1);

        // EPERM off Windows is a real permission error, not a scanner holding a
        // handle, so it must not be retried either.
        let posixAttempts = 0;
        assert.throws(
            () => onPosix(() => atomicWrite(file, 'replacement\n', {
                operations: {
                    rename() {
                        posixAttempts += 1;
                        throw Object.assign(new Error('denied'), { code: 'EPERM' });
                    },
                },
            })),
            (error) => error.code === 'EPERM',
        );
        assert.equal(posixAttempts, 1);
        assert.equal(readFileSync(file, 'utf8'), 'original\n');
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('atomicWrite preserves the original and removes its temp after EXDEV rename', () => {
    const dir = mkdtempSync(join(tmpdir(), 'aim-atomic-exdev-'));
    const file = join(dir, 'state.json');
    writeFileSync(file, 'original\n');
    try {
        assert.throws(
            () => atomicWrite(file, 'replacement\n', {
                operations: {
                    rename() {
                        throw Object.assign(new Error('cross-device rename'), { code: 'EXDEV' });
                    },
                },
            }),
            (error) => error.code === 'EXDEV',
        );
        assert.equal(readFileSync(file, 'utf8'), 'original\n');
        assert.deepEqual(readdirSync(dir), ['state.json']);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('atomicWrite reports indeterminate durability when directory fsync fails after rename', () => {
    const dir = mkdtempSync(join(tmpdir(), 'aim-atomic-dir-sync-'));
    const file = join(dir, 'state.json');
    writeFileSync(file, 'original\n');
    try {
        assert.throws(
            () => atomicWrite(file, 'replacement\n', {
                operations: {
                    syncDirectory() {
                        throw Object.assign(new Error('directory I/O failure'), { code: 'EIO' });
                    },
                },
            }),
            (error) => (
                /durability is uncertain/.test(error.message)
                && error.cause?.code === 'EIO'
            ),
        );
        assert.equal(readFileSync(file, 'utf8'), 'replacement\n');
        assert.deepEqual(readdirSync(dir), ['state.json']);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('a stale lock whose PID was reused does not count as a live owner', {
    skip: process.platform === 'win32',
}, () => {
    const form = process.platform === 'linux' ? 'linux' : 'ps-utc';
    // As this release records a holder, and as 0.7.3 does on Linux, where both read the same number.
    const records = [
        { processIdentity: null, identity: `${form}:definitely-not-this-process-start` },
        ...(form === 'linux' ? [{ processIdentity: 'linux:definitely-not-this-process-start' }] : []),
    ];
    for (const record of records) {
        const dir = mkdtempSync(join(tmpdir(), 'aim-pid-reuse-lock-'));
        const lock = join(dir, 'state.lock');
        const queue = `${lock}.queue`;
        const token = '12345678-1234-4123-8123-123456789abc';
        try {
            mkdirSync(queue);
            writeFileSync(join(queue, `${token}.json`), JSON.stringify({
                version: 1,
                pid: process.pid,
                token,
                ...record,
                choosing: false,
                ticket: 1,
            }));
            assert.equal(withLock(lock, () => 'acquired', {
                retries: 3,
                staleMs: 0,
                retryDelayMs: 1,
            }), 'acquired', JSON.stringify(record));
        } finally {
            rmSync(dir, { recursive: true, force: true });
        }
    }
});

// 0.7.3 asks ps for a start time in its own locale and time zone, and takes a holder whose
// recorded time reads otherwise for a dead one. It is given no time to compare on macOS and
// BSD, so it keeps the holder while the PID lives; the time stands beside it for this release.
test('a holder is recorded so that 0.7.3 keeps it while its PID lives', () => {
    const dir = mkdtempSync(join(tmpdir(), 'aim-lock-record-'));
    const lock = join(dir, 'state.lock');
    try {
        const record = withLock(lock, () => {
            const [name] = readdirSync(`${lock}.queue`).filter((entry) => entry.endsWith('.json'));
            return JSON.parse(readFileSync(join(`${lock}.queue`, name), 'utf8'));
        });
        assert.ok(record.processIdentity === null || /^linux:\d+$/.test(record.processIdentity), String(record.processIdentity));
        if (process.platform === 'win32') assert.equal(record.identity, null);
        else assert.match(record.identity, process.platform === 'linux' ? /^linux:\d+$/ : /^ps-utc:\S/);
        if (record.processIdentity !== null) assert.equal(record.processIdentity, record.identity);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

// An earlier release wrote the start time as ps printed it in its own locale and time zone. A
// holder recorded so cannot be told from another process with its PID, and is kept.
test('a holder whose identity an earlier release wrote in another form is kept', () => {
    const dir = mkdtempSync(join(tmpdir(), 'aim-lock-form-'));
    const lock = join(dir, 'state.lock');
    const queue = `${lock}.queue`;
    const token = '12345678-1234-4123-8123-123456789abc';
    try {
        mkdirSync(queue);
        writeFileSync(join(queue, `${token}.json`), JSON.stringify({
            version: 1,
            pid: process.pid,
            token,
            processIdentity: 'ps:Sat Dec 26 17:00:00 2026',
            choosing: false,
            ticket: 1,
        }));
        assert.throws(() => withLock(lock, () => 'acquired', { retries: 3, staleMs: 0, retryDelayMs: 1 }), /cannot acquire state lock/);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('a lock holder is known to a contender with another time zone or locale', () => {
    const dir = mkdtempSync(join(tmpdir(), 'aim-lock-zone-'));
    const lock = join(dir, 'state.lock');
    const contender = `
import { withLock } from ${JSON.stringify(new URL('../src/atomic-write.mjs', import.meta.url).href)};
withLock(${JSON.stringify(lock)}, () => console.log('entered'), { retries: 3, staleMs: 0, retryDelayMs: 1 });
`;
    try {
        withLock(lock, () => {
            for (const env of [{ TZ: 'UTC' }, { TZ: 'Asia/Jakarta' }, { LC_ALL: 'fr_FR.UTF-8' }]) {
                const out = spawnSync(process.execPath, ['--input-type=module', '-e', contender], {
                    encoding: 'utf8', env: { ...process.env, ...env },
                });
                assert.equal(out.stdout, '', JSON.stringify(env));
                assert.match(out.stderr, /cannot acquire state lock/);
            }
        });
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

// The test of a reused PID proves reclamation using an identity string, which is the shape
// Windows never produces: processIdentity returns null there by design, and on any
// platform whose identity probe fails. Liveness is then kill(pid, 0) alone, so a
// recycled PID reads as the original owner and the candidate is retained. Retaining is
// correct — an owner that cannot be disproved outranks a faster release — but the error
// has to name the queue, since clearing it is the only recovery. Build the candidate
// here instead of asking the host platform for one, or the case runs nowhere.
test('a lock held by an unidentifiable owner fails closed and names the queue to clear', () => {
    const dir = mkdtempSync(join(tmpdir(), 'aim-null-identity-lock-'));
    const lock = join(dir, 'state.lock');
    const queue = `${lock}.queue`;
    const token = '12345678-1234-4123-8123-123456789abc';
    try {
        mkdirSync(queue, { recursive: true });
        writeFileSync(join(queue, `${token}.json`), JSON.stringify({
            version: 1,
            pid: process.pid,
            token,
            processIdentity: null,
            choosing: false,
            ticket: 1,
        }));
        assert.throws(() => withLock(lock, () => 'acquired', {
            retries: 3,
            staleMs: 0,
            retryDelayMs: 1,
        }), (error) => {
            assert.match(error.message, /cannot acquire state lock/);
            assert.ok(
                error.message.includes(queue),
                `the error must name the queue directory holding the candidate: ${error.message}`,
            );
            return true;
        });
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

// The lock reads its queue through node:fs and takes no injected calls there, so
// fail one call on one path at the module level and let every other call through.
function failingFsCall(name, path, code, fn) {
    const original = fs[name];
    fs[name] = (target, ...rest) => {
        if (target === path) throw Object.assign(new Error(`${code}: ${name} ${target}`), { code });
        return original(target, ...rest);
    };
    syncBuiltinESMExports();
    try {
        return fn();
    } finally {
        fs[name] = original;
        syncBuiltinESMExports();
    }
}

// Windows answers EPERM for a candidate another process deleted while a handle
// on it was still open, on stat and unlink alike. A contender scanning the queue
// at that moment must read it as gone; off Windows EPERM is a real permission
// error and still fails the lock.
test('a lock candidate being deleted on Windows reads as gone, not as a failure', () => {
    for (const call of ['statSync', 'readFileSync', 'unlinkSync']) {
        const dir = mkdtempSync(join(tmpdir(), 'aim-lock-delete-pending-'));
        const lock = join(dir, 'state.lock');
        const queue = `${lock}.queue`;
        const token = '12345678-1234-4123-8123-123456789abc';
        const candidate = join(queue, `${token}.json`);
        const options = { retries: 3, staleMs: 0, retryDelayMs: 1 };
        try {
            mkdirSync(queue, { recursive: true });
            // No process has this PID: Windows PIDs are multiples of four and it
            // is above pid_max on Linux and macOS, so the owner reads as dead.
            writeFileSync(candidate, JSON.stringify({
                version: 1,
                pid: 2147483646,
                token,
                processIdentity: null,
                choosing: false,
                ticket: 1,
            }));
            assert.equal(
                failingFsCall(call, candidate, 'EPERM', () => onWin32(() => withLock(lock, () => 'acquired', options))),
                'acquired',
                call,
            );
            assert.throws(
                () => failingFsCall(call, candidate, 'EPERM', () => onPosix(() => withLock(lock, () => 'acquired', options))),
                (error) => (call === 'readFileSync' ? error.cause?.code === 'EPERM' : error.code === 'EPERM'),
                call,
            );
        } finally {
            rmSync(dir, { recursive: true, force: true });
        }
    }

    // Release also ignores ENOENT and win32 EPERM on finally unlink, while still reporting POSIX EPERM.
    const dir = mkdtempSync(join(tmpdir(), 'aim-lock-release-gone-'));
    try {
        assert.equal(
            onWin32(() => withLock(join(dir, 'win32.lock'), () => 'win32-eperm', {
                unlinkCandidate() { throw Object.assign(new Error('gone'), { code: 'EPERM' }); },
            })),
            'win32-eperm',
        );
        assert.equal(
            withLock(join(dir, 'enoent.lock'), () => 'enoent', {
                unlinkCandidate() { throw Object.assign(new Error('gone'), { code: 'ENOENT' }); },
            }),
            'enoent',
        );
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('lock release only removes its own never-reused candidate path', () => {
    const dir = mkdtempSync(join(tmpdir(), 'aim-lock-replacement-'));
    const lock = join(dir, 'state.lock');
    const replacement = '12345678-1234-4123-8123-123456789abc';
    try {
        withLock(lock, () => {
            writeFileSync(join(`${lock}.queue`, `${replacement}.json`), JSON.stringify({
                version: 1,
                pid: process.pid,
                token: replacement,
                processIdentity: null,
                choosing: false,
                ticket: 2,
            }));
        });
        assert.equal(
            JSON.parse(readFileSync(join(`${lock}.queue`, `${replacement}.json`), 'utf8')).token,
            replacement,
        );
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('lock release reports filesystem failures and preserves a primary callback error', () => {
    const dir = mkdtempSync(join(tmpdir(), 'aim-lock-release-fault-'));
    const lock = join(dir, 'state.lock');
    const releaseError = Object.assign(new Error('cannot unlink candidate'), { code: 'EACCES' });
    try {
        assert.throws(
            () => withLock(lock, () => 'completed', {
                unlinkCandidate() { throw releaseError; },
            }),
            (error) => error === releaseError,
        );
        assert.equal(readdirSync(`${lock}.queue`).filter((name) => name.endsWith('.json')).length, 1);

        rmSync(`${lock}.queue`, { recursive: true, force: true });
        const primary = new Error('callback failed');
        assert.throws(
            () => withLock(lock, () => { throw primary; }, {
                unlinkCandidate() { throw releaseError; },
            }),
            (error) => (
                error instanceof AggregateError
                && error.cause === primary
                && error.errors[0] === primary
                && error.errors[1] === releaseError
            ),
        );
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('first candidate publication cleans up after post-rename directory fsync failure', () => {
    const dir = mkdtempSync(join(tmpdir(), 'aim-lock-publish-fault-'));
    const lock = join(dir, 'state.lock');
    try {
        assert.throws(
            () => withLock(lock, () => 'must not enter', {
                candidateOperations: {
                    syncDirectory() {
                        throw Object.assign(new Error('queue directory I/O failure'), { code: 'EIO' });
                    },
                },
            }),
            /durability is uncertain/,
        );
        // The failed contender removes its candidate on the way out, and the
        // release sweep takes the emptied queue directory with it.
        assert.equal(existsSync(`${lock}.queue`), false);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('two bakery contenders never overlap their critical sections', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'aim-lock-contenders-'));
    const lock = join(dir, 'state.lock');
    const active = join(dir, 'active');
    const entered = join(dir, 'entered');
    const firstHeld = join(dir, 'first-held');
    const script = `
import { appendFileSync, closeSync, openSync, rmSync, writeFileSync } from 'node:fs';
import { withLock } from ${JSON.stringify(new URL('../src/atomic-write.mjs', import.meta.url).href)};
const [lock, active, entered, firstHeld, id] = process.argv.slice(1);
withLock(lock, () => {
  const descriptor = openSync(active, 'wx');
  appendFileSync(entered, id);
  if (id === 'A') writeFileSync(firstHeld, 'held');
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, id === 'A' ? 150 : 10);
  closeSync(descriptor);
  rmSync(active);
}, { retries: 500, retryDelayMs: 2, staleMs: 0 });
`;
    const launch = (id) => spawn(process.execPath, [
        '--input-type=module', '-e', script, lock, active, entered, firstHeld, id,
    ], { stdio: ['ignore', 'pipe', 'pipe'] });
    const result = (child) => new Promise((resolve) => {
        let stderr = '';
        child.stderr.on('data', (chunk) => { stderr += chunk; });
        child.on('close', (code) => resolve({ code, stderr }));
    });
    try {
        const first = launch('A');
        const deadline = Date.now() + 10000;
        while (Date.now() < deadline && !existsSync(firstHeld)) {
            Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 2);
        }
        assert.equal(existsSync(firstHeld), true);
        const second = launch('B');
        const [firstResult, secondResult] = await Promise.all([result(first), result(second)]);
        assert.equal(firstResult.code, 0, firstResult.stderr);
        assert.equal(secondResult.code, 0, secondResult.stderr);
        assert.equal(readFileSync(entered, 'utf8'), 'AB');
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('a crashed contender is removed only at its unique candidate path', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'aim-lock-crash-'));
    const lock = join(dir, 'state.lock');
    const held = join(dir, 'held');
    const script = `
import { writeFileSync } from 'node:fs';
import { withLock } from ${JSON.stringify(new URL('../src/atomic-write.mjs', import.meta.url).href)};
const [lock, held] = process.argv.slice(1);
withLock(lock, () => {
  writeFileSync(held, 'held');
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 60000);
});
`;
    const child = spawn(process.execPath, ['--input-type=module', '-e', script, lock, held], {
        stdio: ['ignore', 'pipe', 'pipe'],
    });
    try {
        const deadline = Date.now() + 10000;
        while (Date.now() < deadline && !existsSync(held)) {
            Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 2);
        }
        assert.equal(existsSync(held), true);
        child.kill('SIGKILL');
        await new Promise((resolve) => child.on('close', resolve));
        assert.equal(withLock(lock, () => 'recovered', {
            retries: 10,
            retryDelayMs: 1,
            staleMs: 0,
        }), 'recovered');
    } finally {
        if (child.exitCode === null) child.kill('SIGKILL');
        rmSync(dir, { recursive: true, force: true });
    }
});

// vm's timeout ends a call without its finally blocks, as the hook's deadline ends a check.
test('what a call that is cut off had on disk is removed, and its lock is free at once', () => {
    const dir = mkdtempSync(join(tmpdir(), 'aim-cut-off-'));
    const lock = join(dir, 'state.lock');
    try {
        // Cut inside the lock, with the temporary file written and not yet renamed: the time
        // grows until the call gets that far.
        let inside = false;
        for (let ms = 250; !inside; ms *= 2) {
            removeTransient();
            globalThis.aimCutOff = () => withLock(lock, () => atomicWrite(join(dir, 'state.json'), 'new\n', {
                operations: { rename: () => { inside = true; for (;;); } },
            }));
            assert.throws(() => new Script('aimCutOff()').runInThisContext({ timeout: ms }), { code: 'ERR_SCRIPT_EXECUTION_TIMEOUT' });
        }
        const left = readdirSync(dir, { recursive: true }).map(String);
        assert.ok(left.some((name) => /^state\.lock\.queue.[0-9a-f-]{36}\.json$/.test(name)), `a place in the queue: ${left}`);
        assert.ok(left.some((name) => /^\.state\.json\..+\.tmp$/.test(name)), `a temporary file: ${left}`);
        removeTransient();
        assert.deepEqual(readdirSync(dir), []);
        assert.equal(withLock(lock, () => 'free', { retries: 1 }), 'free');
    } finally {
        delete globalThis.aimCutOff;
        rmSync(dir, { recursive: true, force: true });
    }
});

test('the bakery tiebreak orders equal tickets by code unit, not locale collation', () => {
    // Two contenders that draw the same ticket are separated by their tokens,
    // and both must reach the same verdict or each believes it holds the lock.
    // localeCompare cannot: it follows the process locale, and an ICU-collated
    // CLI orders 'a' before 'B' while a code-unit comparison puts 'B' first.
    // Real tokens are lowercase-hex UUIDs that both schemes order alike, so
    // only a direct check can hold this contract.
    const lower = { ticket: 4, token: 'a0000000-0000-4000-8000-000000000000' };
    const upper = { ticket: 4, token: 'B0000000-0000-4000-8000-000000000000' };
    assert.equal(precedes(upper, lower), true, "'B' sorts before 'a' by code unit");
    assert.equal(precedes(lower, upper), false);
    assert.equal(
        'a'.localeCompare('B') < 0,
        true,
        'the locale comparison this must not use still disagrees, so the check is live',
    );

    // Antisymmetry is what mutual exclusion rests on: for any pair exactly one
    // side precedes, whatever the ambient locale.
    for (const [left, right] of [
        [{ ticket: 1, token: 'f' }, { ticket: 2, token: 'a' }],
        [{ ticket: 2, token: 'a' }, { ticket: 2, token: 'b' }],
    ]) {
        assert.equal(precedes(left, right), !precedes(right, left), `${left.token}/${right.token}`);
    }
    // A candidate never precedes itself, so a contender cannot block on its own
    // entry in the queue.
    const self = { ticket: 3, token: 'c0ffee00-0000-4000-8000-000000000000' };
    assert.equal(precedes(self, { ...self }), false);
});

test('ESRCH fast-reclaims before staleMs only when host, platform, and PID namespace match', () => {
    const dir = mkdtempSync(join(tmpdir(), 'aim-lock-fast-reclaim-'));
    const lock = join(dir, 'state.lock');
    const queue = `${lock}.queue`;
    const token = '12345678-1234-4123-8123-123456789abc';
    const candidatePath = join(queue, `${token}.json`);
    const host = hostname();
    const pidNamespace = process.platform === 'linux' ? readlinkSync('/proc/self/ns/pid') : null;
    const bootId = process.platform === 'linux'
        ? (() => { try { return readFileSync('/proc/sys/kernel/random/boot_id', 'utf8').trim() || null; } catch { return null; } })()
        : null;
    const baseCandidate = {
        version: 1,
        pid: 2147483646,
        token,
        processIdentity: null,
        choosing: false,
        ticket: 1,
    };
    try {
        mkdirSync(queue, { recursive: true });

        // Legacy candidate without host/platform/pidNamespace waits for staleMs.
        writeFileSync(candidatePath, JSON.stringify(baseCandidate));
        assert.throws(
            () => withLock(lock, () => 'acquired', { retries: 2, staleMs: 600_000, retryDelayMs: 1 }),
            /cannot acquire state lock/,
        );

        // Candidate missing platform (or from another OS sharing hostname, e.g. Windows/WSL2) waits for staleMs.
        writeFileSync(candidatePath, JSON.stringify({
            ...baseCandidate,
            host,
            platform: process.platform === 'win32' ? 'linux' : 'win32',
            ...(pidNamespace ? { pidNamespace } : {}),
            ...(bootId ? { bootId } : {}),
        }));
        assert.throws(
            () => withLock(lock, () => 'acquired', { retries: 2, staleMs: 600_000, retryDelayMs: 1 }),
            /cannot acquire state lock/,
        );

        // Mismatched host keeps waiting for staleMs.
        writeFileSync(candidatePath, JSON.stringify({
            ...baseCandidate,
            host: `${host}.other`,
            platform: process.platform,
            ...(pidNamespace ? { pidNamespace } : {}),
            ...(bootId ? { bootId } : {}),
        }));
        assert.throws(
            () => withLock(lock, () => 'acquired', { retries: 2, staleMs: 600_000, retryDelayMs: 1 }),
            /cannot acquire state lock/,
        );

        if (pidNamespace) {
            writeFileSync(candidatePath, JSON.stringify({
                ...baseCandidate,
                host,
                platform: process.platform,
                pidNamespace: 'pid:[0]',
                ...(bootId ? { bootId } : {}),
            }));
            assert.throws(
                () => withLock(lock, () => 'acquired', { retries: 2, staleMs: 600_000, retryDelayMs: 1 }),
                /cannot acquire state lock/,
            );
        }

        if (bootId) {
            writeFileSync(candidatePath, JSON.stringify({
                ...baseCandidate,
                host,
                platform: process.platform,
                pidNamespace,
                bootId: '00000000-0000-0000-0000-000000000000',
            }));
            assert.throws(
                () => withLock(lock, () => 'acquired', { retries: 2, staleMs: 600_000, retryDelayMs: 1 }),
                /cannot acquire state lock/,
            );
        }

        // Same host, platform, and (on Linux) PID namespace + bootId with dead PID reclaims immediately before staleMs.
        writeFileSync(candidatePath, JSON.stringify({
            ...baseCandidate,
            host,
            platform: process.platform,
            ...(pidNamespace ? { pidNamespace } : {}),
            ...(bootId ? { bootId } : {}),
        }));
        assert.equal(
            withLock(lock, () => 'reclaimed', { retries: 1, staleMs: 600_000, retryDelayMs: 1 }),
            'reclaimed',
        );
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('removeTransient closes leaked file descriptors before unlinking after vm timeout', () => {
    const dir = mkdtempSync(join(tmpdir(), 'aim-transient-fd-'));
    const target = join(dir, 'state.json');
    const closed = [];
    try {
        globalThis.aimCutOffAtomic = () => atomicWrite(target, 'payload\n', {
            operations: {
                open: () => 999991,
                write: () => { for (;;); },
                close: (fd) => closed.push(fd),
            },
        });
        assert.throws(
            () => new Script('aimCutOffAtomic()').runInThisContext({ timeout: 50 }),
            { code: 'ERR_SCRIPT_EXECUTION_TIMEOUT' },
        );
        removeTransient();
        assert.deepEqual(closed, [999991]);
        assert.equal(transient.size, 0);
    } finally {
        delete globalThis.aimCutOffAtomic;
        removeTransient();
        rmSync(dir, { recursive: true, force: true });
    }
});

test('withLock retries transient Windows EPERM on release unlink and cleans transient on mkdir failure', () => {
    const dir = mkdtempSync(join(tmpdir(), 'aim-lock-retry-unlink-'));
    try {
        let attempts = 0;
        const result = onWin32(() => withLock(join(dir, 'retry.lock'), () => 'ok', {
            unlinkCandidate(path) {
                attempts += 1;
                if (attempts < 3) throw Object.assign(new Error('AV busy'), { code: 'EPERM' });
                fs.unlinkSync(path);
            },
        }));
        assert.equal(result, 'ok');
        assert.equal(attempts, 3);

        // Blocking queueDir with a regular file forces mkdirSync to throw EEXIST; transient must stay clean.
        const blockedLock = join(dir, 'blocked.lock');
        writeFileSync(`${blockedLock}.queue`, 'not-a-dir');
        const beforeSize = transient.size;
        assert.throws(() => withLock(blockedLock, () => 'never'));
        assert.equal(transient.size, beforeSize);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});
