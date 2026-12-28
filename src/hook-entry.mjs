const MAX_STDIN_BYTES = 32 * 1024 * 1024;

const EXECUTOR_NAMES = new Set([
    'bash', 'cmd', 'exec', 'exec_command', 'execute', 'execute_command',
    'fish', 'powershell', 'pwsh', 'run_command', 'run_shell_command',
    'sh', 'shell', 'shell_command', 'terminal', 'terminal_exec', 'zsh',
]);
const EXECUTOR_SEGMENTS = new Set([
    'bash', 'cmd', 'command', 'exec', 'execute', 'fish', 'git',
    'powershell', 'pwsh', 'run', 'sh', 'shell', 'terminal', 'zsh',
]);

function toolName(input) {
    return input.tool_name || input.toolName || '';
}

function classifyExecutor(value) {
    const original = String(value || '').trim().toLowerCase();
    if (!original) return false;
    const candidates = [original];
    if (original.includes('__')) candidates.push(original.split('__').at(-1));
    if (/[./:]/.test(original)) candidates.push(original.split(/[./:]/).at(-1));
    if (candidates.some((name) => EXECUTOR_NAMES.has(name))) return true;
    const segments = original.split(/[^a-z0-9]+/).filter(Boolean);
    return segments.some((segment) => EXECUTOR_SEGMENTS.has(segment));
}

function hostTime(input) {
    const simpler = 'run it in simpler steps.';
    const told = Number(process.env.AIMHOOMAN_HOOK_SECONDS);
    if (told > 0 && told < Infinity) return [told, simpler];
    if (input.tool_name !== undefined || input.toolName === undefined) return [60, simpler];
    return [5, 'the hook file here does not pass its timeout: replace it with the current .github/hooks/aimhooman.json from the aimhooman package, which allows 30 seconds.'];
}

function emitDeny(reason) {
    process.stdout.write(JSON.stringify({
        permissionDecision: 'deny',
        permissionDecisionReason: reason,
        hookSpecificOutput: {
            hookEventName: 'PreToolUse',
            permissionDecision: 'deny',
            permissionDecisionReason: reason,
        },
    }));
    return 0;
}

function readStdin(maxBytes, timeoutMs, stdin = process.stdin) {
    return new Promise((resolve, reject) => {
        if (stdin.isTTY) {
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
            stdin.removeListener('data', onData);
            stdin.removeListener('end', onEnd);
            stdin.removeListener('close', onClose);
            stdin.removeListener('error', fail);
        };

        const fail = (error) => {
            if (settled) return;
            settled = true;
            cleanup();
            stdin.pause?.();
            reject(error);
        };

        const onData = (chunk) => {
            const buf = typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk;
            totalBytes += buf.length;
            if (totalBytes > maxBytes) {
                const error = new Error(`the hook payload exceeded the ${maxBytes}-byte input limit`);
                error.code = 'AIMHOOMAN_STDIN_TOO_LARGE';
                fail(error);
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
            if (stdin.readableEnded) {
                onEnd();
                return;
            }
            const error = new Error('hook input closed before EOF');
            error.code = 'AIMHOOMAN_STDIN_CLOSED';
            fail(error);
        };

        stdin.on('data', onData);
        stdin.on('end', onEnd);
        stdin.on('close', onClose);
        stdin.on('error', fail);
        if (!settled && Number.isFinite(timeoutMs)) {
            timer = setTimeout(() => {
                const error = new Error('timed out reading hook payload');
                error.code = 'AIMHOOMAN_STDIN_TIMEOUT';
                fail(error);
            }, Math.min(Math.max(1, Math.floor(timeoutMs)), 2 ** 31 - 1));
        }
    });
}

export async function runHookEntry(args, { since = performance.now(), stdin = process.stdin, maxBytes = MAX_STDIN_BYTES } = {}) {
    const event = args[0];
    if (event !== 'pre-tool-use') {
        const { runHook } = await import('./hook.mjs');
        return runHook(args, { since });
    }

    const [initialSeconds] = hostTime({});
    const initialTimeoutMs = Math.max(1, Math.floor(since + initialSeconds * 800 - performance.now()));
    let rawStdin;
    try {
        rawStdin = await readStdin(maxBytes, initialTimeoutMs, stdin);
    } catch (error) {
        if (error?.code === 'AIMHOOMAN_STDIN_TIMEOUT') {
            const [seconds, advice] = hostTime({});
            return emitDeny(`aimhooman could not check this command (the check ran out of the ${seconds} seconds its host allows); ${advice}`);
        }
        if (error?.code === 'AIMHOOMAN_STDIN_TOO_LARGE') {
            return emitDeny(`aimhooman cannot inspect this tool call because ${error.message}; retry the command so the host sends a complete JSON payload.`);
        }
        return emitDeny(`aimhooman cannot inspect this tool call because the hook payload is not valid JSON (${error.message}); retry the command so the host sends a complete JSON payload.`);
    }

    let input;
    let inputError = '';
    if (!rawStdin.trim()) {
        inputError = 'the hook payload was empty';
    } else {
        try {
            const parsed = JSON.parse(rawStdin);
            if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
                inputError = 'the hook payload must be a JSON object';
            } else {
                input = parsed;
            }
        } catch (error) {
            inputError = `the hook payload is not valid JSON (${error.message})`;
        }
    }
    if (inputError) {
        return emitDeny(`aimhooman cannot inspect this tool call because ${inputError}; retry the command so the host sends a complete JSON payload.`);
    }

    try {
        // Fast-path: non-shell tools need no shell parser or repository checks.
        if (!classifyExecutor(toolName(input))) return 0;

        // Legacy Copilot payloads omit AIMHOOMAN_HOOK_SECONDS and use toolName; tighten to 5s.
        const [seconds, advice] = hostTime(input);
        const deadline = since + seconds * 800;
        if (Math.floor(deadline - performance.now()) < 1) {
            return emitDeny(`aimhooman could not check this command (the check ran out of the ${seconds} seconds its host allows); ${advice}`);
        }

        const { runHook } = await import('./hook.mjs');
        return await runHook(args, { since, rawStdin, input });
    } catch (error) {
        return emitDeny(`aimhooman could not check this command (${error?.message || String(error)}); run it in simpler steps.`);
    }
}
