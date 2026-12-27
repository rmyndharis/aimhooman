#!/usr/bin/env node
import { spawnSync } from 'node:child_process';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
    authorizeProtectedPathPlan,
    protectedPathAuthorizationPlan,
} from './authorize-owner-paths.mjs';
import { requiredEnvironment, verifyOwnerWorkflowRun } from './github-owner-authority.mjs';
import { selectPushBase } from '../src/history-scan.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const CLI = join(ROOT, 'bin/aimhooman.mjs');

export async function runCiHistory({
    env = process.env,
    cwd = ROOT,
    spawn = spawnSync,
    selectBase = selectPushBase,
    planFn = protectedPathAuthorizationPlan,
    verifyAuthority = verifyOwnerWorkflowRun,
    authorizePlan = authorizeProtectedPathPlan,
    log = console.log,
} = {}) {
    const context = requiredEnvironment('CI_HISTORY_CONTEXT', env);
    const head = requiredEnvironment('HEAD_SHA', env);
    let base;

    if (context === 'push') {
        base = selectBase({
            before: requiredEnvironment('BASE_SHA', env),
            head,
            refName: env?.REF_NAME || '',
            defaultBranch: env?.DEFAULT_BRANCH || '',
            cwd,
        });
        if (!base) {
            log('aimhooman: pushed ref contains no commits outside the default branch');
            return 0;
        }
        const plan = planFn(base, head, cwd);
        if (plan.paths.length) {
            const refName = requiredEnvironment('REF_NAME', env);
            const authority = await verifyAuthority({
                env,
                expectedEvent: 'push',
                expectedHead: head,
                expectedRef: refName,
                expectedWorkflowPath: '.github/workflows/test.yml',
                requireWorkflowAtHead: true,
            });
            authorizePlan(plan, authority, {
                context: `push to ${refName} at ${head}`,
                event: 'push',
                refName,
                workflowPath: '.github/workflows/test.yml',
                cwd,
            });
        }
    } else {
        throw new Error(`unsupported CI_HISTORY_CONTEXT "${context}"`);
    }

    const range = `${base}...${head}`;
    const scan = spawn(process.execPath, [
        CLI, 'check', '--range', range, '--profile', 'strict', '--json',
    ], {
        cwd,
        env,
        stdio: 'inherit',
    });
    if (scan.error) throw scan.error;
    return scan.status ?? 30;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
    try {
        process.exitCode = await runCiHistory();
    } catch (error) {
        console.error(`aimhooman: ${error.message}`);
        process.exitCode = 20;
    }
}
