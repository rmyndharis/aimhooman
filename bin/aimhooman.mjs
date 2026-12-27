#!/usr/bin/env node
const argv = process.argv.slice(2);
if (argv[0] === 'hook') {
    const hookArgs = argv.slice(1);
    if (hookArgs.length !== 1 || !['session-start', 'pre-tool-use'].includes(hookArgs[0])) {
        console.error('aimhooman: hook requires exactly one supported event');
        process.exit(20);
    }
    try {
        const { runHookEntry } = await import('../src/hook-entry.mjs');
        const code = await runHookEntry(hookArgs, { since: 0 });
        // Drain the permission decision before exiting: on a piped stdout,
        // process.exit() can cut off the emit() write and drop a deny.
        process.stdout.write('', () => process.exit(code));
    } catch (error) {
        console.error(`aimhooman: hook failed: ${error.message}`);
        process.exit(20);
    }
} else {
    const { runCli } = await import('../src/cli.mjs');
    process.exitCode = runCli(argv);
}
