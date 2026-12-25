// Git replacement refs are local, mutable aliases. Policy and audit reads must
// address the repository's real object graph instead of a rewritten view.
// A read takes no lock either: `git status` would write the index back behind
// one, and a Git stopped for time leaves it where the next Git command fails on it.
export function gitEnvironment(environment = process.env) {
    return { ...environment, GIT_NO_REPLACE_OBJECTS: '1', GIT_OPTIONAL_LOCKS: '0' };
}

// execFileSync has no default timeout, so a git child that never exits blocks
// the caller forever. One did: it held a CI runner until the platform's 6-hour
// ceiling killed the job, with no error to read afterwards.
//
// Real calls here finish in milliseconds. This bound exists to end a stuck one,
// not to pace a slow one, so it sits far above any legitimate call: a huge
// repository on a slow disk stays well inside it, and a hang now raises an
// error naming the command instead of going quiet.
export const GIT_TIMEOUT_MS = 120_000;

// The agent hook has to answer before its host stops waiting, because a host that gets no
// answer in time runs the tool call. answerBy sets that moment on the performance clock.
// Nothing else sets one, and every other command keeps the fixed bound.
let answerAt = Infinity;
export function answerBy(ms) {
    answerAt = ms;
}

// What stops a child process: its fixed bound, or what is left of the hook's time. The fixed
// bound asks the child to stop, so that Git can clean up after itself. The hook's time ends
// with a signal that cannot be refused, because a wrapper with a trap around a hung Git
// would wait the hang out. A child that would start with no time left is not started.
export function childLimit(bound = GIT_TIMEOUT_MS) {
    const left = answerAt - performance.now();
    if (left <= 0) throw new Error('no time is left to start a program');
    return { timeout: Math.min(bound, Math.ceil(left)), killSignal: answerAt === Infinity ? 'SIGTERM' : 'SIGKILL' };
}
