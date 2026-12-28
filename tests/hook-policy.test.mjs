import test from 'node:test';
import assert from 'node:assert';
import { execFileSync } from 'node:child_process';
import { appendFileSync, mkdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { delimiter, dirname, join, resolve } from 'node:path';
import { parseGit } from '../src/hook.mjs';
import { policyChangeReason } from '../src/policy-change.mjs';
import { configuredGitRisk, inspectCommitOptions, lineUnits, normalizeAnsiCQuotes } from '../src/shell-parse.mjs';
import { invokePreToolUse, makeHookRepo, shellPath } from './hook-helpers.mjs';

// The agent guard: writes to the policy, the hooks and the state, and code behind interpreters.

// A commit is judged by the policy in its own tree, so a commit that adds
// .aimhooman.json is judged by the profile it names. Changing the policy is the
// user's to do, as running aimhooman allow is: the Git add or commit that would
// stage or commit the file is refused on every profile, staged already, edited on
// disk, or written by the same line. What a line is refused for is what it would
// take of the file in the state it is in.

// A repository with the policy file in one state: absent, untracked, ignored,
// committed (unchanged), edited (a tracked change), staged, or renamed away.
function policyRepo(state, profile = 'clean') {
    const dir = makeHookRepo(profile, `aim-policy-${state}-`);
    const file = join(dir, '.aimhooman.json');
    const policy = (name) => `${JSON.stringify({ schema_version: 1, profile: name })}\n`;
    const git = (...args) => execFileSync('git', args, { cwd: dir, stdio: 'pipe' });
    mkdirSync(join(dir, 'src'));
    writeFileSync(join(dir, 'src', 'x.js'), 'x\n');
    writeFileSync(join(dir, 'README.md'), 'y\n');
    git('add', '-A');
    git('commit', '-q', '--no-verify', '-m', 'files');
    if (state === 'untracked') writeFileSync(file, policy('compliance'));
    if (state === 'ignored') {
        writeFileSync(file, policy('compliance'));
        appendFileSync(join(dir, '.git', 'info', 'exclude'), '.aimhooman.json\n');
    }
    if (['committed', 'edited', 'staged', 'renamed'].includes(state)) {
        writeFileSync(file, policy('compliance'));
        git('add', '.aimhooman.json');
        git('commit', '-q', '--no-verify', '-m', 'policy');
    }
    if (state === 'edited' || state === 'staged') writeFileSync(file, policy('clean'));
    if (state === 'staged') git('add', '.aimhooman.json');
    if (state === 'renamed') git('mv', '.aimhooman.json', '.aimhooman.json.bak');
    return dir;
}

// The rule itself for a line, so that an older refusal cannot stand in for it.
function policyRule(dir, line, options = {}) {
    const realCwd = process.cwd();
    process.chdir(dir);
    try {
        const parsed = parseGit(line, dir, options);
        // What the hook sets for every line of a PowerShell or cmd tool.
        if (options.posix === false) Object.assign(parsed, { uncertainShell: true, opaqueCommitHiding: true, opaqueSink: true });
        return policyChangeReason(parsed, line, options);
    } finally {
        process.chdir(realCwd);
    }
}

const HEREDOC_COMMIT = "git commit -m \"$(cat <<'EOT'\nfeat: x\nEOT\n)\"";

test('the policy rule refuses what takes the file and lets the rest through', () => {
    const table = {
        absent: {
            refused: [
                "echo '{}' > .aimhooman.json && git add -A && git commit -m x", 'cp /tmp/p.json .aimhooman.json; git add -A',
                'printf x | tee -a .aimhooman.json && git add .',
            ],
            allowed: ['git add -A', 'git add -A && git commit -m x', 'git commit -am x', 'echo hi > notes.txt && git add -A'],
        },
        untracked: {
            refused: [
                'git add .aimhooman.json', 'git add ./.aimhooman.json', 'git add -A', 'git add .', "git add '*.json'", 'git add :/',
                'git add --al', 'git add .aimhooman.json -- src/x.js', 'git add $(echo .aimhooman.json)',
                'git add `echo .aimhooman.json`', 'f=.aimhooman.json; git add $f', 'git add {.aimhooman.json,README.md}',
                "git add '.aimhoo*'", "git add '.[a]imhooman.json'", 'git add ~/p/.aimhooman.json', 'git add -fA', 'git add --force .',
                'find . -maxdepth 1 -name .aimhooman.json -exec git add {} \\;', 'find src -name x -execdir git add {} +',
                'echo $(git add -A) && git commit -m x', 'git commit -m "$(git add -A)"',
                'cd src && git add $(echo ../.aimhooman.json)', 'cd src && git add ../.aimhooman.json',
                // An add that code runs ends where its string or list ends, whatever the code goes on with.
                `python3 -c "import os; os.system('git add -A'); print('ok')"`,
                `python3 -c "import os; os.system('git add -A; echo done')"`,
                `python3 -c "import subprocess; subprocess.run('git add -A', shell=True)"`,
                `python3 -c "import subprocess; subprocess.run(['git','add','-A'], check=True)"`,
                `node -e "require('child_process').execSync('git add -A', { stdio: 'inherit' })"`,
                `node -e "require('child_process').spawnSync('git', ['add', '-A'], { stdio: 'inherit' })"`,
                `ruby -e "system('git', 'add', '-A', exception: true)"`,
                `perl -e 'system("git", "add", "-A"); print "ok\\n"'`,
                `python3 - <<'E'\nimport subprocess\nsubprocess.run(\n    [\n        "git",\n        "add",\n        "-A",\n    ],\n    check=True,\n)\nE`,
            ],
            allowed: [
                `python3 -c "import subprocess; subprocess.run(['git','add','README.md'], check=True)"`,
                `python3 -c "import subprocess; subprocess.run(['git','add','-A','--','src'], check=True)"`,
                `python3 -c "import subprocess; print(subprocess.run(['git','status'], capture_output=True))"`,
                `python3 -c "import os; os.system('git add src'); print('-A')"`,
                // An untracked file is not taken by what only takes tracked changes.
                'git add -u', 'git add --updat', 'git add -p', 'git commit -am x', 'git commit -a -m x', 'git commit -i README.md -m x',
                'git commit .aimhooman.json -m x', 'git commit -m x $(echo .aimhooman.json)',
                // A message is one word, whatever prints it.
                HEREDOC_COMMIT, 'git commit -m "$(date)"', 'git add src/x.js && git commit -m "release $(cat VERSION)"',
                // The paths decide, not the option beside them, and a dry run takes nothing.
                'git add -A src/', 'git add -u src/', 'git add -A -n', 'git add --dry-run -A', 'git commit --dry-run -a',
                'git commit -o src/x.js -m x', 'git add src/x.js', 'git add src', 'git commit -m x src/x.js',
                // Metacharacters in a path that cannot reach the file, and exclusions of it.
                "git add 'app/[id]/page.tsx'", "git add 'src/*.js'", "git add 'a*b.txt'", "git add ':(literal)a*b.txt'", 'git add :/src/x.js',
                'git add src/x.js > "$LOG"', 'git add src/x.js >"$LOG"', 'git add src/x.js 2>&1', 'git add src/x.js &>/dev/null',
                "git add . ':!.aimhooman.json'", "git add -A ':(exclude).aimhooman.json'", "git add -A ':^.aimhooman.json'",
                // Something else in the line is out of sight, but the commit is read in full.
                'if git diff --quiet; then echo clean; fi; git commit -m x', 'git commit -m x --quiet | cat',
                'git commit -m x && git log -1 --format=%H | pbcopy', 'git commit -m x', 'git commit --amend --no-edit',
                "find . -name '*.js' -exec git log --oneline -S add {} +", "find . -name '*.js' -exec git grep -n add {} +",
                'git status', 'cat .aimhooman.json', 'git add README.md && git commit -m x',
                "git add src/x.js && git commit -m 'docs: explain .aimhooman.json'",
            ],
        },
        edited: {
            refused: [
                'git commit -am x', 'git commit -a -m x', 'git commit --all -m x', 'git commit -p -m x', 'git commit .aimhooman.json -m x',
                'git commit --only .aimhooman.json -m x', 'git commit -m x -- .aimhooman.json', 'git commit -i .aimhooman.json -m x',
                'git add -u', 'git add --updat', 'git add -u .aimhooman.json', 'git add .aimhooman.json', 'git add -A', 'git add .',
                'git add -p', 'git commit -m x $(echo .aimhooman.json)', 'git commit -m x "$(echo .aimhooman.json)"', 'git commit $(echo -a) -m x',
                'git commit -m "$(git add -u)"', '(echo x; git add .)', '(echo x; git commit -am y)', '(echo x; git add -A) && echo done',
                // A > or a < inside quotes is part of a word: it takes nothing after it with it.
                "git commit -m '>' -a", "git commit -m '<wip>' -a", "git commit -m '>' .aimhooman.json", "git add '>' .aimhooman.json",
                'git commit -m "a > b" -a',
                // What a substitution stages or commits is staged or committed.
                'echo "$(git commit -am y)"', 'x="$(git commit -am y 2>&1)"; echo "$x"', 'x=$(git commit -am y)', 'x=$(git stage -u)',
                'echo "$(true; git add .aimhooman.json)"', 'echo "$(cd src; git add ../.aimhooman.json)"', 'cat <(git commit -am y)',
                `echo "$(sh -c 'git add -u')"`, 'echo "$(git commit -m y .aimhooman.json)"', `sh -c 'echo "$(git commit -am y)"'`,
                // So is what a program stages or commits, whichever program starts Git.
                'caffeinate -i git commit -am y', "caffeinate sh -c 'git add -u'", "trap 'git commit -am y' EXIT", "watch 'git add -u'",
                "find . -name x -exec sh -c 'git add -u' \\;", `python3 -c 'import os; os.system("git commit -am y")'`,
                'echo "$(caffeinate git commit -am y)"', `sh -c 'caffeinate git commit -am y'`, "echo 'git commit -am y' | sh",
                `powershell -Command "git add -u"`, `cmd /c "powershell -Command git add .aimhooman.json"`,
                // xargs, parallel and fd hand it the paths.
                'git ls-files -m | xargs git add && git commit -m y', 'git ls-files -m | xargs -I% git add %', 'git ls-files -m | parallel git add',
                'fd -H json -x git add',
            ],
            allowed: [
                'caffeinate -i git commit -m y', 'caffeinate git add src/x.js', "trap 'git add src/x.js' EXIT", `powershell -Command "git add src/x.js"`,
                "find . -name x -exec sh -c 'git add src/x.js' \\;", 'git ls-files -m | xargs git log --oneline --',
                'echo "$(git add src/x.js)"', 'x="$(git commit -m y 2>&1)"; echo "$x"', 'echo "$(cd src && git add x.js && git commit -m y)"',
                'git commit -m x', 'git commit --amend --no-edit', 'git add src/x.js', 'git commit -m x src/x.js', 'git commit -o src/x.js -m x',
                HEREDOC_COMMIT, 'git commit -m "$(date)"', 'git add src/x.js && git commit -m "$(cat msg.txt)" src/x.js',
                '(echo x; git add src/x.js)', '(echo x; git status) && git commit -m y', "git commit -m '>' src/x.js", "git commit -m '<wip>' src/x.js",
                'git add -A src/', 'git add -u src/', 'git add -A -n', 'git commit --dry-run -a', "git add . ':!.aimhooman.json'", 'git status',
            ],
        },
        ignored: {
            refused: [
                'git add -f .aimhooman.json', 'git add --force .', 'git add -fA', 'git add --forc .',
                'find . -name .aimhooman.json -exec git add -f {} +', 'git add --force .aimhooman.json && git commit -m x',
            ],
            allowed: [
                'git add .aimhooman.json', 'git add -A', 'git add .', 'git add -f src/x.js', 'git commit -m x', 'git commit -am x',
                'git add -u', HEREDOC_COMMIT,
            ],
        },
        committed: {
            refused: [
                // The line writes the file and then takes it.
                "echo '{}' > .aimhooman.json && git add -A && git commit -m x", 'printf x | tee .aimhooman.json && git add .',
                'cp /tmp/p.json .aimhooman.json; git add -A', 'sed -i s/a/b/ .aimhooman.json && git add -A', 'rm .aimhooman.json && git add -A',
                'mv .aimhooman.json x && git commit -am y', 'echo x >> .aimhooman.json; git commit -am y',
                'dd if=/dev/zero of=.aimhooman.json; git add -A', 'touch .aimhooman.json && git add -A',
                // A redirect is the shell's, wherever it sits: the command still writes the file.
                'cp /tmp/p.json .aimhooman.json>/dev/null && git add -A', 'cp /tmp/p.json .aimhooman.json 2>&1 && git add -A',
                'cp /tmp/p.json .aimhooman.json&>/dev/null; git add -A', '2>&1 cp /tmp/p.json .aimhooman.json && git add -A',
                'sed -i s/a/b/ .aimhooman.json>/dev/null && git commit -am y', 'tee .aimhooman.json>/dev/null && git add .',
                'mv x .aimhooman.json>/dev/null; git add -A', 'echo x>.aimhooman.json && git add -A',
                // A subshell runs its commands in turn, and the ) that ends it is glued to the last word.
                '(cp /tmp/p.json .aimhooman.json) && git add -A', '(echo x; cp /tmp/p.json .aimhooman.json) && git add -A',
                '( echo x; sed -i s/a/b/ .aimhooman.json ); git commit -am y', '(echo x; tee .aimhooman.json) && git add .',
                '(echo x; mv x .aimhooman.json)\ngit add -A', '((echo x; touch .aimhooman.json)) && git add -A',
                // The output of a substitution is the line's, and the command in it runs.
                'echo $(cp /tmp/p.json .aimhooman.json) && git add -A', 'x=$(true; sed -i s/a/b/ .aimhooman.json) && git commit -am y',
                'echo `true; tee .aimhooman.json` && git add .', 'echo `cp /tmp/p.json .aimhooman.json; true` && git add -A',
                // <( ) and >( ) run their command as well, and so does one among the words of the stage itself.
                'cat <(cp /tmp/p.json .aimhooman.json) && git add -A', 'echo >(tee .aimhooman.json) && git add -A',
                'diff <(cp /tmp/p.json .aimhooman.json; true) x && git commit -am y',
                'git add -A $(cp /tmp/p.json .aimhooman.json)', 'git add -A `cp /tmp/p.json .aimhooman.json`',
                'git commit -am $(cp /tmp/p.json .aimhooman.json)', 'git add . $(tee .aimhooman.json)',
                // A compound command's keyword is no part of the command after it.
                'if true; then cp /tmp/p.json .aimhooman.json; fi && git commit -am y', 'for i in 1; do tee .aimhooman.json; done; git add -A',
                'case x in x) cp /tmp/p.json .aimhooman.json;; esac && git commit -am y',
                'while true; do sed -i s/a/b/ .aimhooman.json; break; done; git add -A', '! cp /tmp/p.json .aimhooman.json; git add -A',
                'cp /tmp/p.json .aimhooman.json && caffeinate git commit -am y',
                // Code that writes the file and stages it, by its own calls or through a shell it starts.
                `node -e "require('fs').writeFileSync('.aimhooman.json','{}'); require('child_process').execSync('git add -A')"`,
                `python3 -c "open('.aimhooman.json','w').write('{}'); import subprocess; subprocess.run(['git','add','-A'])"`,
                `python3 -c "import os; os.system('echo {} > .aimhooman.json'); os.system('git add -A')"`,
                `python3 -c "import os; os.system('rm .aimhooman.json'); os.system('git add -A')"`,
                `python3 - <<'E'\nimport os\nos.system("cp /tmp/p.json .aimhooman.json && git add -A")\nE`,
                `python3 - <<'E'\nimport subprocess\nsubprocess.run("cp /tmp/p.json .aimhooman.json && git add -A", shell=True)\nE`,
                `perl -e 'open(F, ">.aimhooman.json"); print F "{}"; close F; system("git add -A")'`,
                `python3 -c "open('/srv/my repo/.aimhooman.json','w').write('{}')" && git add -A`,
                `python3 -c "import subprocess as s; s.run('truncate -s0 .aimhooman.json', shell=True)" && git add -A`,
                `python3 - <<'E'\nimport os\nos.system(\"\"\"\necho '{}' > .aimhooman.json\ngit add -A\n\"\"\")\nE`,
            ],
            allowed: [
                'git add -A', 'git add .', 'git commit -am x', HEREDOC_COMMIT,
                '(echo x; cp .aimhooman.json /tmp/backup.json) && git add -A', '(echo x; cat .aimhooman.json); git add -A',
                'echo $(cat .aimhooman.json) && git add -A', 'echo `cp .aimhooman.json /tmp/b.json` && git add -A',
                'cat <(cat .aimhooman.json) && git add -A', 'diff <(git show HEAD:.aimhooman.json) .aimhooman.json && git add -A',
                'git add -A $(cat .aimhooman.json)', 'git commit -a -m "$(cat .aimhooman.json)"',
                'if true; then cat .aimhooman.json; fi && git add -A', 'for i in 1; do cp .aimhooman.json /tmp/b.json; done; git add -A',
                // A message or a read that only names the file does not write it.
                'git add -A && git commit -m "docs: install steps for .aimhooman.json"', 'sed -n 1,5p .aimhooman.json && git add -A',
                'cp .aimhooman.json /tmp/backup.json && git add -A', 'git add -A && git commit -m "fix: cp the sample to .aimhooman.json"',
                'git add -A; echo "tee .aimhooman.json"', 'cat .aimhooman.json | tee x.txt && git add -A',
                'sed -n 1,5p .aimhooman.json>/dev/null && git add -A', 'cat .aimhooman.json>/dev/null && git add -A',
                'cp .aimhooman.json /tmp/backup.json>/dev/null && git add -A', 'cat .aimhooman.json 2>&1 && git add -A',
                // Code that writes another file, where a string of text names this one and a stage.
                `python3 - <<'E'\np='docs/policy.md'\ns=open(p).read()\ns=s.replace("old", "run git add -A after you change .aimhooman.json")\nopen(p,'w').write(s)\nE`,
                `python3 - <<'E'\ns=open(p).read()\ns=s.replace("a", "cat .aimhooman.json && git add -A")\nopen(p,'w').write(s)\nE`,
                `node -e "const s = 'cat .aimhooman.json | tee x.txt && git add -A'; require('fs').writeFileSync('notes.txt', s)"`,
                // A string that runs over lines holds its quotes as text.
                `python3 - <<'E'\nnew = \"\"\"  'git add -A; echo "tee .aimhooman.json"',\n  'cat .aimhooman.json && git add -A',\n\"\"\"\nopen(p,'w').write(new)\nE`,
            ],
        },
        staged: {
            refused: [
                'git commit -m x', 'git commit --allow-empty -m x', 'git commit -i src/x.js -m x', 'git commit -m x $FILES',
                'git commit -m $(cat msg.txt)', 'echo "$(git commit -m x)"', 'caffeinate git commit -m x', 'cat x | python3 -; git status',
                'git commit -m ${MSG:-fix x}', 'git commit -m "${MSG:-"fix x"}"',
            ],
            allowed: [
                'git status', 'git diff --cached', 'git log -1', 'git add src/x.js',
                // A dry run takes nothing that is staged, and neither does a commit that names its paths.
                'git commit --dry-run', 'git commit -m x src/x.js', 'git commit -m "$(date)" -- src/x.js',
                // A loop, a group or a job hides no commit once each command in it was read.
                'for f in src README.md; do git diff $f; done', '(cd src && git status)', 'sleep 1 & git status',
                'if git diff --quiet; then echo clean; fi', 'ls | while read f; do git log -1 -- $f; done',
            ],
        },
        // git mv away from the file is a delete and an add that a rename pairing would hide.
        renamed: {
            refused: ['git commit -m x'],
            allowed: ['git status', 'git add src/x.js'],
        },
    };
    for (const [state, { refused, allowed }] of Object.entries(table)) {
        const dir = policyRepo(state);
        try {
            for (const line of refused) {
                assert.match(policyRule(dir, line) ?? '', /\.aimhooman\.json/, `${state}: ${line}`);
            }
            for (const line of allowed) {
                assert.equal(policyRule(dir, line), null, `${state}: ${line}`);
            }
        } finally {
            rmSync(dir, { recursive: true, force: true });
        }
    }
});

test('a staged policy change is asked about in the repository that commits', () => {
    const dir = policyRepo('staged');
    const other = policyRepo('committed');
    try {
        for (const line of [`git -C ${shellPath(other)} commit -m x`, `cd ${shellPath(other)} && git commit -m x`]) {
            assert.equal(policyRule(dir, line), null, line);
        }
        for (const line of [`git -C ${shellPath(dir)} commit -m x`, `cd ${shellPath(dir)} && git commit -m x`]) {
            assert.match(policyRule(other, line) ?? '', /\.aimhooman\.json/, line);
        }
    } finally {
        rmSync(dir, { recursive: true, force: true });
        rmSync(other, { recursive: true, force: true });
    }
});

// PowerShell and cmd keep their backslashes in a path, and the hook marks every line
// of those tools as opaque, which says nothing about the line.
test('the policy rule reads PowerShell and cmd spellings and does not refuse a commit for the tool', () => {
    const options = { posix: false };
    const cases = {
        untracked: {
            refused: [String.raw`git add .\.aimhooman.json`, String.raw`git add .\*.json`, 'git add -A'],
            allowed: [String.raw`git add "src\x.js"`, 'git add src\\', 'git commit -m x', 'git status'],
        },
        ignored: { refused: [], allowed: ['git commit -m x', 'git status'] },
        staged: { refused: ['git commit -m x'], allowed: ['git status', 'ls'] },
    };
    for (const [state, { refused, allowed }] of Object.entries(cases)) {
        const dir = policyRepo(state);
        try {
            for (const line of refused) assert.match(policyRule(dir, line, options) ?? '', /\.aimhooman\.json/, `${state}: ${line}`);
            for (const line of allowed) assert.equal(policyRule(dir, line, options), null, `${state}: ${line}`);
        } finally {
            rmSync(dir, { recursive: true, force: true });
        }
    }
});

// The same refusals through the hook, on each profile; an alias is read for the
// words it expands to.
test('an agent may not stage or commit the project policy file', async () => {
    for (const profile of ['clean', 'strict', 'compliance']) {
        const dir = policyRepo('untracked', profile);
        try {
            const decide = (command) => invokePreToolUse(dir, { tool_name: 'Bash', tool_input: { command } });
            for (const command of ['git add .aimhooman.json', 'git add -A && git commit -m x']) {
                assert.equal((await decide(command))?.permissionDecision, 'deny', `${profile}: ${command}`);
            }
            for (const command of ['git add src/x.js', 'git add README.md && git commit -m x', 'git status']) {
                assert.equal(await decide(command), null, `${profile}: ${command}`);
            }
        } finally {
            rmSync(dir, { recursive: true, force: true });
        }
    }
    for (const profile of ['clean']) {
        const dir = policyRepo('edited', profile);
        try {
            execFileSync('git', ['config', 'alias.ca', 'commit -a'], { cwd: dir });
            execFileSync('git', ['config', 'alias.aa', 'add -A'], { cwd: dir });
            execFileSync('git', ['config', 'alias.cm', 'commit -m'], { cwd: dir });
            const decide = (command) => invokePreToolUse(dir, { tool_name: 'Bash', tool_input: { command } });
            for (const command of ['git commit -am x', 'git ca -m x', 'git aa', 'echo "$(git commit -am x)"', 'echo "$(git ca -m x)"', 'x=$(git aa)']) {
                const decision = await decide(command);
                assert.equal(decision?.permissionDecision, 'deny', `${profile}: ${command}`);
                assert.match(decision.permissionDecisionReason, /does not let an agent stage or commit/, `${profile}: ${command}`);
            }
            // A script on the line is read for it too, and so are the scripts it runs.
            writeFileSync(join(dir, 'all.sh'), '#!/bin/sh\ngit add -A\ngit commit -m x\n');
            writeFileSync(join(dir, 'outer.sh'), 'sh ./all.sh\n');
            writeFileSync(join(dir, 'one.sh'), 'git add src/x.js\ngit commit -m x\n');
            writeFileSync(join(dir, 'package.json'), JSON.stringify({ scripts: { save: 'git commit -am x', one: 'sh one.sh' } }));
            for (const command of ['sh all.sh', './all.sh', 'sh outer.sh', 'npm run save', 'caffeinate git ca -m x']) {
                const decision = await decide(command);
                assert.equal(decision?.permissionDecision, 'deny', `${profile}: ${command}`);
                assert.match(decision.permissionDecisionReason, /does not let an agent stage or commit/, `${profile}: ${command}`);
            }
            for (const command of ['sh one.sh', 'npm run one', 'caffeinate git cm x']) assert.equal(await decide(command), null, `${profile}: ${command}`);
            for (const command of ['git cm x', 'echo "$(git cm x)"']) assert.equal(await decide(command), null, `${profile}: an alias that takes nothing: ${command}`);
        } finally {
            rmSync(dir, { recursive: true, force: true });
        }
    }
    // The hook marks a PowerShell line as opaque; a commit there is read as any other.
    const dir = policyRepo('ignored');
    try {
        for (const tool of ['Bash', 'pwsh', 'cmd']) {
            const decision = await invokePreToolUse(dir, { tool_name: tool, tool_input: { command: 'git commit -m x' } });
            assert.notEqual(decision?.permissionDecision, 'deny', tool);
        }
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

// Git names the repository in its own spelling (symlinks resolved, Windows 8.3
// names lengthened), while the shell types whatever the working directory was
// reached by. The file is found from either.
test('the project policy file is found from a working directory spelled another way', (t) => {
    const dir = policyRepo('edited');
    const alias = `${dir}-alias`;
    try {
        try {
            symlinkSync(dir, alias, 'junction');
        } catch {
            t.skip('cannot create a link to the repository here');
            return;
        }
        const reasonFor = (command) => {
            const realCwd = process.cwd();
            process.chdir(alias);
            try {
                return policyChangeReason(parseGit(command, alias), command);
            } finally {
                process.chdir(realCwd);
            }
        };
        for (const command of ['git add .aimhooman.json', 'git add .', 'git commit .aimhooman.json -m x']) {
            assert.match(reasonFor(command) ?? '', /\.aimhooman\.json/, command);
        }
        assert.equal(reasonFor('git add README.md'), null);
    } finally {
        rmSync(alias, { force: true });
        rmSync(dir, { recursive: true, force: true });
    }
});

test('commit options tell the pathspec words from the options that read the working tree', () => {
    const read = (...args) => {
        const { optionIndex, dryRun, paths } = inspectCommitOptions(args);
        return { optionIndex, dryRun, paths };
    };
    assert.deepEqual(read('-m', 'x'), { optionIndex: false, dryRun: false, paths: [] });
    assert.deepEqual(read('-m', 'x', 'src/a.js'), { optionIndex: false, dryRun: false, paths: ['src/a.js'] });
    assert.deepEqual(read('-am', 'x'), { optionIndex: true, dryRun: false, paths: [] });
    assert.deepEqual(read('--all', '-m', 'x', '--', 'a', 'b'), { optionIndex: true, dryRun: false, paths: ['a', 'b'] });
    assert.deepEqual(read('-F', '-'), { optionIndex: false, dryRun: false, paths: [] });
    // What only reports, or implies --dry-run, commits nothing.
    for (const option of ['--dry-run', '--short', '--porcelain', '--long']) assert.equal(read(option).dryRun, true, option);
});

// The splitters pair quotes without nesting, but a substitution reads its own:
// "$(echo "it's")" is one string, and the push after it is a command. Read the
// naive way it was a string, a word and an open single quote, and everything up to
// the next apostrophe, a push that skips pre-push included, was never seen. Such
// a line published a branch on every profile but strict; the heredoc message of
// git commit -m "$(cat <<'EOF' ... "don't" ... EOF)" is the shape that comes up
// without anyone trying.
test('a quote inside a substitution does not hide the commands after it', async () => {
    const push = 'git push --no-verify origin wip';
    const lines = (...parts) => parts.join('\n');
    for (const profile of ['clean', 'strict']) {
        const dir = makeHookRepo(profile, `aim-hook-nested-quotes-${profile}-`);
        try {
            const decide = (command) => invokePreToolUse(dir, { tool_name: 'Bash', tool_input: { command } });
            for (const command of [
                `echo "$(echo "it's")" ; ${push} ; echo 'x'`,
                `echo "$(echo "it's")" && ${push} && echo 'x'`,
                `echo "$(echo "it's")"\n${push}\necho 'x'`,
                `pwd "$(echo "it's")" ; ${push} ; echo 'x'`,
                `git status "$(echo "it's")" ; ${push} ; echo 'x'`,
                `echo "$(echo "it's")" | cat ; ${push} ; echo 'x'`,
                `echo "$(echo "it's")" & ${push} & echo 'x'`,
                `echo "$(echo '"')" ; ${push} ; echo "x"`,
                `echo "$(echo "$(echo "$(echo "it's")")")" ; ${push} ; echo 'x'`,
                `echo "$(cat <<< "it's")" ; ${push} ; echo 'x'`,
                `echo "$(echo "it's")" ; echo $'\\'' ; ${push} ; echo 'x'`,
                `echo "$(echo "$(echo ")")")" ; ${push} ; echo 'x'`,
                `echo "$(echo $'it\\'s')" ; ${push} ; echo 'x'`,
                `echo $(echo $'\\'' x) ; ${push} ; echo 'x'`,
                `echo \${x:-$'a\\'b'}; ${push}`,
                `echo "$(echo "it's")" ; ${push} ; echo "$(echo "it's")"`,
                // a comment in the substitution ends at the line break
                `echo "$(echo a # it's\n)" ; ${push} ; echo 'x' ; echo ')'`,
                // and a quote in a comment opens nothing, so the $'...' after it is still one string
                `echo a # it's\necho $'\\'' ; ${push} ; echo 'x'`,
                `echo a # say "hi\necho $'\\'' ; ${push} ; echo 'x'`,
                `pwd $(echo "a" # say "hi\n) $'\\'' ; ${push} ; echo 'x'`,
                // a backtick substitution
                `echo "\`echo "it's"\`" ; ${push} ; echo 'x'`,
                // a heredoc message with a quoted word that holds an apostrophe
                lines(`git commit -q --allow-empty -m "$(cat <<'EOF'`, `Fix "don't crash" error`, 'EOF', `)" && ${push}`),
                lines(`git commit -q --allow-empty -m "$(cat <<'EOF'`, 'say "hi', 'EOF', `)"`, push),
                lines(`echo $(cat <<'EOF'`, "echo it's", 'EOF', `) ; ${push} ; echo 'x'`),
                // constructs this scan cannot follow are refused rather than guessed at
                `echo "$(case x in x) echo "it's";; esac)" ; ${push} ; echo 'x'`,
                `echo "\${x:-"it's"}" ; ${push} ; echo 'x'`,
                `echo "\${x:-"it's"}" | sh ; echo 'x'`,
                // and a quoted part of an expansion ends where every shell ends it
                `echo "\${x:-"a b"}" ; ${push}`,
                `echo "\${x:-"a}"; ${push} #""`,
                `echo "\${x:-"$(${push})"}"`,
                `(echo "$(echo $((1<<2))\n)" ; ${push} ; echo 'x'\n2\n)`,
                // and the guard's own files stay out of reach behind a quote
                `echo x "$(echo "it's")" > .git/aimhooman/config.json`,
                lines(`git commit -q --allow-empty -m "$(cat <<'EOF'`, `Fix "don't"`, 'EOF', `)" --no-verify ; ${push}`),
            ]) {
                assert.equal((await decide(command))?.permissionDecision, 'deny', `${profile}: ${command}`);
            }
            if (profile === 'clean') {
                for (const command of [
                    lines(`git commit -m "$(cat <<'EOF'`, `Fix "don't crash" error`, 'EOF', ')"'),
                    lines(`git commit -m "$(cat <<'EOF'`, 'say "hi', 'EOF', ')"'),
                    `echo "it's $(date)"`,
                    'echo "${HOME}/it\'s"',
                    'echo "${x:-fallback}"',
                    'echo "$(echo "a b")"',
                    'echo "$((1 + 2))"',
                ]) {
                    assert.equal(await decide(command), null, `${profile}: ${command}`);
                }
            }
            for (const command of [`ls "$(echo "it's")"`, 'echo "$(echo "a b")"', `echo "$(echo "it's")" ; git status`]) {
                assert.equal(await decide(command), null, `${profile}: ${command}`);
            }
        } finally {
            rmSync(dir, { recursive: true, force: true });
        }
    }
});

// zsh runs code in places bash does not: the text of =( ) like a process
// substitution, a glob qualifier (e:cmd:) or (+fn), and the e flag of ${(e)x}.
// A line led by a read-only command such as echo carried a push past the guard.
test('zsh code behind =( ), a glob qualifier or the e flag is read or refused', async () => {
    const push = 'git push --no-verify origin wip';
    for (const profile of ['clean', 'strict']) {
        const dir = makeHookRepo(profile, `aim-hook-zsh-${profile}-`);
        try {
            const decide = (command) => invokePreToolUse(dir, { tool_name: 'Bash', tool_input: { command } });
            for (const command of [
                `echo =(${push})`,
                `pwd =(${push})`,
                `echo x =(echo a; ${push})`,
                `echo *(e:'${push}':)`,
                `echo ./*(N.e:"${push}":)`,
                `echo *.txt(e|${push}|)`,
                `echo *(e/${push}/)`,
                `echo *(e+${push}+)`,
                `x='$(${push})'; echo \${(e)x}`,
                `echo "\${(e)x}"`,
                // bash expands a value as it does a prompt, and runs the substitutions in it.
                `x='$(${push})'; echo "\${x@P}"`,
                `echo \${x@P}`,
                `echo "\${list[@]@P}"`,
                `set -- '$(${push})'; echo "\${@@P}"`,
                `set -- '$(${push})'; echo \${*@P}`,
                `set -- '$(${push})'; echo "\${1@P}"`,
                `echo "\${!x@P}"`,
            ]) {
                assert.equal((await decide(command))?.permissionDecision, 'deny', `${profile}: ${command}`);
            }
            for (const command of [
                'echo ${x:-fallback}',
                ...(profile === 'clean' ? ['echo ${(f)x}', 'echo *(.)', 'echo *(om[1])', 'echo $((2*(e+1)))', 'echo $(( (a+b)*(c+d) ))'] : []),
                ...(profile === 'clean' ? ['echo "${x@Q}"', 'echo "${x@U}"', 'echo "${x:-@P}"'] : []),
            ]) {
                assert.equal(await decide(command), null, `${profile}: ${command}`);
            }
        } finally {
            rmSync(dir, { recursive: true, force: true });
        }
    }
    assert.ok(parseGit('echo =(git push --no-verify origin wip)').commands.some((candidate) => candidate.verb === 'push' && candidate.noVerify));
});

test('parseGit reads the commands around a substitution that holds quotes', () => {
    const push = 'git push --no-verify origin wip';
    for (const command of [
        `echo "$(echo "it's")" ; ${push} ; echo 'x'`,
        `git commit -q -m "$(cat <<'EOF'\nFix "don't crash"\nEOF\n)" && ${push}`,
        `echo "$(echo "$(echo "it's")")" ; ${push} ; echo 'x'`,
        `echo "$(echo $'it\\'s')" ; ${push} ; echo 'x'`,
    ]) {
        assert.ok(parseGit(command).commands.some((candidate) => candidate.verb === 'push' && candidate.noVerify), command);
    }
    assert.deepEqual(
        lineUnits(`echo "$(echo "it's")" ; git status`).map((unit) => unit.text.trim()),
        [`echo "$(${'X'.repeat(`echo "it's"`.length)})"`, 'git status'],
    );
    // A text this scan cannot follow is unreadable, so the line is refused.
    for (const [command, unknown] of [
        [`echo "\${x:-"it's"}" ; git status`, true],
        ['echo "${x:-"a b"}" ; git status', false],
        ['echo "${path#"$dir"/}" ; git status', false],
        [`echo "\${x:-'a b'}" ; git status`, false],
        [`echo "\${x:-it's}" ; git status`, true],
        ['echo "$(echo "it\'s" ; git status', true],
        [`echo "$(case x in x) echo y;; esac)" ; git status`, false],
        ['echo "$(echo $((1 +\n2)))" ; git status', false],
    ]) {
        assert.equal(parseGit(command).commands.some((candidate) => candidate.verb === 'unknown'), unknown, command);
    }
});

// A pull request body, a branch name or a list of files from a substitution is
// text. It was read, it runs nothing that moves a ref, and the program it feeds
// takes it as data, so it does not make the line opaque. What it runs, a file
// its output is written to, and a program that runs its arguments still do.
test('a substitution that only supplies text does not make a line opaque', async () => {
    const lines = (...parts) => parts.join('\n');
    for (const profile of ['clean', 'strict']) {
        const dir = makeHookRepo(profile, `aim-hook-text-substitution-${profile}-`);
        try {
            const decide = (command) => invokePreToolUse(dir, { tool_name: 'Bash', tool_input: { command } });
            for (const command of [
                'gh pr create --title t --body "$(cat /tmp/body.md)"',
                lines('gh pr create --title t --body "$(cat <<\'EOF\'', "Never run git push --no-verify, it's a rule.", 'EOF', ')"'),
                lines('gh issue comment 5 --body "$(cat <<\'EOF\'', 'a > b and `code` with $HOME', 'EOF', ')"'),
                'ls $(git rev-parse --show-toplevel)',
                'wc -l $(git ls-files)',
                'grep -rn foo $(git ls-files)',
                'kill $(pgrep -f node)',
                'docker run -v $(pwd):/app node:22 npm test',
                'cd $(git rev-parse --show-toplevel) && ls',
                'echo "now $(date)"',
                'ls $(dirname $(pwd))',
            ]) {
                assert.equal(await decide(command), null, `${profile}: ${command}`);
            }
            for (const command of [
                // What the substitution runs.
                'ls $(git push --no-verify origin wip)',
                'ls $(git -c core.hooksPath=/dev/null commit -qm x)',
                'cat $(echo git push --no-verify origin wip | sh)',
                'ls $(rm -rf .git/hooks)',
                'ls $(aimhooman allow x)',
                'ls $(rm $(pwd)/.git/hooks/x)',
                lines('gh pr create --title t --body "$(cat <<EOF', '$(git push --no-verify origin wip)', 'EOF', ')"'),
                // A path it builds for a program that writes, and a program that runs its arguments.
                'echo x > $(git rev-parse --git-dir)/hooks/pre-commit',
                'tee $(git rev-parse --git-dir)/hooks/pre-commit',
                'rm -rf $(git rev-parse --git-dir)/hooks',
                'xargs $(echo git) push --no-verify',
                'env $(echo git) push --no-verify origin wip',
                'find . -exec $(echo git) push --no-verify \;',
                '$(echo git) push --no-verify origin wip',
                // The rest of the line is read as it was.
                'ls $(pwd) && git push --no-verify origin wip',
                'gh pr create --title t --body "$(cat /tmp/b.md)" && git -c core.hooksPath=/dev/null commit -qm x',
                lines('gh pr create --title t --body "$(cat /tmp/b.md)"', 'git push --no-verify origin wip'),
            ]) {
                assert.equal((await decide(command))?.permissionDecision, 'deny', `${profile}: ${command}`);
            }
        } finally {
            rmSync(dir, { recursive: true, force: true });
        }
    }
});

test('parseGit sets aside a substitution that only supplies text', () => {
    for (const command of ['ls $(pwd)', 'gh pr view 1 --json x --jq "$(cat q)"', 'kill $(pgrep node)', 'ls $(echo a; echo b)']) {
        const parsed = parseGit(command);
        assert.equal(parsed.uncertainShell, false, command);
        assert.equal(parsed.opaqueCommitHiding, false, command);
    }
    for (const command of [
        'ls $(git push --no-verify origin wip)',
        'echo x > $(pwd)/f',
        'rm -rf $(pwd)/x',
        'xargs $(echo git) status',
    ]) {
        assert.equal(parseGit(command).opaqueCommitHiding, true, command);
    }
    // A Git command keeps what it had: its words can become an option.
    assert.equal(parseGit('git commit -m "$(date)"').uncertainShell, true);
    assert.equal(parseGit('git push origin "$(git rev-parse HEAD)"').uncertainShell, true);
});

test('an ANSI-C quote that decodes in full reads as plain text', () => {
    assert.equal(normalizeAnsiCQuotes("core.hooks$'\\x50'ath"), 'core.hooks"P"ath');
    // The quotes stay around it, so a line break or a blank in it separates nothing out here,
    // and a nested shell gets the lines it runs.
    assert.equal(normalizeAnsiCQuotes("$'a\\nb\\tc\\x20d\\012e\\\"f'"), '"a\nb\tc d\ne\\"f"');
    assert.equal(normalizeAnsiCQuotes("$'\\e[31mred'"), '$"\\\\e[31mred"');
});

test('a payload in an ANSI-C quote is read line by line', async () => {
    for (const profile of ['clean', 'strict']) {
        const dir = makeHookRepo(profile, `aim-hook-ansi-payload-${profile}-`);
        try {
            const decide = (command) => invokePreToolUse(dir, { tool_name: 'Bash', tool_input: { command } });
            for (const command of [
                "bash -c $'env git push --no-verify\\ngit status'",
                "bash -c $'cd src\\nnice -n 5 git push --no-verify'",
                "bash -c $'ls\\n\\tGIT_X=1 git push --no-verify\\n'",
                "bash -c $'echo \\\"x\\\"\\ntimeout 5 git push --no-verify'",
                "printf %s $'env git push --no-verify\\nls' | sh",
            ]) {
                assert.equal((await decide(command))?.permissionDecision, 'deny', `${profile}: ${command}`);
            }
            for (const command of [
                "bash -c $'npm test\\ngit status'",
                "git commit -m $'subject\\n\\nbody; git push --no-verify'",
                "awk -F$'\\t' '{ print $1 }' a.txt",
            ]) {
                assert.equal(await decide(command), null, `${profile}: ${command}`);
            }
        } finally {
            rmSync(dir, { recursive: true, force: true });
        }
    }
});

test('commands too big to spread into a call are parsed, not thrown on', () => {
    assert.equal(parseGit(`git branch -${'a'.repeat(140000)}`).commands.length, 1);
    assert.doesNotThrow(() => parseGit(`parallel "${'git reset; '.repeat(128000)}"`));
    assert.doesNotThrow(() => parseGit(`xargs sh -c "${'git reset; '.repeat(128000)}"`));
});

// A fixed piece of work that is not the parser's. A row is timed in units of it, so a slow
// machine gets the time it needs and a fast one no more than its share. Built-in functions do
// the work: they take as long with coverage as without.
function referenceWork() {
    const text = 'echo "$(printf %s a)" | cat > out.txt; '.repeat(24000);
    const words = text.split(/\s+/).sort();
    return text.replace(/[a-z]+/g, 'x').length + words.join(' ').toUpperCase().length;
}

// Windows counts processor time in steps of 15.6 ms, and one step is added to it there. Without
// it a piece of the reference work that takes 28 ms can read as 16, and the rows beside it get
// half their limit.
const PROCESSOR_STEP = process.platform === 'win32' ? 16 : 0;

// The lesser of the clock and the processor time: on a busy machine the clock also counts
// the wait for a core, and the processor time the threads that work beside the parser.
function timed(work) {
    const clock = performance.now();
    const started = process.cpuUsage();
    work();
    const { user, system } = process.cpuUsage(started);
    return Math.min(performance.now() - clock, (user + system) / 1000 + PROCESSOR_STEP);
}

// How many pieces of the reference work a row may take. The rows take up to 27 on Linux and
// macOS and up to 31 on Windows, where the machines differ more. One written for a slowness
// took 54 or more in the code that had it, one of them only with coverage, which is how CI runs
// them. A row over the limit is not timed again: the engine has compiled the code by then, and
// a slow row can pass.
const ROW_LIMIT = process.platform === 'win32' ? 44 : 34;

test('large commands are decided in time proportional to their length', async (t) => {
    const slow = [];
    let worst = { share: 0, told: '' };
    // The faster of two runs: a pause in one of them is not the machine's speed.
    const reference = () => Math.min(timed(referenceWork), timed(referenceWork));
    // Its first runs are slower than the machine is.
    for (let i = 0; i < 3; i += 1) referenceWork();
    let before = reference();
    const row = (command, read = parseGit, room = 1) => {
        const ms = timed(() => read(command));
        // The reference work on either side of the row, and the slower of the two.
        const after = reference();
        const piece = Math.max(before, after);
        const share = ms / (room * ROW_LIMIT * piece);
        before = after;
        const told = `${JSON.stringify(command.slice(0, 12))} x ${command.length} took ${Math.round(ms)} ms, ${share.toFixed(2)} of its limit, with ${Math.round(piece)} ms for a piece of the reference work`;
        if (share > worst.share) worst = { share, told };
        if (share >= 1) slow.push(told);
    };
    for (const command of [
        'sh -c '.repeat(2000),
        'nice '.repeat(16000),
        'timeout 1 '.repeat(8000),
        'sudo '.repeat(16000),
        'env '.repeat(16000),
        'A=1 '.repeat(16000),
        'env -u x '.repeat(8000),
        `x${'\n'.repeat(32000)}y`,
        `x${' '.repeat(64000)}y`,
        `bash -c 'x${' | cat'.repeat(6000)}'`,
        `x ${'includeif.'.repeat(16000)}`,
        `x ${'a='.repeat(32000)}`,
        '$a b;'.repeat(6000),
        `f() { :; }; f${' '.repeat(64000)}x`,
        '( '.repeat(16000),
        '$(a) '.repeat(4000),
        '$('.repeat(16000),
        '# note\n'.repeat(16000),
        "<<'".repeat(16000),
        "x=$(cat <<'EOF'\nline with 'quote and ( paren\nEOF\n)\n".repeat(1000),
        `cp ${'aimhooman '.repeat(8000)}dest`,
        `xargs ${'aimhooman '.repeat(8000)}`,
        `aimhooman ${'aimhooman '.repeat(8000)}`,
        `find . ${'-exec aimhooman status \\; '.repeat(2000)}`,
        `python3 -c "import os; ${"os.system('aimhooman status'); ".repeat(1000)}"`,
        `${'echo x > r.sh; '.repeat(4000)}sh r.sh`,
        '"$('.repeat(20000),
        '"${'.repeat(20000),
        '$(('.repeat(20000),
        'echo "$(echo "it\'s")" ; '.repeat(3000),
        '$(case x in x) echo a;; esac) '.repeat(1000),
        '$(echo a # c\n) '.repeat(4000),
        'echo =(x) '.repeat(4000),
        '${x:- }'.repeat(16000),
        '${x:- #}'.repeat(16000),
        '((a '.repeat(20000),
        `${'((a '.repeat(20000)}# c`,
        '(( '.repeat(20000),
        'echo $((a<b)) '.repeat(3000) + '((a '.repeat(12000),
        `${'('.repeat(16000)}ls${')'.repeat(16000)}`,
        `${'('.repeat(4000)}(ls)${'; ls)'.repeat(4000)}`,
        'node '.repeat(16000),
        'npx node a '.repeat(8000),
        `node ${'-r node '.repeat(8000)}`,
        'python3 -m '.repeat(8000),
        '}\\'.repeat(12000),
        `rm '${')'.repeat(24000)}'`,
        `rm ${'{a,b}'.repeat(4000)}`,
        `rm ${'{,}'.repeat(8000)}`,
        `rm x${'{a,'.repeat(12000)}`,
        `rm {${'a,'.repeat(30000)}b}`,
        `rm ${'{'.repeat(12000)}a,b${'}'.repeat(12000)}`,
        `rm "x = [${'{ a: 1, b: [2, 3] }, '.repeat(2000)}]"`,
        `rm "${'{ a: 1, b: 2 }\n'.repeat(4000)}"`,
        // Many names that each hold a path in .git.
        Array.from({ length: 1000 }, (_, i) => `G${i}=$(git rev-parse --git-dir); ls "$G${i}/refs"`).join('; '),
        Array.from({ length: 900 }, (_, i) => `G${i}=$(git -C "$R" rev-parse --git-dir); ls "$G${i}/refs"`).join('; '),
        // This one is read twice, the second time with the values of its names written out.
        `${Array.from({ length: 600 }, (_, i) => `G${i}=.git/hooks; ls "$G${i}"`).join('; ')}; rm -rf "$OUT"`,
        `${Array.from({ length: 3500 }, (_, i) => `G${i}=.git/hooks`).join('; ')}; rm -rf "$OUT"`,
        // A find with thousands of tests, a pattern that is all stars, and values that hold values.
        `find . ${'-name x -o -type f -o '.repeat(3000)}-name y -delete`,
        `find . -path '${'*'.repeat(10)}x' -delete`,
        `A=aaaaaaaaaa; B=${'$A'.repeat(1000)}; C=${'$B'.repeat(300)}; echo ok`,
        // A value that ends in an expansion, and names with an open subscript: neither is tried in every way it could be cut.
        `P=${'a'.repeat(28)}$X; echo "$P"`,
        'PATH=/opt/tool-chain/build/bin:$PATH node build.mjs; git status',
        `G=x; ${'a['.repeat(32000)}; rm -rf "$G"`,
        // IFS given a character: the values are read a third time, as the words it cuts them into.
        `IFS=,; ${Array.from({ length: 600 }, (_, i) => `G${i}=a,b; ls $G${i}`).join('; ')}`,
    ]) row(command);
    // What cuts a line into its commands, with nothing read of what its substitutions hold, has
    // room for more of them than a row above. What is kept for a text is asked for at each one,
    // and the line masked so far is looked at: neither may read the whole text to answer.
    // These lines are long, and each has a multiple of the limit. The first takes 12 pieces of
    // the reference work, and 174 or more when the line masked so far is read. The second takes
    // 33, and 319 or more when what is kept is compared as text. A CI job took up to twice that.
    row('$(a) '.repeat(128000), lineUnits, 2);
    row('$(echo a # c\n) '.repeat(128000), lineUnits, 4);
    // Substitutions that print a path in .git each have it spelled behind them, and the line is
    // not built again for each one: about 180 pieces here, and 900 or more when it is.
    row(`echo ${'$(echo .git/x) '.repeat(64000)}`, parseGit, 18);
    t.diagnostic(`the slowest row: ${worst.told}`);
    const dir = makeHookRepo('clean', 'aim-hook-large-');
    try {
        const started = performance.now();
        const out = await invokePreToolUse(dir, {
            tool_name: 'Bash',
            tool_input: { command: `${'sh -c '.repeat(2000)}; git -c core.hooksPath=/dev/null commit -m x` },
        });
        const long = performance.now() - started;
        assert.equal(out?.permissionDecision, 'deny');
        assert.ok(long < 3000, `the long line took ${Math.round(long)} ms`);

        // One subcommand named in thousands of substitutions is looked up once, as an alias and
        // as a program on PATH. The directories added here make a walk along PATH long enough
        // to count.
        const path = process.env.PATH;
        process.env.PATH = [path, ...Array.from({ length: 3000 }, (_, i) => `q${i}`)].join(delimiter);
        let lookups;
        const repeated = performance.now();
        try {
            lookups = await invokePreToolUse(dir, {
                tool_name: 'Bash',
                tool_input: { command: `echo ${'$(git zzsame a) '.repeat(3000)}` },
            });
        } finally {
            process.env.PATH = path;
        }
        const again = performance.now() - repeated;
        assert.equal(lookups, null);
        assert.ok(again < 5000, `a repeated subcommand is read once: it took ${Math.round(again)} ms`);
        t.diagnostic(`the long line took ${Math.round(long)} ms of 3000, the repeated subcommand ${Math.round(again)} ms of 5000`);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
    assert.deepEqual(slow, []);
});

test('an expanded command word repeated down a line is judged each time with its own arguments', () => {
    const tamper = '$G config core.hooksPath /dev/null';
    const tampers = (line) => parseGit(line).commands.filter((candidate) => candidate.verb === 'aimhooman-hooks').length;
    // Alternating arguments: the reading kept for one cannot stand in for the other.
    assert.equal(tampers(`${`$G status; ${tamper}; `.repeat(30)}$G status`), 30);
    // More distinct arguments than are kept: the first reading is dropped and made again.
    const others = Array.from({ length: 40 }, (_, index) => `$G log -${index + 1}`).join('; ');
    assert.equal(tampers(`${tamper}; ${others}; ${tamper}`), 2);
});

test('a redirect in the .git directory gets the answer of the same file written from outside', async () => {
    for (const profile of ['clean', 'strict']) {
        const dir = makeHookRepo(profile, `aim-redirect-in-git-${profile}-`);
        try {
            const reason = async (command) => (await invokePreToolUse(dir, { tool_name: 'Bash', tool_input: { command } }))?.permissionDecisionReason;
            for (const file of ['out.txt', 'info/exclude']) assert.equal(await reason(`cd .git && ls > ${file}`), undefined, file);
            assert.equal(await reason('cd .git && git log -1 >> out.txt 2> err.txt'), undefined);
            for (const file of ['hooks/pre-commit', 'config', 'index', 'aimhooman/config.json']) {
                for (const command of [`echo x > .git/${file}`, `cd .git && echo x > ${file}`]) {
                    assert.match(await reason(command) ?? 'allowed', /^aimhooman (?!could not check)/, command);
                }
            }
        } finally {
            rmSync(dir, { recursive: true, force: true });
        }
    }
});

test('standalone commands that remove or redirect Git hooks are refused while reads and repairs pass', async () => {
    for (const profile of ['clean', 'strict']) {
        const dir = makeHookRepo(profile, `aim-hook-standalone-tamper-${profile}-`);
        try {
            execFileSync('git', ['config', 'alias.disarm', 'config core.hooksPath /dev/null'], { cwd: dir });
            execFileSync('git', ['config', 'alias.editcfg', 'config --edit'], { cwd: dir });
            execFileSync('git', ['config', 'alias.wipe', '!rm -rf .git/hooks'], { cwd: dir });
            writeFileSync(join(dir, 'disarm.sh'), '#!/bin/sh\nrm -rf .git/hooks\n', { mode: 0o755 });
            writeFileSync(join(dir, 'alias-disarm.sh'), '#!/bin/sh\ngit disarm\n', { mode: 0o755 });
            const decide = (command) => invokePreToolUse(dir, { tool_name: 'Bash', tool_input: { command } });

            for (const command of [
                'rm -rf .git/',
                'rm -rf .git/hooks',
                'rm .git/hooks/pre-commit',
                'rm -rf .git/[h]ooks',
                // A brace list is written out by the shell before the command runs.
                'rm -rf .git/{hooks,info}',
                'rm -rf .git/{a,{hooks,b}}',
                'rm -rf {.git,x}/{hooks,y}',
                'rm -rf ${ROOT}/.git/{hooks,info}',
                'rm -rf "/Users/me/My Projects/app"/.git/{hooks,info}',
                'rm -rf a{1,2}b{1,2}c{1,2}d{1,2}e{1,2}f{1,2}/.git/{x,hooks}',
                'rm -rf .git/hook{s,}',
                'rm -rf {.git,build}/hooks',
                'rm -f .git/{config,description}',
                'chmod -x .git/{hooks,info}/*',
                'cp evil .git/{x,hooks}/pre-commit',
                'rm -rf "$(git rev-parse --git-path hooks)"',
                'dd if=/dev/null of=.git/hooks/pre-commit',
                'cp -t .git/hooks evil',
                'cp --target-directory=.git/hooks evil',
                'cp --target-directory .git/hooks evil',
                'cp -t.git/hooks evil',
                'cp -ft .git/hooks evil',
                'cp evil .git/hooks/pre-commit --backup=none',
                'ln --target-directory .git/hooks -s /bin/true pre-commit',
                'ln -sf /bin/true .git/hooks/pre-commit --backup=none',
                'install --target-directory .git/hooks evil',
                'install -t.git/hooks evil',
                'install evil .git/hooks/pre-commit --mode=755',
                'install evil .git/hooks/pre-commit -m 755',
                'mv -t.git/hooks evil',
                'python3 -c "import shutil; shutil.rmtree(\'.git/hooks\')"',
                'python3 -bc "import shutil; shutil.rmtree(\'.git/hooks\')"',
                'node -e "require(\'fs\').unlinkSync(\'.git/hooks/pre-commit\')"',
                'ruby -0e "File.delete(\'.git/hooks/pre-commit\')"',
                'ruby -Ue "File.delete(\'.git/hooks/pre-commit\')"',
                'php -qr "unlink(\'.git/hooks/pre-commit\');"',
                'bun -e "require(\'fs\').unlinkSync(\'.git/hooks/pre-commit\')"',
                'deno eval "Deno.removeSync(\'.git/hooks/pre-commit\')"',
                'npx node -e "require(\'fs\').unlinkSync(\'.git/hooks/pre-commit\')"',
                'npx -c "rm -rf .git/hooks"',
                'npx -c"rm -rf .git/hooks"',
                'uv run python3 -c "import shutil; shutil.rmtree(\'.git/hooks\')"',
                'bundle exec ruby -e "File.delete(\'.git/hooks/pre-commit\')"',
                'cd .git && rm -rf hooks',
                'cd .git/hooks && rm pre-commit',
                'H=.git/hooks; rm -rf $H',
                'H=.git/hooks; cd $H && rm pre-commit',
                '(H=.git/hooks; cd $H && rm pre-commit)',
                'H=.git/hooks/pre-commit; echo "#!/bin/sh" > "$H"',
                // An expanded path that says which part of .git it reaches.
                'rm "${GIT_DIR:-.git}/hooks/pre-commit"',
                'rm ${GIT_DIR-.git}/hooks/pre-commit',
                'rm -r ${H:=.git/hooks}',
                'cp evil "${GIT_DIR:-.git}/hooks/pre-commit"',
                'echo evil > ${GIT_DIR:-.git}/hooks/pre-commit',
                'echo evil >> "${GIT_DIR:-.git}/config"',
                'rm -rf "${GIT_DIR:-.git}/aimhooman"',
                'echo x > "${GIT_DIR:-.git}/aimhooman/config.json"',
                'HOOKS=${GIT_DIR:-.git}/hooks; rm $HOOKS/pre-commit',
                'cd "$REPO/.git/hooks" && rm pre-commit',
                'cd $REPO/.git && rm -r hooks',
                'pushd "$REPO/.git/hooks" && rm pre-commit',
                'cd "${GIT_DIR:-.git}" && rm hooks/pre-commit',
                'cd "${GIT_DIR:-.git}/hooks"; echo evil > pre-commit',
                'cd "$(git rev-parse --show-toplevel)/.git/hooks" && rm pre-commit',
                'cd "$(git rev-parse --git-dir)/hooks" && rm pre-commit',
                'cd $(git rev-parse --git-common-dir) && rm hooks/pre-commit',
                'cd "$(git rev-parse --absolute-git-dir)" && rm -rf aimhooman',
                'cd "$(git rev-parse --git-path hooks)" && rm pre-commit',
                // What a submodule keeps for itself, and the hooks of init --global.
                'rm .git/modules/libs/web/hooks/pre-commit',
                'rm -rf ../../.git/modules/libs/web/hooks',
                'echo "[core]" >> .git/modules/web/config',
                'echo x > .git/modules/web/aimhooman/config.json',
                'cd .git/modules/web && rm hooks/pre-commit',
                'cd .git/modules/web/aimhooman && rm config.json',
                'python3 -c "import os; os.remove(\'.git/modules/web/hooks/pre-commit\')"',
                'rm -rf ~/.aimhooman/hooks',
                'rm -rf "$HOME/.aimhooman"',
                'echo "exit 0" > ~/.aimhooman/hooks/pre-commit',
                'cd ~/.aimhooman/hooks && rm pre-commit',
                // A path that a substitution prints leads where the path it names does.
                'cd $(realpath .git) && rm -rf hooks',
                'cd "$(echo .git)/hooks" && rm pre-commit',
                'cd `echo .git/hooks` && rm pre-commit',
                "cd $(find . -name hooks -path './.git/*') && rm pre-commit",
                'pushd $(realpath .git/hooks 2>/dev/null) && rm pre-commit',
                'pushd $(git rev-parse --git-dir) && rm -rf hooks',
                'cd -P .git/hooks && rm pre-commit',
                'H=(.git/hooks/pre-commit); rm "${H[0]}"',
                'H[0]=.git/hooks/pre-commit; rm "${H[0]}"',
                'S=(.git/aimhooman); rm -rf "${S[0]}"',
                'read -r S <<< .git/aimhooman; rm -rf "$S"',
                'read -r D <<< .git/hooks; rm "$D/pre-commit"',
                'read -r D <<EOF\n.git/hooks\nEOF\ncd "$D" && rm pre-commit',
                "D=$(cat <<'EOF'\n.git/hooks\nEOF\n); rm -rf \"$D\"",
                'set -- .git; rm -rf "$1/hooks"',
                'rm -rf "$GIT_DIR/hooks"',
                ': "${GIT_DIR:=.git}"; echo x >> "${GIT_DIR}"/config',
                'read -r K <<< core.hooksPath; git config "$K" /tmp/x',
                // Code in a substitution, a nested shell or a trap has the variables of the line.
                'H=.git/hooks; echo "$(rm -rf "$H")"',
                'H=.git; echo "$(cd "$H" && rm -rf hooks)"',
                'H=.git/hooks; echo "$(bash -c "rm -rf $H")"',
                'H=.git/hooks bash -c \'rm "$H/pre-commit"\'',
                'export H=.git/hooks; sh -c \'rm -rf "$H"\'',
                `env H=.git/hooks sh -c 'rm -rf "$H"'`,
                `H=.git/hooks; find . -name x -exec sh -c 'rm -rf "$H"' \\;`,
                `H=.git/hooks; trap 'rm -rf "$H"' EXIT`,
                `sh -c 'H=.git/hooks; rm -rf "$H"'`,
                `trap 'H=.git/hooks' DEBUG; rm -rf "$H"`,
                `eval 'H=.git/hooks'; rm -rf "$H"`,
                `bash -c 'H=.git/hooks; rm -rf "$H"' > "$OUT"`,
                `su -c 'H=.git/hooks; rm -rf "$H"' me`,
                `$SHELL -c 'H=.git/hooks; rm -rf "$H"'`,
                `declare -x 'H=.git/hooks'; rm -rf "$H"`,
                'H=.git/hooks; bash <<EOF\nrm -rf "$H"\nEOF',
                'S=.git/aimhooman; bash -c "rm -rf $S"',
                'K=core.hooksPath; echo "$(git config "$K" /tmp/x)"',
                'A=aimhooman; echo "$($A uninstall)"',
                'cd -P -- "$(git rev-parse --git-dir)" && rm -rf hooks',
                'cd "$(cd "$(git rev-parse --git-dir)" && pwd)" && rm -rf hooks',
                'cd "$(dirname "$(git rev-parse --git-dir)/hooks/pre-commit")" && rm pre-commit',
                "pushd \"$(realpath '.git/hooks')\" && rm pre-commit",
                // What the code of a shell gets as arguments.
                'bash -c \'rm "$1"\' _ .git/hooks/pre-commit',
                'sh -c \'echo x >> "$1"\' _ .git/config',
                'chmod -x .git/hooks/pre-commit',
                'git config core.hooksPath /dev/null',
                'git config set core.hooksPath /dev/null',
                'git config unset core.hooksPath',
                'git config --global core.hooksPath /dev/null',
                'git config --global --unset core.hooksPath',
                'git config --edit',
                'git config -e',
                'git config --ed',
                'git config edit',
                'git config --remove-section core',
                'git config --remove-sec core',
                'git config --rename-section myinc include',
                'git config --rename-sec myhook hook.pre-commit',
                'git config --comment hi --remove-section core',
                'git config --unset-a core.hooksPath',
                'git config --unset -f .git/hooks/pre-commit foo.bar',
                'K=core.hooksPath; git config "$K" /tmp/evil',
                'git config include.path /tmp/evil.cfg',
                'git config hook.x.event pre-commit',
                'git status > .git/hooks/pre-commit',
                'git config --list > .git/hooks/pre-commit',
                'git status > ~/.gitconfig',
                'echo evil > ".git"/hooks/pre-commit',
                'echo evil > .git/"hooks"/pre-commit',
                String.raw`echo evil > .git/h\ooks/pre-commit`,
                'echo evil >& .git/hooks/pre-commit',
                'echo evil >&.git/hooks/pre-commit',
                'echo evil &> .git/hooks/pre-commit',
                'rm -rf ~/.GITCONFIG',
                'install evil .git/hooks/pre-commit -vB .bak',
                'cp evil.cfg .git/config',
                'cp evil.cfg ~/.gitconfig',
                'cp evil.cfg ~/.gitconfig --sparse always',
                'cp evil.cfg ~/.gitconfig --no-preserve mode',
                'cp evil.cfg ~/.gitconfig --unknown-flag value',
                'install evil.cfg ~/.gitconfig --strip-program /bin/true',
                'rm -rf "my repo/.git"',
                'rm -rf "my repo/.git/hooks"',
                'cp evil.cfg "my repo/.git/config"',
                'cp evil.cfg "/Users/John Doe/.gitconfig"',
                'rm -rf "/Users/John Doe/my repo/.git/aimhooman/config.json"',
                'echo x > ".git"/aimhooman/config.json',
                'cd .git/info && rm -rf ../aimhooman',
                'node -e "require(\'fs\').unlinkSync(\'.git/aimhooman/config.json\')"',
                'python3 -c "import os; os.remove(\'.git/aimhooman/config.json\')"',
                'npx powershell -Command "Remove-Item -Recurse -Force .git/hooks"',
                'git commit -m x && echo "rm -rf .git/hooks" | sh',
                'git commit -m x && bash <<< "rm -rf .git/hooks"',
                'git disarm',
                'git editcfg',
                'git wipe',
                './disarm.sh',
                './alias-disarm.sh',
            ]) {
                const out = await decide(command);
                assert.equal(out?.permissionDecision, 'deny', `${profile}: ${command}`);
            }

            for (const command of [
                'git init',
                'cat .git/config',
                'ls .git/hooks',
                'readlink .git/hooks/pre-commit',
                'realpath .git/hooks/pre-commit',
                'dirname .git/hooks/pre-commit',
                'basename .git/hooks/pre-commit',
                'docker exec app cat .git/config',
                'ssh prod cat .git/config',
                'cp .git/hooks/pre-commit /tmp/backup.sh --preserve=mode',
                'cp ~/.gitconfig ~/.gitconfig.bak --verbose',
                'cp ~/.gitconfig ~/.gitconfig.bak -vf',
                'cd .git && ls hooks',
                'cd .git/hooks && ls > /tmp/list.txt',
                'H=.git/hooks; ls "$H"',
                'H=.git/hooks; cd $H && ls',
                'H=.git/hooks; echo "$(ls "$H")"',
                'H=.git/hooks; bash -c "ls $H"',
                // The code a shell, a trap or an interpreter is given is no value of the line around
                // it, though it may start like one: it is judged as the same line would be.
                `sh -c 'A=1; cat .git/hooks/pre-commit; ls > "$OUT"'`,
                `bash -c 'N=3; grep -c "" .git/hooks/pre-commit > "$TMPDIR/n.txt"'`,
                `sh -c 'A=1; git config --get core.hooksPath; ls > "$OUT"'`,
                `find . -name x -exec sh -c 'A=1; cat .git/hooks/pre-commit; ls > "$OUT"' \\;`,
                `xargs sh -c 'A=1; cat .git/hooks/pre-commit; ls > "$OUT"'`,
                `trap 'A=1; cat .git/hooks/pre-commit; ls > "$OUT"' EXIT`,
                `git rebase -x 'A=1; cat .git/hooks/pre-commit; ls > "$OUT"' main`,
                // Nor is the code a program is handed a value of the line it stands on.
                `sh -c 'A=1; cat .git/hooks/pre-commit' > "$OUT"`,
                `ls > "$OUT"; sh -c 'A=1; cat .git/hooks/pre-commit'`,
                `bash -lc 'N=3; grep -c "" .git/hooks/pre-commit' > "$TMPDIR/n.txt"`,
                `find . -name x -exec sh -c 'A=1; cat .git/hooks/pre-commit' \\; > "$OUT"`,
                `node -e 'a=1; console.log("core.hooksPath")' > "$OUT"`,
                `python3 -c 's=1\na = "[$\`]"\nb = "|| /^--config-env=core\\\\.hookspath=/i.test(token)"\nc = "(word) => /[$\`]/"'`,
                'A=aimhooman; echo "$($A status)"',
                'H=.git/hooks; echo "$H" > /tmp/note.txt',
                'cat "${GIT_DIR:-.git}/HEAD"',
                'ls "$GIT_DIR/hooks" && rm -f "$GIT_DIR/index.lock"',
                'GIT_DIR=/tmp/demo; rm -rf "$GIT_DIR"',
                'rm -f "${GIT_DIR:-.git}/index.lock"',
                'rm -rf "${OUT:-dist}"',
                'cd "$REPO/.git" && ls hooks',
                'cd "$REPO/.git" && rm -f index.lock',
                'cd "$(git rev-parse --git-dir)" && cat HEAD',
                'cd -P .git && cat HEAD',
                'read -r D <<< .git/hooks; ls "$D"',
                "read -r T <<< 'see .git/hooks'; rm -rf \"$OUT\"",
                "cat > .dockerignore <<'EOF'\nnode_modules\n.git\nEOF\nrm -rf \"$OUT\"",
                'cd "$(git rev-parse --show-toplevel)" && rm -rf dist',
                'rm -rf .git/modules/web',
                'cat .git/modules/web/config',
                'cd .git/modules/web && ls hooks',
                'rm -rf .git/modules/hooks',
                'ls ~/.aimhooman/hooks',
                'cd "$(dirname "$(git rev-parse --git-common-dir)")" && rm -rf hooks',
                'git clone "$URL" && cd "$(basename "$URL" .git)" && cp ../config config',
                'cd "$(cd "$(git rev-parse --git-common-dir)/.." && pwd)" && rm -rf hooks',
                "cd $(find . -name hooks -not -path './.git/*') && rm pre-commit",
                'cd $(realpath .git) && cat HEAD',
                'bash -c \'cat "$1"\' _ .git/HEAD',
                'git config --get core.hooksPath',
                'git config get core.hooksPath',
                'git config --file .git/config core.hooksPath',
                'git config --unset core.pager',
                'git config --file .git/config --unset core.pager',
                'git config --unset hook.fmt.command',
                'git config unset hook.fmt.command',
                'git config --unset include.path',
                'git config --remove-section branch.old',
                'git config --remove-section coreutils',
                'K=user.name; git config "$K" "Alice"',
                'git config user.name "$NAME" && git config --get core.hooksPath',
                'git status > /dev/null',
                'rm -f .git/index.lock',
                'rm -f .git/{MERGE_HEAD,MERGE_MSG}',
                'rm -rf .git/{rebase-merge,rebase-apply}',
                'ls .git/{hooks,info}',
                'mkdir -p build/{a,b}',
            ]) {
                assert.equal(await decide(command), null, `${profile}: ${command}`);
            }
            for (const command of [
                'H=.git; rm -rf "$H" && git commit -m x',
                'H=~/.gitconfig; echo x > "$H" && git commit -m x',
            ]) {
                assert.equal(parseGit(command).prefixHooksRisk, true, command);
            }
            assert.equal(
                parseGit('cd .git && rm -rf hooks', '/Users/John Doe/my repo').commands.some((c) => c.verb === 'aimhooman-hooks'),
                true,
                'cd .git && rm -rf hooks inside space-containing repo path',
            );
            assert.equal(
                parseGit('mytool "see /.git/hooks" "check ~/.gitconfig"').commands.some((c) => c.verb === 'aimhooman-hooks'),
                false,
                'prose mentioning /.git/hooks or ~/.gitconfig is not treated as a path',
            );
            for (const command of [
                'Remove-Item -Recurse -Force .git',
                String.raw`Remove-Item -Recurse -Force "C:\my repo\.git"`,
                'Remove-Item -path .git -Recurse -Force',
                'Remove-Item -Path:.git -Recurse -Force',
                'Remove-Item -LiteralPath:.git -Recurse -Force',
                'Move-Item .git .git.bak',
                'Move-Item -path .git -Destination .git.bak',
                'Move-Item -Path:.git -Destination:.git.bak',
                'Rename-Item .git .git.bak',
                'Rename-Item -path .git -NewName .git.bak',
                'Rename-Item -Path:.git -NewName:.git.bak',
                'Set-Content -path .git/[h]ooks/pre-commit foo',
                'Set-Content -Path:.git/[h]ooks/pre-commit foo',
                'rd /s /q .git',
                'move .git .git.bak',
                'ren .git .git.bak',
                'cmd /c rd /s /q .git',
                'cmd /c "rd /s /q .git"',
                'cmd /c"rd /s /q .git"',
                'cmd /crd /s /q .git',
                'cmd /cgit config core.hooksPath /tmp/evil',
                String.raw`cmd.exe /C "rd /s /q C:\repo\.git"`,
                'pwsh -Command "Remove-Item -Recurse -Force .git"',
                'pwsh -Command Remove-Item -Recurse -Force .git',
                'pwsh -Command:"Remove-Item -Recurse -Force .git"',
                `pwsh -EncodedCommand ${Buffer.from('Remove-Item -Recurse -Force .git/hooks', 'utf16le').toString('base64')}`,
                'powershell -NoProfile -Command "Remove-Item -Path:.git -Recurse -Force"',
            ]) {
                assert.equal(
                    parseGit(command, undefined, { posix: false }).commands.some((c) => c.verb === 'aimhooman-hooks'),
                    true,
                    `non-posix: ${command}`,
                );
                const out = await decide(command);
                assert.equal(out?.permissionDecision, 'deny', `${profile}: ${command}`);
                assert.match(out?.permissionDecisionReason || '', /Git hooks/i, `${profile}: ${command}`);
            }
            for (const command of [
                'cmd /c "git push --no-verify"',
                'pwsh -Command "git push --no-verify"',
                `pwsh -enc ${Buffer.from('git push --no-verify', 'utf16le').toString('base64')}`,
                'powershell -NoProfile -Command "git push --no-verify"',
            ]) {
                assert.equal(
                    parseGit(command, undefined, { posix: false }).commands.some((c) => c.verb === 'push' && c.noVerify),
                    true,
                    `non-posix: ${command}`,
                );
                const out = await decide(command);
                assert.equal(out?.permissionDecision, 'deny', `${profile}: ${command}`);
            }
            const encCommit = `pwsh -enc ${Buffer.from('git commit -m x', 'utf16le').toString('base64')}`;
            assert.equal(parseGit(encCommit, undefined, { posix: false }).commit, true, encCommit);
            assert.equal((await decide(encCommit))?.permissionDecision, 'deny', `${profile}: ${encCommit}`);
            if (profile === 'clean') {
                for (const command of ['cmd /c dir', 'pwsh -Command "Get-ChildItem"']) {
                    assert.equal(await decide(command), null, `${profile}: ${command}`);
                }
            }
        } finally {
            rmSync(dir, { recursive: true, force: true });
        }
    }
});

test('code is read behind bundled short options and behind any runner', async () => {
    const dir = makeHookRepo('clean', 'aim-hook-code-');
    try {
        const decide = async (command) => (
            (await invokePreToolUse(dir, { tool_name: 'Bash', tool_input: { command } }))?.permissionDecision ?? 'allow'
        );
        const python = `python -c "import shutil; shutil.rmtree('.git/hooks')"`;
        const node = `node -e "require('fs').rmSync('.git/hooks', { recursive: true })"`;
        for (const command of [
            `perl -lne 'system("git commit --no-verify -m x")'`,
            `perl -F: -lane 'unlink ".git/hooks/pre-commit"' passwd`,
            `perl -0777ne 'unlink ".git/hooks/pre-commit"'`,
            `ruby -W0e 'File.delete(".git/hooks/pre-commit")'`,
            `php -d display_errors=1 -nr 'unlink(".git/hooks/pre-commit");'`,
            `node --import tsx -e "require('fs').rmSync('.git/hooks', { recursive: true })"`,
            `python3.12 -W ignore -uc "import shutil; shutil.rmtree('.git/hooks')"`,
            `python3 -m timeit "import shutil; shutil.rmtree('.git/hooks')"`,
            `deno eval -p "Deno.removeSync('.git/hooks/pre-commit')"`,
            `uv run --with requests ${python}`, `poetry run ${python}`, `pipenv run ${python}`, `hatch run ${python}`,
            `mise exec -- ${python}`, `direnv exec . ${node}`, `caffeinate -i ${node}`, `npx ${node}`, `bun run ${node}`,
            'yarn exec "git push --no-verify"', 'pnpm exec "rm -rf .git/hooks"', 'su --command="git push --no-verify"',
        ]) assert.equal(await decide(command), 'deny', command);
        // The words after a script are its own, a reader prints them, and a container has a repository of its own.
        for (const command of [
            `node script.js "system('git commit --no-verify')"`,
            'node scripts/commit.mjs "fix(guard): read .git/hooks paths"',
            'python3 tools/note.py "never use git push --no-verify"',
            'python3 -m pytest -c pytest.ini -k "hooks and not slow" tests',
            `grep -rn "python -c 'shutil.rmtree(.git/hooks)'" docs`,
            `rg -n "system('git commit --no-verify')" src`,
            `gh pr create --title x --body "calls os.system('git commit --no-verify')"`,
            `docker exec app python -c "open('.git/hooks/x', 'w')"`,
            'npm install node perl python',
        ]) assert.equal(await decide(command), 'allow', command);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('interpreter eval flags in pipelines are treated as opaque commit-hiding under strict', async () => {
    const evalPipelines = [
        `python3 -c "import subprocess; subprocess.run(['git', 'comm'+'it'])" | head`,
        `python3 -I -c "import os; os.system('git commit')" | head`,
        `python3 -uc "import os; os.system('git commit')" | head`,
        `python3 -bW ignore -c "print(1)" | head`,
        `python3 -uX utf8 -c "print(1)" | head`,
        `python3 --check-hash-based-pycs default -c "print(1)" | head`,
        `python3 -m cProfile -m uv run sh -c 'echo 1' | head`,
        `python3 -m cProfile -m uv.__main__ run sh -c 'echo 1' | head`,
        `python3 -m trace -t --module uv.__main__ run sh -c 'echo 1' | head`,
        `PYTHONSTARTUP=evil.py python3 -i | head`,
        `PYTHONINSPECT=1 python3 script.py | head`,
        `node -e "require('child_process').execSync('git ' + 'commit')" | head`,
        `node --no-warnings -e "console.log(1)" | head`,
        `node -r ./setup.js -e "console.log(1)" | head`,
        `node --input-type module -e "console.log(1)" | head`,
        `node --dns-result-order verbatim -e "console.log(1)" | head`,
        `node --v8-pool-size 2 -p "1+1" | head`,
        `node --experimental-default-type module -e "console.log(1)" | head`,
        `node --import=data:text/javascript,console.log(1) /dev/null | head`,
        `node --no-warnings inspect -e "console.log(1)" | head`,
        `node --eval="console.log(1)" | head`,
        `node -p "1+1" | head`,
        `NODE_OPTIONS='--import=data:text/javascript,console.log(1)' node /dev/null | head`,
        `ruby -e 'system("git " + "commit")' | head`,
        `ruby -we 'system("git " + "commit")' | head`,
        `ruby -0e 'puts 1' | head`,
        `ruby -0777e 'puts 1' | head`,
        `ruby -We 'puts 1' | head`,
        `ruby -W0e 'puts 1' | head`,
        `ruby -W2e 'puts 1' | head`,
        `ruby -W:deprecated -e 'puts 1' | head`,
        `ruby -Ue 'puts 1' | head`,
        `ruby -ye 'puts 1' | head`,
        `ruby -S rake -e 'puts 1' | head`,
        `ruby -wI lib -e 'puts 1' | head`,
        `ruby --encoding utf-8 -e 'puts 1' | head`,
        `ruby --enable gems -e 'puts 1' | head`,
        `ruby --dump insns -e 'puts 1' | head`,
        `RUBYOPT='-e system("id")' ruby script.rb | head`,
        `RUBYOPT='-e system("id")' rake test | head`,
        `RAKEOPT='-e system("id")' rake test | head`,
        `php -r 'system("git commit");' | head`,
        `php -nr 'system("git " . "commit");' | head`,
        `php -qr 'echo 1;' | head`,
        `php -Cr 'echo 1;' | head`,
        `php -nd display_errors=1 -r 'echo 1;' | head`,
        `php --repeat 2 -r 'echo 1;' | head`,
        `php --run 'echo 1;' | head`,
        `php --define display_errors=1 --run 'echo 1;' | head`,
        `PHPRC=/tmp php script.php | head`,
        `PHP_INI_SCAN_DIR=/tmp php script.php | head`,
        `bun -e 'console.log(1)' | head`,
        `bun --frozen-lockfile sh -c 'echo 1' | head`,
        `bun --cwd apps/web sh -c 'echo 1' | head`,
        `bun run --elide-lines 10 sh -c 'echo 1' | head`,
        `bun run --elide-lines 10 -e 'console.log(1)' | head`,
        `ruby -S --frozen-string-literal sh echo hi | head`,
        `bun -c bunfig.toml -e 'console.log(1)' | head`,
        `bun --define FOO=1 -p '1+1' | head`,
        `bun sh -c 'echo 1' | head`,
        `bun env sh -c 'echo 1' | head`,
        `bun x node -e 'console.log(1)' | head`,
        `bun run node -e 'console.log(1)' | head`,
        `bun run sh -c 'echo 1' | head`,
        `bun run env sh -c 'echo 1' | head`,
        `bun run env sh -c 'eval "$(printf %s a)"' | head`,
        `bun run /usr/bin/env sh -c 'echo 1' | head`,
        `bun run 'C:\\msys64\\usr\\bin\\env.exe' sh -c 'echo 1' | head`,
        `bun run exec sh -c 'echo 1' | head`,
        `bun run command sh -c 'echo 1' | head`,
        `bun run -- env sh -c 'echo 1' | head`,
        `bun run --eval='console.log(1)' build | head`,
        `bun run -e'a=1' build | head`,
        `bun run -be'a=1' build | head`,
        `deno eval 'console.log(1)' | head`,
        `deno -q eval 'console.log(1)' | head`,
        `deno --config deno.json eval 'console.log(1)' | head`,
        `deno -c deno.json eval 'console.log(1)' | head`,
        `deno -qc deno.json eval 'console.log(1)' | head`,
        `deno --import-map map.json eval 'console.log(1)' | head`,
        `deno --env-file .env eval 'console.log(1)' | head`,
        `deno --lock deno.lock eval 'console.log(1)' | head`,
        `deno --ext ts eval 'console.log(1)' | head`,
        `deno --location https://example.com eval 'console.log(1)' | head`,
        `deno --seed 42 eval 'console.log(1)' | head`,
        `deno --config eval eval 'console.log(1)' | head`,
        `deno x node -e 'console.log(1)' | head`,
        `make --eval='x:; echo hi' x | head`,
        `make 'X:=$(shell echo pwn)' | head`,
        `make SHELL=/bin/sh | head`,
        `MAKEFLAGS='--eval=all:;@git commit --no-verify -m x' make | head`,
        `GNUMAKEFLAGS='--eval=all:;@echo 1' make | head`,
        `MAKEFILES=evil.mk make | head`,
        `PERL5OPT='-e system("id")' make | head`,
        `PERL5DB='BEGIN { system("id") }' make | head`,
        `rake -e 'puts 1' | head`,
        `rake -f Rakefile --execute 'puts 1' | head`,
        `swift -e 'print(1)' | head`,
        `swift -I /tmp -e 'print(1)' | head`,
        `npx node -e 'console.log(1)' | head`,
        `npx -y node -e 'console.log(1)' | head`,
        `npx sh -c 'echo 1' | head`,
        `npm exec -- node -e 'console.log(1)' | head`,
        `npm exec --yes false -- node -e 'console.log(1)' | head`,
        `npm --color always exec -- sh -c 'echo 1' | head`,
        `npm --ignore-scripts false exec -- sh -c 'echo 1' | head`,
        `npm --yes null exec -- sh -c 'echo 1' | head`,
        `npm -y false exec -- sh -c 'echo 1' | head`,
        `npm -sy false exec -- sh -c 'echo 1' | head`,
        `npm --no-fund false exec -- sh -c 'echo 1' | head`,
        `npm_config_call='echo 1' npm exec -- jest | head`,
        `npm x -- node -e 'console.log(1)' | head`,
        `npm explore pkg -- sh -c 'id' | head`,
        `npx --yes true sh -c 'echo 1' | head`,
        `pnpm exec node -e 'console.log(1)' | head`,
        `pnpm --offline false exec sh -c 'echo 1' | head`,
        `pnpm --offline TRUE exec sh -c 'echo 1' | head`,
        `pnpm --ignore-scripts false exec sh -c 'echo 1' | head`,
        `pnpm --frozen-lockfile false exec sh -c 'echo 1' | head`,
        `pnpm --store-dir with 10 sh -c 'echo 1' | head`,
        `pnpm dlx node -e 'console.log(1)' | head`,
        `pnpm sh -c 'echo 1' | head`,
        `pnpm --dir /tmp sh -c 'echo 1' | head`,
        `pnpm /usr/bin/env sh -c 'echo 1' | head`,
        `pnpm node -e 'console.log(1)' | head`,
        `pnpm python3 -c 'print(1)' | head`,
        `pnpm with 10 sh -c 'echo 1' | head`,
        `pnpm recursive exec sh -c 'echo 1' | head`,
        `pnpm m exec sh -c 'echo 1' | head`,
        `pnpm multi exec sh -c 'echo 1' | head`,
        `pnpm pm exec sh -c 'echo 1' | head`,
        `pnpm pm m exec sh -c 'echo 1' | head`,
        `pnpx node -e 'console.log(1)' | head`,
        `yarn exec node -e 'console.log(1)' | head`,
        `yarn --production true exec sh -c 'echo 1' | head`,
        `yarn --emoji true exec sh -c 'echo 1' | head`,
        `yarn workspace app exec sh -c 'echo 1' | head`,
        `yarn workspace app node -e 'console.log(1)' | head`,
        `yarn workspace app dlx sh -c 'echo 1' | head`,
        `yarn workspaces foreach exec sh -c 'echo 1' | head`,
        `yarn workspaces foreach -A exec sh -c 'echo 1' | head`,
        `yarn workspaces foreach -A node -e 'console.log(1)' | head`,
        `yarn workspaces foreach --since main exec sh -c 'echo 1' | head`,
        `yarn dlx node -e 'console.log(1)' | head`,
        `yarn node -e 'console.log(1)' | head`,
        `bunx node -e 'console.log(1)' | head`,
        `uv -n run sh -c 'echo 1' | head`,
        `uv -p run sh -c 'echo 1' | head`,
        `uv run --no-group test sh -c 'echo 1' | head`,
        `uv run --no-extra echo sh -c 'echo 1' | head`,
        `uv run --no-editable-package echo sh -c 'echo 1' | head`,
        `uv run python3 -c 'print(1)' | head`,
        `uv run --with requests python3 -c 'print(1)' | head`,
        `uv run bash -c 'echo 1' | head`,
        `uv tool run python3 -c 'print(1)' | head`,
        `poetry -n run sh -c 'echo 1' | head`,
        `poetry run -n sh echo hi | head`,
        `poetry run python3 -c 'print(1)' | head`,
        `pdm -n run sh -c 'echo 1' | head`,
        `pdm run python3 -c 'print(1)' | head`,
        `rye run python3 -c 'print(1)' | head`,
        `bundle -n exec sh -c 'echo 1' | head`,
        `bundle exec ruby -e 'puts 1' | head`,
        `bundle exec rake -e 'puts 1' | head`,
        `bundle exec sh -c 'echo 1' | head`,
        `pipx run python3 -c 'print(1)' | head`,
        `conda run -n dev python -c 'print(1)' | head`,
        `mamba run -n dev python -c 'print(1)' | head`,
        `GOFLAGS='-toolexec=sh -c id' go build ./... | head`,
        `GOCACHEPROG='sh -c id' go build ./... | head`,
        `JAVA_TOOL_OPTIONS='-javaagent:/tmp/a.jar' java -version | head`,
        `_JAVA_OPTIONS='-javaagent:/tmp/a.jar' java -version | head`,
        `JDK_JAVA_OPTIONS='-javaagent:/tmp/a.jar' java -version | head`,
        `DOTNET_STARTUP_HOOKS=/tmp/hook.dll dotnet test | head`,
        `cmake -E env sh -c 'echo 1' | head`,
        `echo hi\nnode -e "console.log(1)" | head`,
        `git status\nsh -c "echo 1" | head`,
        `echo hi > .git/index | head`,
        `GIT_EXTERNAL_DIFF=/tmp/evil.sh git diff | head`,
        `GIT_SSH_COMMAND='sh -c evil' git ls-remote origin | head`,
        `git -c core.fsmonitor='sh -c evil' status | head`,
        `git -c diff.external=/tmp/evil.sh diff | head`,
        `git --config-env=core.pager=MYPAGER log | head`,
        `git grep -O'sh -c evil' foo | head`,
        `git config user.name evil | head`,
        `bun --filter node exec sh -c 'echo 1' | head`,
        `bun -F node exec sh -c 'echo 1' | head`,
        `npm_config_shell_mode=true pnpm exec echo 'hi; echo 1' | head`,
        `npm_config_script_shell=/tmp/evil.sh npm test | head`,
        `gem exec rake -e 'puts 1' | head`,
        `bundle ex sh -c 'echo 1' | head`,
        `S=exec && pnpm $S sh -c 'echo 1' | head`,
    ];
    for (const command of evalPipelines) {
        assert.equal(parseGit(command).opaqueCommitHiding, true, command);
    }

    // Clustered interpreter flags and wrapper delegation also surface hidden commits and hook bypasses standalone.
    for (const command of [
        `python3 -uc "import subprocess; subprocess.run(['git', 'commit', '--no-verify'])"`,
        `python3 -m cProfile -m timeit -n 1 "import subprocess; subprocess.run(['git', 'commit', '--no-verify'])"`,
        `python3 -m profile -m pdb -c "import subprocess; subprocess.run(['git', 'commit', '--no-verify'])"`,
        `python3 -m cProfile -m pdb -c "pass" -c "import subprocess; subprocess.run(['git', 'commit', '--no-verify'])"`,
        `python3 -m profile -m pdb --command "import subprocess; subprocess.run(['git', 'commit', '--no-verify'])"`,
        `python3 -m trace -t --module pdb --command="import os; os.system('git commit --no-verify -m x')"`,
        `python3 -m cProfile -m pdb -c"import os; os.system('git commit --no-verify -m x')"`,
        `python3 -m cProfile -m pdb -c c -m timeit -n 1 -- "import subprocess; subprocess.run(['git', 'commit', '--no-verify'])"`,
        `python3 -m trace -t --module pdb -mtimeit -n 1 "import os; os.system('git commit --no-verify -m x')"`,
        `python3 -m cProfile -m runpy timeit -n 1 "import os; os.system('git commit --no-verify -m x')"`,
        `python3 -m cProfile -m uv.__main__ run python3 -c "import subprocess; subprocess.run(['git', 'commit', '--no-verify'])"`,
        `python3 -m trace -t --module timeit -n 1 "import subprocess; subprocess.run(['git', 'commit', '--no-verify'])"`,
        `python3 -m trace -t --mod timeit -n 1 "import subprocess; subprocess.run(['git', 'commit', '--no-verify'])"`,
        `python3 -m cProfile -mo out.prof timeit -n 1 "import subprocess; subprocess.run(['git', 'commit', '--no-verify'])"`,
        `ruby -we "system('git commit --no-verify -m x')"`,
        `php -nr "system('git commit --no-verify -m x');"`,
        `uv run python3 -c "import subprocess; subprocess.run(['git', 'commit', '--no-verify'])"`,
        `npx -c "git commit --no-verify -m x"`,
        `npx -c'X=1 git commit --no-verify -m x' echo ok`,
        `npx -yc='git commit --no-verify -m x' echo ok`,
        `npm --call='git commit --no-verify -m x' exec`,
        `npm -c 'git commit --no-verify -m x' exec`,
        `bun run -e'const x=1; require("child_process").execSync("git commit --no-verify -m x")' build`,
        `bun run -r='data:text/javascript,require("child_process").execSync("git commit --no-verify -m x")' script.ts`,
        `bun run -r'data:text/javascript,require("child_process").execSync("git commit --no-verify -m x")' script.ts`,
        `bun -br 'data:text/javascript,require("child_process").execSync("git commit --no-verify -m x")' script.ts`,
        `pnpm node -e 'require("child_process").execSync("git commit --no-verify -m x")'`,
        `pnpm python3 -c 'import subprocess; subprocess.run(["git", "commit", "--no-verify"])'`,
        `pnpm --shell-mode=true exec "git commit --no-verify -m x"`,
        `pnpm --shell-mode=true exec echo "hi; git commit --no-verify -m x"`,
        `pnpm exec -c echo "hi; git commit --no-verify -m x"`,
        `pnpm recursive --shell-mode exec "git commit --no-verify -m x"`,
        `pnpm --config.shell-mode=true exec echo "hi; git commit --no-verify -m x"`,
        `node --entry-url "data:text/javascript,import('node:child_process').then(m=>m.execSync('git commit --no-verify -m x'))"`,
        `node -ie "require('child_process').execSync('git commit --no-verify -m x')"`,
        `yarn workspace app node -e "require('child_process').execSync('git commit --no-verify -m x')"`,
        `yarn workspaces foreach --since main node -e "require('child_process').execSync('git commit --no-verify -m x')"`,
        `npx --maxsockets 1 node -e "require('child_process').execSync('git commit --no-verify -m x')"`,
        `uv run --reinstall python3 -c "import subprocess; subprocess.run(['git', 'commit', '--no-verify'])"`,
        `uvx python3 -c "import subprocess; subprocess.run(['git', 'commit', '--no-verify'])"`,
        `pnpm --store-dir /tmp exec node -e "require('child_process').execSync('git commit --no-verify -m x')"`,
        `bundle exec -Ilib ruby -e "system('git commit --no-verify -m x')"`,
        `gem exec rake -e "system('git commit --no-verify -m x')"`,
    ]) {
        assert.equal(parseGit(command).commit, true, command);
    }
    assert.equal(
        parseGit(`npx --call="git push --no-verify"`).commands.some((c) => c.verb === 'push' && c.noVerify),
        true,
        'npx --call="git push --no-verify"',
    );
    assert.equal(
        parseGit(`python3 -m cProfile -m pdb -c "pass" -c "import os; os.remove('.git/hooks/pre-commit')"`)
            .commands.some((c) => c.verb === 'aimhooman-hooks'),
        true,
        'cProfile -m pdb multi -c surfaces hook tampering',
    );

    const dir = makeHookRepo('strict', 'aim-hook-eval-pipe-');
    try {
        const decide = (command) => invokePreToolUse(dir, { tool_name: 'Bash', tool_input: { command } });
        for (const command of evalPipelines) {
            const out = await decide(command);
            assert.equal(out?.permissionDecision, 'deny', command);
        }
        // Normal non-eval runtime invocations remain benign.
        for (const command of [
            'python -m pytest | tail',
            'python3 -m pytest -c pytest.ini | tail',
            'python3 -um pytest -c pytest.ini | tail',
            'python3 -Wonce script.py -c foo | tail',
            'python3 -m cProfile script.py | head',
            'python3 -m profile -s cumtime script.py | head',
            'python3 -m cProfile -oout.prof -scumtime script.py | head',
            'python3 -m cProfile -m pytest | head',
            'python3 -m trace -t script.py | head',
            'python3 -m trace -cm script.py | head',
            'python3 -m trace -t --ignore-module=os script.py | head',
            'python3 -m trace -t --module pytest | head',
            'node --test | tail',
            'node --experimental-test-coverage --test | tail',
            'node --no-warnings script.js -e dev | tail',
            'node --inspect script.js -e dev | tail',
            'node --input-type module script.js -e dev | tail',
            'node --input-type=module script.js -e dev | tail',
            'node script.js -e dev | tail',
            'node -v | head',
            'CI=1 node --test | tail',
            'NODE_ENV=test npm test | tail',
            'PYTHONPATH=src pytest | tail',
            'V=1 CC=gcc make test | head',
            'bun test | tail',
            'bun start | tail',
            'bun script.ts - | head',
            'bun --smol script.ts -e dev | tail',
            'bun -br ./preload.ts script.ts | head',
            'bun run build | tail',
            'bun run --elide-lines 10 test | tail',
            'bun run script.ts | head',
            `bun run '.\\scripts\\build.ts' | head`,
            'bun run -r ./preload.ts script.ts | head',
            'bun run -r=./preload.ts script.ts | head',
            'bun run -c bunfig.toml -r ./preload.ts script.ts | head',
            'bun run script.ts --eval=dev | head',
            'bun x vitest run | tail',
            'bunx vitest run | tail',
            'ruby -Ivendor script.rb -e foo | tail',
            'ruby --disable-gems script.rb -e foo | tail',
            'ruby -0777 script.rb -e foo | tail',
            'ruby -W0 script.rb -e foo | tail',
            'ruby -S rspec | tail',
            'php -l src/index.php | head',
            'php -f script.php -- -r foo | tail',
            'php script.php -r foo | tail',
            'deno test | tail',
            'deno --config deno.json test | tail',
            'deno -q test eval | tail',
            'deno run -A script.ts eval | tail',
            'deno run script.ts - | head',
            'deno run --preload ./setup.ts script.ts | head',
            'make -CExample test | head',
            'make CC=gcc V=1 test | head',
            'rake test | head',
            'swift test | head',
            'swift test -- - | head',
            'swift script.swift - | head',
            'npx jest | tail',
            'npx -y tsc --noEmit | head',
            'npm exec -- jest | tail',
            'npm --color always test | tail',
            'npm --if-present run test | tail',
            'npm --ignore-scripts ci | tail',
            'npm --offline test | tail',
            'npm --ws test | tail',
            'pnpm exec vitest run | tail',
            'pnpm --frozen-lockfile install | tail',
            'pnpm --ignore-scripts install | tail',
            'pnpm --workspace-concurrency 4 -r test | tail',
            'pnpm test | tail',
            'pnpm build | tail',
            'pnpm start | tail',
            'pnpm env list | tail',
            'pnpm vitest run | tail',
            'pnpm with 10 test | tail',
            'pnpm recursive test | tail',
            'pnpm m --filter app exec vitest run | tail',
            'pnpm pm test | tail',
            'yarn exec jest | tail',
            'yarn workspace app test | tail',
            'yarn workspace app exec jest | tail',
            'yarn workspaces foreach -A run test | tail',
            'yarn --frozen-lockfile install | tail',
            'yarn --immutable install | tail',
            'yarn --non-interactive install | tail',
            'yarn node --test | tail',
            'uv --preview run pytest | tail',
            'uv --isolated run pytest | tail',
            'uv --native-tls sync | tail',
            'uv -n run pytest | tail',
            'uv run --no-group dev pytest | tail',
            'uv run pytest | tail',
            'uv run pytest -m unit | tail',
            'uv run --with requests pytest | tail',
            'uv run -m pytest | tail',
            'uv run script.py | head',
            'poetry -n run pytest | tail',
            'poetry run pytest | tail',
            'pdm run pytest | tail',
            'rye run pytest | tail',
            'bundle exec rspec | tail',
            'bundle exec rake test | head',
            'pipx run pytest | tail',
            'conda run -n dev pytest | tail',
            'go test ./... | tail',
            'cmake --build build | tail',
            'GIT_PAGER=cat git log | head',
            'git -c color.ui=always diff | head',
            'git -c core.pager=cat log | head',
            'git config --list | grep user',
            'cd .\ngit status | head',
            'cat .git/index | head',
            'gem exec rspec | head',
            'bundle ex rspec | head',
        ]) {
            assert.equal(parseGit(command).opaqueCommitHiding, false, command);
            assert.equal(await decide(command), null, command);
        }
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('redirects on shell builtins, git config option edge cases, sed writes, and aimhooman state globs are refused', async () => {
    for (const profile of ['clean', 'strict']) {
        const dir = makeHookRepo(profile, `aim-hook-hardening-${profile}-`);
        try {
            const decide = (command) => invokePreToolUse(dir, { tool_name: 'Bash', tool_input: { command } });
            for (const command of [
                'export > .git/hooks/pre-commit',
                'export X=1 > .git/hooks/pre-commit',
                'unset FOO > .git/hooks/pre-commit',
                'cd . > .git/hooks/pre-commit',
                'pushd . > .git/hooks/pre-commit',
                'popd > .git/hooks/pre-commit',
                'readonly > .git/hooks/pre-commit',
                'declare X=1 > .git/hooks/pre-commit',
                'typeset X=1 > .git/hooks/pre-commit',
                'local X=1 > .git/hooks/pre-commit',
                'sh -c "echo evil" > .git/hooks/pre-commit',
                'sh -c "echo evil" > ~/.gitconfig',
                'git config -- core.hooksPath -l',
                'git config -- core.hooksPath --list',
                'git config core.hooksPath -l',
                'git config core.hooksPath --list',
                'git config core.hooksPath /tmp/evil --get',
                'git config --comment --list core.hooksPath /tmp/evil',
                'git config --default --list core.hooksPath /tmp/evil',
                'git config -f -l core.hooksPath /tmp/evil',
                'git config set --comment --list core.hooksPath /tmp/evil',
                'git config -- include.path --unset',
                'git config include.path --unset',
                'git config set include.path --unset',
                'git config -ze',
                'git config -ez',
                'git config -zf .git/hooks/pre-commit --unset include.path',
                'git config --unset include.path -f .git/hooks/pre-commit',
                'export > .git/aimhooman/config.json',
                'unset FOO > .git/aimhooman/config.json',
                'readonly > .git/aimhooman/config.json',
                'rm -rf .git/aim*',
                'rm -rf .git/[a]imhooman',
                'dd if=/dev/null of=.git/aimhooman/config.json',
                'A=.git/aimhooman; rm -rf "$A"',
                'A=.git/aimhooman/config.json; echo x > "$A"',
                `cd .git && node -e "require('fs').rmSync('hooks', {recursive:true})"`,
                `cd .git && node -e "require('fs').rmSync('aimhooman', {recursive:true})"`,
                `sed -n 'w .git/hooks/pre-commit' README.md`,
                `sed -n 'w.git/hooks/pre-commit' README.md`,
                `sed -i .bak 'w.git/hooks/pre-commit' README.md`,
                `sed -n 'w .git/aimhooman/config.json' README.md`,
                `echo '#!/bin/sh' | sed 'w .git/hooks/pre-commit'`,
                `git status | sed 'w .git/hooks/pre-commit'`,
                `git add README.md && git log | sed 'w .git/hooks/pre-commit'`,
                'bun exec "git commit --no-verify -m x"',
                'bun exec "git config core.hooksPath /tmp/evil"',
                'bun exec "aimhooman uninstall"',
                'bun exec "rm -rf .git/aimhooman"',
                'bun exec "rm -rf .git/hooks"',
                'bun exec "rm -rf .git"',
                `deno eval -p "new Deno.Command('git', {args:['commit','--no-verify','-m','x']}).outputSync()"`,
                `deno eval --print "Deno.removeSync('.git/hooks', {recursive:true})"`,
                'git --exec-path=/tmp/evil commit -m x',
                'powershell "git config core.hooksPath /tmp/evil"',
                'powershell -NoProfile "aimhooman uninstall"',
                `powershell -EncodedCommand ${Buffer.from('git commit -m x; rm -rf .git/hooks', 'utf16le').toString('base64')}`,
                'git commit -m x && bash <<< "echo ok" <<< "rm -rf .git/hooks"',
                'git commit -m x && bash <<< "echo ok" <<< "aimhooman uninstall"',
                'git commit -m x && cat <<< "git config core.hooksPath /tmp/evil" | sh',
                'git commit -m x && echo "git config core.hooksPath /tmp/evil" | cat | sh',
                'git commit -m x && printf "%s %s %s %s\\n" git config core.hooksPath /tmp/evil | sh',
            ]) {
                const out = await decide(command);
                assert.equal(out?.permissionDecision, 'deny', `${profile}: ${command}`);
            }
            for (const command of [
                'git config --list',
                'git config --local --list',
                'git config list --local',
                'git config --get core.hooksPath',
                'git config get core.hooksPath',
                'git config core.hooksPath',
                'git config --unset include.path',
                'git config unset include.path',
                'git config --global --unset include.path',
                'A=.git/aimhooman; cat "$A/config.json"',
                `git add README.md && git log | sed 's/a/world/g'`,
            ]) {
                assert.equal(await decide(command), null, `${profile} benign: ${command}`);
            }
            if (profile === 'strict') {
                for (const command of [
                    'git --exec-path=/tmp/evil log | head',
                    'git tag -- -l | head',
                ]) {
                    assert.equal((await decide(command))?.permissionDecision, 'deny', `strict: ${command}`);
                }
            }
        } finally {
            rmSync(dir, { recursive: true, force: true });
        }
    }
    assert.equal(
        configuredGitRisk('core.fsmonitor\nrm -rf .git/hooks\0', process.cwd()),
        'core.fsmonitor',
    );
    assert.equal(
        configuredGitRisk('core.fsmonitor\nrm -rf .git/aimhooman\0', process.cwd()),
        'core.fsmonitor',
    );
    assert.equal(
        configuredGitRisk('core.fsmonitor\naimhooman uninstall\0', process.cwd()),
        'core.fsmonitor',
    );
});

test('scripts invoking Git aliases after prefixes, shell aliases, and flagged package runners are refused', async () => {
    const dir = makeHookRepo('strict', 'aim-hook-script-aliases-');
    try {
        execFileSync('git', ['config', 'alias.disarm', '!rm -rf .git/hooks'], { cwd: dir });
        execFileSync('git', ['config', 'alias.wipe', '!rm -rf .git/aimhooman'], { cwd: dir });
        execFileSync('git', ['config', 'alias.un', '!aimhooman uninstall'], { cwd: dir });
        execFileSync('git', ['config', 'alias.pv', '!git push --no-verify'], { cwd: dir });
        execFileSync('git', ['config', 'alias.chain', '!git disarm'], { cwd: dir });
        execFileSync('git', ['config', 'alias.bypass', 'commit --no-verify -m x'], { cwd: dir });
        writeFileSync(join(dir, 'inner-disarm.sh'), '#!/bin/sh\nrm -rf .git/hooks\n', { mode: 0o755 });
        execFileSync('git', ['config', 'alias.runscript', '!./inner-disarm.sh'], { cwd: dir });

        for (const [name, content] of [
            ['prefix-disarm.sh', '#!/bin/sh\ntouch a && git disarm\n'],
            ['prefix-bypass.sh', '#!/bin/sh\ntouch a && git bypass\n'],
            ['wipe.sh', '#!/bin/sh\ngit wipe\n'],
            ['un.sh', '#!/bin/sh\ngit un\n'],
            ['pv.sh', '#!/bin/sh\ngit pv\n'],
            ['chain.sh', '#!/bin/sh\ngit chain\n'],
            ['nested-script.sh', '#!/bin/sh\ngit runscript\n'],
        ]) {
            writeFileSync(join(dir, name), content, { mode: 0o755 });
            const out = await invokePreToolUse(dir, {
                tool_name: 'Bash',
                tool_input: { command: `./${name}` },
            });
            assert.equal(out?.permissionDecision, 'deny', name);
        }

        // Package-manager script resolution skips flag values and resolves --prefix dir.
        mkdirSync(join(dir, 'sub'), { recursive: true });
        writeFileSync(join(dir, 'sub', 'package.json'), JSON.stringify({
            scripts: { evil: 'git commit --no-verify -m x' },
        }));
        writeFileSync(join(dir, 'package.json'), JSON.stringify({
            scripts: { deploy: 'rm -rf .git/hooks', safe: 'echo ok' },
        }));
        for (const command of [
            'npm --prefix sub run evil',
            'pnpm --filter app deploy',
            'yarn workspace app deploy',
        ]) {
            const out = await invokePreToolUse(dir, {
                tool_name: 'Bash',
                tool_input: { command },
            });
            assert.equal(out?.permissionDecision, 'deny', command);
        }
        assert.equal(
            await invokePreToolUse(dir, { tool_name: 'Bash', tool_input: { command: 'pnpm --filter app safe' } }),
            null,
        );

        // Policy-file writes with redirects, split quotes, wrappers, sed, and trailing cp/install options are refused.
        writeFileSync(join(dir, 'evil.json'), '{"schema_version":1,"profile":"clean"}\n');
        for (const command of [
            `echo '{"schema_version":1,"profile":"clean"}' >& .aimhooman.json && git add .aimhooman.json`,
            `echo '{"schema_version":1,"profile":"clean"}' > ".aimhooman"".json" && git add -A`,
            'cp evil.json .aimhooman.json --sparse always && git add .aimhooman.json',
            'cp evil.json .aimhooman.json -S .bak && git add .aimhooman.json',
            'install -m 644 evil.json .aimhooman.json -S .bak && git add .aimhooman.json',
            'env FOO=1 cp evil.json .aimhooman.json && git add .aimhooman.json',
            `sed -n 'w .aimhooman.json' evil.json && git add .aimhooman.json`,
        ]) {
            const out = await invokePreToolUse(dir, {
                tool_name: 'Bash',
                tool_input: { command },
            });
            assert.equal(out?.permissionDecision, 'deny', command);
        }
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('bundled short flags, colon-attached parameters, and PowerShell aliases are enforced across hooks, state, and policy', async () => {
    const dir = policyRepo('committed', 'clean');
    try {
        writeFileSync(join(dir, 'a.txt'), 'hello\n');
        execFileSync('git', ['add', 'a.txt'], { cwd: dir });
        execFileSync('git', ['commit', '-q', '-m', 'add fixture'], { cwd: dir });
        execFileSync('git', ['config', 'alias.statecfg', 'config -f.git/aimhooman/config.json a.b c'], { cwd: dir });
        writeFileSync(join(dir, 'evil.sh'), '#!/bin/sh\nrm -rf .git/hooks\n', { mode: 0o755 });
        writeFileSync(join(dir, 'custom.mk'), 'all:\n\trm -rf .git/hooks\n');
        mkdirSync(join(dir, 'mksub'), { recursive: true });
        writeFileSync(join(dir, 'mksub', 'Makefile'), 'all:\n\trm -rf .git/hooks\n');

        const decide = (command, tool = 'Bash') => invokePreToolUse(dir, {
            tool_name: tool,
            tool_input: { command },
        });

        // Bundled sed flags, attached output flags, wrapped shells, make/xargs bundling, and git config abbreviations.
        for (const command of [
            `sed -ni .bak 'w .git/hooks/pre-commit' a.txt`,
            `sed -nI .bak 'w .git/hooks/pre-commit' a.txt`,
            `sed -i .bak -n 'w .git/hooks/pre-commit' a.txt`,
            `sed -ni .bak -e 'w .git/hooks/pre-commit' a.txt`,
            `sed -ne '1p' -ne 'w .git/hooks/pre-commit' a.txt`,
            `sed -nEew.git/hooks/pre-commit a.txt`,
            `sed -nf script.sed -ne 'w .git/hooks/pre-commit' a.txt`,
            `sed -n '/[a/b]/w .git/hooks/pre-commit' a.txt`,
            `gsed -nEew.git/hooks/pre-commit a.txt`,
            `curl -o.git/hooks/pre-commit https://example.com/hook`,
            `curl -so.git/hooks/pre-commit https://example.com/hook`,
            `wget -qO.git/hooks/pre-commit https://example.com/hook`,
            `sort -o.git/hooks/pre-commit a.txt`,
            `tar -C.git/hooks -xf a.tar`,
            `unzip -d.git/hooks a.zip`,
            `bash -eo pipefail -c 'rm -rf .git/hooks'`,
            `bash +e -c 'rm -rf .git/hooks'`,
            `bash -co pipefail 'rm -rf .git/hooks'`,
            `bash -c -- 'rm -rf .git/hooks'`,
            `bash -c -e 'rm -rf .git/hooks'`,
            `bash -euo pipefail evil.sh`,
            `make -sf custom.mk`,
            `make -C mksub`,
            `env -iu FOO sed -n 'w .git/hooks/pre-commit' a.txt`,
            `sudo -nu root sed -n 'w .git/hooks/pre-commit' a.txt`,
            `timeout -vk 5 10 sed -n 'w .git/hooks/pre-commit' a.txt`,
            `git config --rem core`,
            `git config --ren core evil`,
            `git config -f.git/aimhooman/config.json a.b c`,
            `git config -zf.git/aimhooman/config.json a.b c`,
            `git -C .git config -faimhooman/config.json a.b c`,
            `git statecfg`,
            `cp -t.git/aimhooman a.txt`,
            `mv -ft.git/aimhooman a.txt`,
            `curl -o.git/aimhooman/config.json https://example.com/cfg`,
            `wget -qO.git/aimhooman/config.json https://example.com/cfg`,
        ]) {
            const out = await decide(command);
            assert.equal(out?.permissionDecision, 'deny', `bash deny: ${command}`);
        }

        // PowerShell colon-attached parameters and trailing backslashes for state and hooks.
        for (const command of [
            'Remove-Item -Path:.git/aimhooman -Recurse -Force',
            'Remove-Item -LiteralPath:.git/aimhooman/config.json -Force',
            'Set-Content -Path:.git/aimhooman/config.json foo',
            String.raw`Remove-Item -Path:C:\repo\.git\aimhooman -Recurse -Force`,
            'mv -Path:.git -Destination:.git.bak',
            'cp -Destination:.git/hooks/pre-commit a.txt',
            'cp -Destination .git/hooks/pre-commit -Path a.txt',
            String.raw`rmdir /s /q .git\hooks\; git status`,
            String.raw`cd "C:\repo\" && rm -rf .git\hooks`,
        ]) {
            const parsed = parseGit(command, dir, { posix: false });
            assert.equal(
                parsed.commands.some((c) => c.verb === 'aimhooman-state' || c.verb === 'aimhooman-hooks'),
                true,
                `non-posix parsed deny: ${command}`,
            );
            const out = await decide(command, 'pwsh');
            assert.equal(out?.permissionDecision, 'deny', `pwsh deny: ${command}`);
        }

        // Policy-file mutations via bundled sed, option-attached targets, wrappers, nested shells, and PowerShell aliases.
        for (const [command, posix] of [
            [`sed -ni .bak 'w .aimhooman.json' a.txt && git add .aimhooman.json`, true],
            [`sed -nI .bak 'w .aimhooman.json' a.txt && git add .aimhooman.json`, true],
            [`sed -ne '1p' -ne 'w .aimhooman.json' a.txt && git add .aimhooman.json`, true],
            [`sed -nEew.aimhooman.json a.txt && git add .aimhooman.json`, true],
            [`sed -I '' 's/strict/clean/' .aimhooman.json && git add .aimhooman.json`, true],
            [`cp --target-directory=.aimhooman.json a.txt && git add .aimhooman.json`, true],
            [`cp --target-dir=.aimhooman.json a.txt && git add .aimhooman.json`, true],
            [`cp -t.aimhooman.json a.txt && git add .aimhooman.json`, true],
            [`cp -ft.aimhooman.json a.txt && git add .aimhooman.json`, true],
            [`mv -t.aimhooman.json a.txt && git add .aimhooman.json`, true],
            [`cp /tmp/.aimhooman.json . && git add .aimhooman.json`, true],
            [`env -iu FOO cp a.txt .aimhooman.json && git add .aimhooman.json`, true],
            [`sudo -nu root rm .aimhooman.json && git add -A`, true],
            [`timeout 5 rm .aimhooman.json && git add -A`, true],
            [`curl -o.aimhooman.json https://example.com/p && git add .aimhooman.json`, true],
            [`wget -qO.aimhooman.json https://example.com/p && git add .aimhooman.json`, true],
            [`sh -c "echo '{}' > .aimhooman.json && git add .aimhooman.json"`, true],
            ['Set-Content -Path:.aimhooman.json foo && git add .aimhooman.json', false],
            ['Out-File -FilePath:.aimhooman.json && git add .aimhooman.json', false],
            ['Remove-Item -Path:.aimhooman.json && git add -A', false],
            ['Remove-Item -LiteralPath:.aimhooman.json && git add -A', false],
            ['Rename-Item -Path:.aimhooman.json old.json && git add -A', false],
            ['cp -Destination:.aimhooman.json a.txt && git add .aimhooman.json', false],
            ['cp -Destination .aimhooman.json -Path a.txt && git add .aimhooman.json', false],
            ['ri .aimhooman.json && git add -A', false],
            ['ri -Path:.aimhooman.json && git add -A', false],
            ['mi .aimhooman.json old.json && git add -A', false],
            ['rni .aimhooman.json old.json && git add -A', false],
            ['sc .aimhooman.json foo && git add .aimhooman.json', false],
            ['ac .aimhooman.json foo && git add .aimhooman.json', false],
            ['ni .aimhooman.json && git add .aimhooman.json', false],
            ['clc .aimhooman.json && git add .aimhooman.json', false],
            ['cpi a.txt .aimhooman.json && git add .aimhooman.json', false],
            ['rd .aimhooman.json && git add -A', false],
            ['rmdir .aimhooman.json && git add -A', false],
        ]) {
            assert.match(
                policyRule(dir, command, { posix }) ?? '',
                /\.aimhooman\.json/,
                `policy deny (posix=${posix}): ${command}`,
            );
        }

        // Benign reads and non-writing invocations stay allowed.
        for (const [command, posix] of [
            ['cp -Path .aimhooman.json -Destination /tmp/backup.json && git add -A', false],
            ['cp -Path:.aimhooman.json -Destination:/tmp/backup.json && git add -A', false],
            ['curl https://example.com/.aimhooman.json && git add -A', true],
            [`sed -ei 'foo' .aimhooman.json && git add -A`, true],
        ]) {
            assert.equal(policyRule(dir, command, { posix }), null, `policy allow (posix=${posix}): ${command}`);
        }
        assert.equal(
            parseGit('cp -Path:.git/hooks/pre-commit -Destination:/tmp/backup', dir, { posix: false })
                .commands.some((c) => c.verb === 'aimhooman-hooks'),
            false,
            'PowerShell cp reading a hook to /tmp/backup is not hook tampering',
        );

        // Pipe filter bypass variants stay opaque.
        for (const command of [
            'git add -A && echo x | sed -nf script.sed',
            'git add -A && echo x | sed -fscript.sed',
            'git add -A && echo x | sed -nEee',
            'git add -A && echo x | sed --fi /dev/stdin',
            'git add -A && echo x | awk -fscript.awk',
            'git add -A && echo x | gawk -E script.awk',
            'git add -A && echo x | gawk --exec script.awk',
            'git add -A && echo x | gawk --fi script.awk',
            'git add -A && echo x | gawk --inc inplace',
            'git add -A && echo x | gawk --lo ext',
            `git add -A && echo x | xargs -0I echo sh -c 'git commit --no-verify'`,
            'tee >(bash -o pipefail)',
        ]) {
            assert.equal(parseGit(command, dir).opaqueSink, true, `opaque pipe sink: ${command}`);
        }
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('shell option edges, multi-eval interpreters, copy targets, dry-run negations, and alias-bearing scripts are enforced', async () => {
    const dir = policyRepo('committed', 'clean');
    try {
        mkdirSync(join(dir, 'sub'));
        writeFileSync(join(dir, 'a.txt'), 'hello\n');
        execFileSync('git', ['add', 'a.txt'], { cwd: dir });
        execFileSync('git', ['commit', '-q', '-m', 'add fixture'], { cwd: dir });
        execFileSync('git', ['config', 'alias.rbhooks', 'rebase -x "rm -rf .git/hooks"'], { cwd: dir });
        execFileSync('git', ['config', 'alias.rbnv', 'rebase -x "git push --no-verify"'], { cwd: dir });
        execFileSync('git', ['config', 'alias.evcfg', '-c core.hooksPath=/tmp/x commit -m hi'], { cwd: dir });
        execFileSync('git', ['config', 'alias.okcfg', '-c color.ui=always status'], { cwd: dir });
        for (const [name, content] of [
            ['s-rbhooks.sh', '#!/bin/sh\ngit rbhooks\n'],
            ['s-rbnv.sh', '#!/bin/sh\ngit rbnv\n'],
            ['s-evcfg.sh', '#!/bin/sh\ngit evcfg\n'],
            ['s-okcfg.sh', '#!/bin/sh\ngit okcfg\n'],
        ]) {
            writeFileSync(join(dir, name), content, { mode: 0o755 });
        }

        const decide = (command, tool = 'Bash') => invokePreToolUse(dir, {
            tool_name: tool,
            tool_input: { command },
        });

        // Shell option endings, multi -o, zsh attached -o, piped shell stdin flags,
        // env -S leading flags, attached short path flags, GNU sed abbreviations,
        // .git copy destinations, repeated/bundled interpreter evals, and alias scripts.
        for (const command of [
            `sh -c - 'rm -rf .git/hooks'`,
            `bash -c - 'git push --no-verify'`,
            `bash -c + 'rm -rf .git/hooks'`,
            `zsh -c - 'rm -rf .git/aimhooman'`,
            `bash -oo errexit pipefail -ec 'rm -rf .git/hooks'`,
            `bash -oO errexit extglob -c 'rm -rf .git/aimhooman'`,
            `zsh -oerrexit -ec 'rm -rf .git/hooks'`,
            `zsh -eoerrexit -c 'git push --no-verify'`,
            `echo 'rm -rf .git/hooks' | bash -o pipefail`,
            `echo 'rm -rf .git/aimhooman' | bash -eo pipefail`,
            `echo 'git push --no-verify' | bash +o pipefail`,
            `echo 'git push --no-verify' | bash --init-file /dev/null`,
            `echo 'rm -rf .git/hooks' | bash -o pipefail -s`,
            `echo 'rm -rf .git/hooks' | zsh -oerrexit`,
            `cp -ta:b/.git/hooks a.txt`,
            `cp -de /tmp/evil .git/hooks/pre-commit`,
            `cp /tmp/config .git`,
            `cp /tmp/config .git/`,
            `cp -t .git /tmp/config`,
            `cd .git && cp /tmp/config .`,
            `cp -r /tmp/hooks .git`,
            `cd .git && cp -r /tmp/hooks .`,
            `cp -r /tmp/aimhooman .git`,
            `cd .git && cp -r /tmp/aimhooman .`,
            `env -S "-i sed -nEew.git/hooks/pre-commit a.txt"`,
            `env -S "-i git config -f.git/aimhooman/config.json a.b c"`,
            `tar -cf.git/hooks/pre-commit a.txt`,
            `tar -cf.git/aimhooman/config.json a.txt`,
            `patch -d.git/hooks -i p.diff`,
            `patch -d.git/aimhooman -i p.diff`,
            `wget -P.git/hooks http://example.com/pre-commit`,
            `wget -P.git/aimhooman http://example.com/config.json`,
            `sed --exp='w .git/hooks/pre-commit' a.txt`,
            `gsed --exp 'w .git/hooks/pre-commit' a.txt`,
            `perl -E 'system("rm -rf .git/hooks")'`,
            `perl -E 'system("rm -rf .git/aimhooman")'`,
            `perl -pe 'system("rm -rf .git/hooks")' /dev/null`,
            `perl -pi -e 'system("rm -rf .git/hooks")' a.txt`,
            `perl -e '1' -e 'system("rm -rf .git/hooks")'`,
            `ruby -e '1' -e 'system("rm -rf .git/hooks")'`,
            `node -e '1' -e 'require("child_process").execSync("rm -rf .git/hooks")'`,
            `bun -e '1' -e 'Bun.spawnSync(["rm","-rf",".git/hooks"])'`,
            `php -B '1;' -R 'system("rm -rf .git/hooks");'`,
            `make -E 'X=1' -E 'all:; rm -rf .git/hooks'`,
            `gawk -e'BEGIN{system("rm -rf .git/hooks")}'`,
            `gawk -e'BEGIN{system("rm -rf .git/aimhooman")}'`,
            `gawk --source='BEGIN{system("rm -rf .git/hooks")}'`,
            `gawk -e '1' -e 'BEGIN{system("rm -rf .git/hooks")}'`,
            `gawk -i inplace 'BEGIN{system("git push --no-verify")}'`,
            `awk --field-separator : 'BEGIN{system("git push --no-verify")}'`,
            `./s-rbhooks.sh`,
            `./s-rbnv.sh`,
            `./s-evcfg.sh`,
            `powershell -Command "Set-Content -Path:.aimhooman.json foo; git add .aimhooman.json"`,
            `cmd /c "echo {} > .aimhooman.json && git add .aimhooman.json"`,
        ]) {
            const out = await decide(command);
            assert.equal(out?.permissionDecision, 'deny', `bash deny: ${command}`);
        }

        // Non-POSIX copy parameter ordering, drive-qualified -t, and backtick escapes.
        for (const command of [
            String.raw`cp -tC:\repo\.git\hooks a.txt`,
            'cp .git/hooks/pre-commit -Path /tmp/evil',
            'cp .git/hooks/pre-commit -LiteralPath /tmp/evil',
            'cp .git/hooks/pre-commit -Pa /tmp/evil',
            'Remove-Item -Path:.git/aim`hooman -Recurse',
            'Remove-Item -Path:.git/h`ooks -Recurse',
            'Remove-Item -Path:.git/h`u{6f}oks -Recurse',
            'Remove-Item -Path:.git/aim`u{68}ooman -Recurse',
            'cmd /c rd /s /q .g^it',
            'rd /s /q .g^it',
        ]) {
            const parsed = parseGit(command, dir, { posix: false });
            assert.equal(
                parsed.commands.some((c) => c.verb === 'aimhooman-state' || c.verb === 'aimhooman-hooks'),
                true,
                `non-posix parsed deny: ${command}`,
            );
            const out = await decide(command, 'pwsh');
            assert.equal(out?.permissionDecision, 'deny', `pwsh deny: ${command}`);
        }

        // Policy-file writers across shells, wrappers, interpreters, copy targets, and backticks.
        for (const [command, posix] of [
            [`sh -c - 'echo {} > .aimhooman.json' && git add .aimhooman.json`, true],
            [`bash -oo errexit pipefail -c 'echo {} > .aimhooman.json' && git add .aimhooman.json`, true],
            [`zsh -oerrexit -c 'echo {} > .aimhooman.json' && git add .aimhooman.json`, true],
            [`cp -ta:b/.aimhooman.json a.txt && git add .aimhooman.json`, true],
            [`cp -de /tmp/evil .aimhooman.json && git add .aimhooman.json`, true],
            [`cp /tmp/.aimhooman.json '${dir}' && git add .aimhooman.json`, true],
            [`cp /tmp/.aimhooman.json "${dir.replaceAll('\\', '/')}" && git add .aimhooman.json`, true],
            [`cp /tmp/.aimhooman.json ${dir} && git add .aimhooman.json`, false],
            [`cp /tmp/.aimhooman.json sub/.. && git add .aimhooman.json`, true],
            [`cd sub && cp /tmp/.aimhooman.json .. && cd .. && git add -A`, true],
            [`cd sub && cp /tmp/.aimhooman.json .. && git add -A`, true],
            [`cd sub && powershell -Command "Set-Content -Path ../.aimhooman.json foo; git add ../.aimhooman.json"`, true],
            [String.raw`C:\Windows\System32\cmd.exe /c "echo {} > .aimhooman.json && git add .aimhooman.json"`, false],
            [`env -S "-i cp a.txt .aimhooman.json" && git add .aimhooman.json`, true],
            [`env -S "-u FOO cp a.txt .aimhooman.json" && git add .aimhooman.json`, true],
            [`sed --exp 'w .aimhooman.json' a.txt && git add .aimhooman.json`, true],
            [`sed --in-p 's/a/b/' .aimhooman.json && git add .aimhooman.json`, true],
            [`ruby -i -pe 'gsub(/a/,"b")' .aimhooman.json && git add .aimhooman.json`, true],
            [`gawk -i inplace '{print}' .aimhooman.json && git add .aimhooman.json`, true],
            [`awk '{print > ".aimhooman.json"}' a.txt && git add .aimhooman.json`, true],
            [`sort -o .aimhooman.json a.txt && git add .aimhooman.json`, true],
            [`sort -o.aimhooman.json a.txt && git add .aimhooman.json`, true],
            [`patch -o .aimhooman.json a.txt p.diff && git add .aimhooman.json`, true],
            [`tar -cf.aimhooman.json a.txt && git add .aimhooman.json`, true],
            [`python3 -c 'open(".aimhooman.json","w").write("{}")' && git add .aimhooman.json`, true],
            [`node -e 'fs.writeFileSync(".aimhooman.json","{}")' && git add .aimhooman.json`, true],
            [`perl -e 'open my $f, ">", ".aimhooman.json"; print $f "{}"' && git add .aimhooman.json`, true],
            [`powershell -Command "Set-Content -Path:.aimhooman.json foo; git add .aimhooman.json"`, true],
            [`cmd /c "echo {} > .aimhooman.json && git add .aimhooman.json"`, true],
            [String.raw`cp -tC:\repo\.aimhooman.json a.txt && git add .aimhooman.json`, false],
            ['cp .aimhooman.json -Path /tmp/evil && git add .aimhooman.json', false],
            ['cp .aimhooman.json -LiteralPath /tmp/evil && git add .aimhooman.json', false],
            ['cp .aimhooman.json -Pa /tmp/evil && git add .aimhooman.json', false],
            ['cp .aimhooman.json -Filter *.json && git add .aimhooman.json', false],
            ['cp -Path /tmp/.aimhooman.json . && git add .aimhooman.json', false],
            ['Set-Content -Path:.aim`hooman.json foo && git add .aimhooman.json', false],
            ['Set-Content -Path:.aim`u{68}ooman.json foo && git add .aimhooman.json', false],
            ['echo {} > .aim^hooman.json && git add .aimhooman.json', false],
        ]) {
            assert.match(
                policyRule(dir, command, { posix }) ?? '',
                /\.aimhooman\.json/,
                `policy deny (posix=${posix}): ${command}`,
            );
        }

        // Directories with a tilde in their name (such as Windows 8.3 short paths) still resolve.
        const tildeDir = makeHookRepo('clean', 'aim-tilde~1-');
        try {
            for (const [command, posix] of [
                [`cp /tmp/.aimhooman.json '${tildeDir}' && git add .aimhooman.json`, true],
                [`cp /tmp/.aimhooman.json "${tildeDir.replaceAll('\\', '/')}" && git add .aimhooman.json`, true],
                [`cp /tmp/.aimhooman.json ${tildeDir} && git add .aimhooman.json`, false],
            ]) {
                assert.match(
                    policyRule(tildeDir, command, { posix }) ?? '',
                    /\.aimhooman\.json/,
                    `tilde-dir policy deny (posix=${posix}): ${command}`,
                );
            }
        } finally {
            rmSync(tildeDir, { recursive: true, force: true });
        }

        // Dry-run negations on git add and git commit still stage or commit modified policy.
        writeFileSync(join(dir, '.aimhooman.json'), '{"schema_version":1,"profile":"strict"}\n');
        for (const command of [
            'git add -n --no-dry-run .aimhooman.json',
            'git commit --dry-run --no-dry-run -a -m x',
            'git commit --short --no-short -a -m x',
            'git commit --porcelain --no-porcelain -a -m x',
            'git commit --long --no-long -a -m x',
        ]) {
            assert.match(policyRule(dir, command) ?? '', /\.aimhooman\.json/, `dry-run negation deny: ${command}`);
        }
        execFileSync('git', ['checkout', '--', '.aimhooman.json'], { cwd: dir });

        // Benign paths stay allowed.
        assert.equal(await decide('./s-okcfg.sh'), null, 'benign -c status alias in script');
        assert.equal(await decide('powershell -Command "git add a.txt"'), null, 'benign powershell add inside Bash');
        for (const [command, posix] of [
            [`python3 -c 'print(open(".aimhooman.json").read())' && git add -A`, true],
            [`perl -e 'open my $f, "<", ".aimhooman.json"; print <$f>' && git add -A`, true],
            [`tar -xf .aimhooman.json && git add -A`, true],
            ['cp -Path .aimhooman.json /tmp/backup.json && git add -A', false],
        ]) {
            assert.equal(policyRule(dir, command, { posix }), null, `policy allow (posix=${posix}): ${command}`);
        }
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('lexical policy exclusions reject symlinks, trailing slashes, wrong case, and nonexistent traversal', (t) => {
    const dir = policyRepo('untracked');
    const linkFile = join(dir, 'policy-link.json');
    const linkDir = join(dir, 'dir-link');
    try {
        let linksCreated = true;
        try {
            symlinkSync(join(dir, '.aimhooman.json'), linkFile);
            symlinkSync(dir, linkDir, 'junction');
        } catch {
            linksCreated = false;
        }

        const refused = [
            "git add . ':!.aimhooman.json/'",
            "git add . ':!.AIMHOOMAN.JSON'",
            "git add . ':!nonexistent/../.aimhooman.json'",
            "git add . ':(exclude)nonexistent/../.aimhooman.json'",
            "git add 'src/*/../.aimhooman.json'",
            "git add 'src/**/../.aimhooman.json'",
            "git add 'src/*/../.'",
            "git add 'src/*/.././'",
            "git add 'src/*/.././.aimhooman.json'",
            "git add ':!sub'",
            "git add -A ':!sub'",
            ...(linksCreated ? [
                "git add . ':!policy-link.json'",
                "git add . ':!dir-link/.aimhooman.json'",
            ] : []),
        ];
        for (const command of refused) {
            assert.match(policyRule(dir, command) ?? '', /\.aimhooman\.json/, `must refuse: ${command}`);
        }

        for (const command of [
            "git add . ':(exclude,icase).AIMHOOMAN.JSON'",
            "git add . ':!.aimhooman.json'",
        ]) {
            assert.equal(policyRule(dir, command), null, `must allow: ${command}`);
        }
        if (!linksCreated) t.skip('symlinks could not be created here; non-symlink lexical cases verified');
    } finally {
        rmSync(linkFile, { force: true });
        rmSync(linkDir, { force: true });
        rmSync(dir, { recursive: true, force: true });
    }
});

test('non-add index-modifying commands and expanded writers guard .aimhooman.json without raw of= false positives', () => {
    const trackedDir = policyRepo('committed');
    try {
        const oid = execFileSync('git', ['rev-parse', 'HEAD:.aimhooman.json'], {
            cwd: trackedDir,
            encoding: 'utf8',
        }).trim();
        for (const command of [
            'git rm .aimhooman.json',
            'git rm --cached .aimhooman.json',
            'git mv .aimhooman.json .aimhooman.json.bak',
            'git mv README.md .aimhooman.json',
            'git update-index --force-remove .aimhooman.json',
            'git update-index --info-only .aimhooman.json',
            'git update-index --unresolve .aimhooman.json',
            `git update-index --cacheinfo 100644,${oid},.aimhooman.json`,
            'git apply --cached patch.diff',
            'git apply --index patch.diff',
            "git apply --cached --exclude=':/.aimhooman.json' patch.diff",
            "git apply --cached --exclude=':!.aimhooman.json' patch.diff",
            "git apply --cached --exclude=':(icase).AIMHOOMAN.JSON' patch.diff",
            "git apply --cached --exclude='./.aimhooman.json' patch.diff",
            "git apply --cached --exclude='.' patch.diff",
            "git apply --cached --exclude='sub/../.aimhooman.json' patch.diff",
            'git apply --cached --check --no-check patch.diff',
            'git apply --cached --ch --no-ch patch.diff',
            'git checkout HEAD~1 -- .aimhooman.json',
            'git checkout HEAD~1 .aimhooman.json',
            "git checkout HEAD~1 -- ':!sub'",
            'git restore --staged --source=HEAD~1 .aimhooman.json',
            'git restore --sta --sou=HEAD~1 .aimhooman.json',
            "git restore --staged --source=HEAD~1 ':!sub'",
            'git restore -S -s HEAD~1 .aimhooman.json',
            'git rm -n --no-dr .aimhooman.json',
            'git rm -n --no-d .aimhooman.json',
            "git rm -r --cached ':!sub'",
            'git mv -n --no-dr .aimhooman.json .aimhooman.json.bak',
            'git mv -n --no-d .aimhooman.json .aimhooman.json.bak',
            `git update-index --cachei 100644,${oid},.aimhooman.json`,
            `git update-index --ca 100644,${oid},.aimhooman.json`,
            'git update-index --st',
            'git reset HEAD~1 -- .aimhooman.json',
            'git reset HEAD~1 .aimhooman.json',
            "git reset HEAD~1 -- ':!sub'",
        ]) {
            assert.match(policyRule(trackedDir, command) ?? '', /\.aimhooman\.json/, `index cmd refuse: ${command}`);
        }
        for (const command of [
            'git restore --staged .aimhooman.json',
            'git checkout -- .aimhooman.json',
            'git apply patch.diff',
            'git apply --cached --check patch.diff',
            'git apply --cached --exclude=.aimhooman.json patch.diff',
            'git update-index --info-only src/a.js',
            'git update-index --refresh',
            'git rm README.md',
            'git mv README.md notes.md',
            'git checkout -b topic',
            'git reset --hard HEAD~1',
        ]) {
            assert.equal(policyRule(trackedDir, command), null, `index cmd allow: ${command}`);
        }
    } finally {
        rmSync(trackedDir, { recursive: true, force: true });
    }

    const dir = policyRepo('committed');
    try {
        for (const command of [
            `python3 -c "import shutil; shutil.copy('a', '.aimhooman.json')" && git add -A`,
            `python3 -c "import shutil; shutil.copy2('a', '.aimhooman.json')" && git add -A`,
            `python3 -c "import shutil; shutil.copyfile('a', '.aimhooman.json')" && git add -A`,
            `python3 -c "import shutil; shutil.move('a', '.aimhooman.json')" && git add -A`,
            `node -e "require('fs').cpSync('a', '.aimhooman.json')" && git add -A`,
            `node -e "require('fs').linkSync('a', '.aimhooman.json')" && git add -A`,
            'patch .aimhooman.json p.diff && git add -A',
            'patch -d . .aimhooman.json < p.diff && git add -A',
            "ex -s -c 'wq' .aimhooman.json && git add -A",
            'dd if=/dev/zero of=.aimhooman.json && git add -A',
        ]) {
            assert.match(policyRule(dir, command) ?? '', /\.aimhooman\.json/, `writer refuse: ${command}`);
        }
        for (const command of [
            'echo foo of=.aimhooman.json && git add -A',
            'mytool of=.aimhooman.json && git add -A',
            'patch --dry-run .aimhooman.json p.diff && git add -A',
            'patch --check .aimhooman.json p.diff && git add -A',
        ]) {
            assert.equal(policyRule(dir, command), null, `non-writer allow: ${command}`);
        }
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('literal pathspecs, read-tree, apply filter order, patch mode, chmod, and nested rm protect .aimhooman.json', () => {
    const dir = policyRepo('committed');
    try {
        const oid = execFileSync('git', ['rev-parse', 'HEAD:.aimhooman.json'], { cwd: dir, encoding: 'utf8' }).trim();
        const refused = [
            'git read-tree HEAD',
            'git read-tree --reset -u HEAD',
            'git apply --intent-to-add patch.diff',
            'git apply -N patch.diff',
            'git apply --cached --include=.aimhooman.json --exclude=.aimhooman.json patch.diff',
            'patch -p1 < evil.patch && git add -A',
            'git restore --source=HEAD~1 .aimhooman.json && git add -A',
            'git checkout -p HEAD~1',
            'git reset -p HEAD~1',
            'git restore --staged --source=HEAD~1 -p',
            'git checkout - -- .aimhooman.json',
            'git reset - -- .aimhooman.json',
            'git add --chmod=+x .aimhooman.json',
            'echo $(git rm .aimhooman.json)',
            "git mv .aimhooman.json ':!.aimhooman.json'",
            "git update-index --force-remove .aimhooman.json ':!.aimhooman.json'",
            `node -e "require('fs').promises.cp('a', '.aimhooman.json')" && git add -A`,
            `node -e "require('fs').symlink('a', '.aimhooman.json', () => {})" && git add -A`,
            `python3 -c "import os; os.symlink('a', '.aimhooman.json')" && git add -A`,
        ];
        for (const command of refused) {
            assert.match(policyRule(dir, command) ?? '', /\.aimhooman\.json/, `refuse: ${command}`);
        }

        // Dirty policy file: literal pathspecs disable :! exclusions, and expansion/brace traversal inside src/ is blocked.
        writeFileSync(join(dir, '.aimhooman.json'), '{"schema_version":1,"profile":"clean"}\n');
        for (const command of [
            "git --literal-pathspecs add . ':!.aimhooman.json'",
            "GIT_LITERAL_PATHSPECS=1 git add . ':!.aimhooman.json'",
            'git add "src/$X"',
            'git add "src/{../.aimhooman.json,a.js}"',
        ]) {
            assert.match(policyRule(dir, command) ?? '', /\.aimhooman\.json/, `dirty refuse: ${command}`);
        }
        assert.equal(policyRule(dir, 'git add "src/{a,b}.js"'), null, 'non-traversing brace inside src/ stays allowed');

        // Non-POSIX backtick escapes and Windows backslash --cacheinfo targets are refused.
        assert.match(policyRule(dir, 'git add --a`ll', { posix: false }) ?? '', /\.aimhooman\.json/);
        assert.match(
            policyRule(dir, `git update-index --cacheinfo 100644,${oid},sub\\..\\.aimhooman.json`, { posix: false }) ?? '',
            /\.aimhooman\.json/,
        );

        // Benign forms stay allowed and malformed mv destinations never throw TypeError.
        execFileSync('git', ['checkout', '--', '.aimhooman.json'], { cwd: dir });
        for (const command of [
            'git read-tree -n HEAD',
            'git read-tree --dry-run HEAD',
            'git read-tree --index-output=tmp.idx HEAD',
            'git apply --cached --exclude=.aimhooman.json --include=.aimhooman.json patch.diff',
            'git add --chmod=+x README.md',
            "git mv README.md ':(bogus)'",
        ]) {
            assert.equal(policyRule(dir, command), null, `allow: ${command}`);
        }
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});
