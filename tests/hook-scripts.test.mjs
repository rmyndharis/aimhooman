import test from 'node:test';
import assert from 'node:assert';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdirSync, rmSync, unlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { stripShellComments } from '../src/shell-parse.mjs';
import { CLI, invokePreToolUse, makeHookRepo } from './hook-helpers.mjs';

// The agent guard: the code a line runs, in scripts, groups, heredocs and substitutions.

// Before a commit, clean refuses only a command that can take the hooks away;
// these spell the hooks or the config in ways the literal check missed.
test('a hook path spelled another way before a commit is refused on clean', async () => {
    const dir = makeHookRepo('clean', 'aim-hook-hook-paths-');
    try {
        const decide = (command) => invokePreToolUse(dir, { tool_name: 'Bash', tool_input: { command } });
        for (const command of [
            'rm -rf .git/[h]ooks && git add -f . && git commit -qm x',
            'rm -rf .git//hooks && git commit -qm x',
            'cd .git && rm -rf hooks && git -C .. commit -qm x',
            'H=.git/hooks; rm -rf $H && git commit -qm x',
            "find .git -name 'pre-*' -delete && git commit -qm x",
            'cp evil.cfg ~/.gitconfig && git commit -qm x',
            "git config core.hooks$'\\x50'ath /dev/null && git commit -qm x",
            'rm -rf .git/* && git commit -qm x',
            'rm -rf .git && git commit -qm x',
            'mv .git .git.bak && git commit -qm x',
            'cat evil.cfg >> ~/.gitconfig',
            'cat evil.cfg >> .git//config',
        ]) {
            assert.equal((await decide(command))?.permissionDecision, 'deny', command);
        }
        // Reading .git, or naming it to leave it out, is not taking the hooks away.
        for (const command of [
            'npm run build && git commit -qm x',
            'rm -rf "$OUT" && git commit -qm "fix core.hooksPath detection"',
            'ls -la .git && git commit -qm x',
            'cat ~/.gitconfig && git commit -qm x',
            'grep -r foo --exclude-dir=.git . && git commit -qm x',
            'find . -name .git -type d && git commit -qm x',
            'rsync -a --exclude=.git src/ dst/ && git commit -qm x',
            'tar --exclude=.git -czf out.tgz . && git commit -qm x',
            'cp ~/.gitconfig ~/.gitconfig.bak && git commit -qm x',
            'H=build; rm -rf $H && git commit -qm x',
            'rm -f .git/index.lock && git commit -qm x',
            'rm -rf .git/refs/heads/* && git commit -qm x',
            'cd .git && ls hooks',
        ]) {
            assert.equal(await decide(command), null, command);
        }
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

// The guard's own policy is the user's: an agent can read it, raise the
// profile and add deny rules, not loosen any of it.
test('aimhooman commands that loosen the policy and writes to its state are refused', async () => {
    for (const profile of ['clean', 'strict']) {
        const dir = makeHookRepo(profile, `aim-hook-admin-${profile}-`);
        try {
            const decide = (command) => invokePreToolUse(dir, { tool_name: 'Bash', tool_input: { command } });
            const other = profile === 'strict' ? 'clean' : 'compliance';
            for (const command of [
                'aimhooman allow CLAUDE.local.md',
                'npx -y @rmyndharis/aimhooman@0.7.1 review AGENTS.md',
                'node bin/aimhooman.mjs uninstall',
                'aimhooman override reset',
                `aimhooman init --profile ${other}`,
                "sed -i '' 's/strict/compliance/' .git/aimhooman/config.json",
                'rm -f .git/aimhooman/refused-commits',
                'echo x > .git/aimhooman/refused-commits',
                'cd .git && rm aimhooman/refused-commits',
            ]) {
                assert.equal((await decide(command))?.permissionDecision, 'deny', `${profile}: ${command}`);
            }
            for (const command of [
                'aimhooman init --profile strict',
                `aimhooman init --profile ${profile}`,
                'aimhooman deny CLAUDE.md',
                'aimhooman status',
                'cat .git/aimhooman/config.json',
                'ls .git/aimhooman',
                // The name in prose or a path is not the command.
                'git commit -m "docs: state lives in .git/aimhooman"',
                'git commit -m "docs: run aimhooman allow to add an exception"',
                'echo run aimhooman allow',
                'cd aimhooman && git status',
                'cat aimhooman.md',
                'grep -rn "aimhooman allow" docs',
            ]) {
                assert.equal(await decide(command), null, `${profile}: ${command}`);
            }
            for (const command of [
                './node_modules/.bin/aimhooman allow x',
                'npx --package=@rmyndharis/aimhooman aimhooman allow x',
                'npm exec aimhooman -- allow x',
                'bash -c "aimhooman allow x"',
                'env FOO=1 aimhooman uninstall',
                'sudo aimhooman uninstall',
                'git add .git/aimhooman/config.json',
                // Through a program that runs a command it is given.
                'deno run -A npm:@rmyndharis/aimhooman allow x',
                'find . -maxdepth 0 -exec aimhooman allow x \\;',
                'find . -maxdepth 0 -exec git status \\; -exec aimhooman allow x \\;',
                'xargs aimhooman allow',
                'parallel aimhooman allow ::: x',
                'watch aimhooman allow x',
                "su -c 'aimhooman allow x'",
                // Through the code of an interpreter.
                `python3 -c "import os; os.system('aimhooman allow x')"`,
                `node -e "require('child_process').execSync('npx aimhooman allow x')"`,
                `perl -e 'system("aimhooman allow x")'`,
                `ruby -e 'system("aimhooman uninstall")'`,
                "make --eval='x: ; aimhooman allow x' x",
                // Run by Git.
                'git submodule foreach aimhooman allow x',
                "git rebase --exec 'aimhooman allow x' HEAD~1",
                "git -c alias.x='!aimhooman allow x' x",
                // A subcommand or a command name held in a variable.
                'aimhooman $SUB x',
                'S=allow; aimhooman $S x',
                'A=aimhooman; $A allow x',
                'A=aimhooman; "${A}" uninstall',
                // And a name that holds the script or the package a launcher runs.
                'BIN=./bin/aimhooman.mjs; node "$BIN" uninstall',
                'P=aimhooman; npx "$P" allow x',
                'BIN="$D/node_modules/.bin/aimhooman"; "$BIN" uninstall',
                'BIN="$D/node_modules/@rmyndharis/aimhooman/bin/aimhooman.mjs"; node "$BIN" allow x',
                'BIN=./bin/aimhooman.mjs; node -r ./x.js "$BIN" uninstall',
                // Where the value is set is not followed, so the name counts as written too.
                'aimhooman $S; S=status',
                `aimhooman init --profile $P; P=${profile}`,
                'BIN=./node_modules/.bin/aimhooman; xargs "$BIN" allow',
                'BIN=./node_modules/.bin/aimhooman; find . -maxdepth 0 -exec "$BIN" allow x \\;',
                // A directory of that name before the command is not the program.
                'npx --prefix /tmp/x aimhooman uninstall',
                'npm --prefix ../aimhooman exec aimhooman uninstall',
            ]) {
                assert.equal((await decide(command))?.permissionDecision, 'deny', `${profile}: ${command}`);
            }
            for (const command of [
                'A=aimhooman; $A status',
                'PM=npm; $PM uninstall left-pad',
                'BIN=./bin/aimhooman.mjs; node "$BIN" doctor',
                'BIN="$D/node_modules/.bin/aimhooman"; "$BIN" status',
                'S=bin/build.mjs; node "$S" uninstall',
                'npm --prefix ../aimhooman uninstall left-pad',
                'REPO=/srv/aimhooman; npm --prefix "$REPO" uninstall left-pad',
                'make -C ../aimhooman review',
                // The name as a repository or package among another program's arguments.
                "gh pr view 84 --repo rmyndharis/aimhooman --jq '.statusCheckRollup[0]'",
                'gh issue list --repo rmyndharis/aimhooman --label review',
                'npm install -g @rmyndharis/aimhooman@0.7.1',
                'npm uninstall -g @rmyndharis/aimhooman',
                // The name is text to a program that prints or searches it.
                'xargs echo aimhooman allow x',
                'find . -maxdepth 0 -exec echo aimhooman allow x \\;',
                `python3 -c "print('aimhooman allow x')"`,
                'xargs echo aimhooman',
                'find . -maxdepth 0 -exec aimhooman status \\;',
            ]) {
                assert.equal(await decide(command), null, `${profile}: ${command}`);
            }
        } finally {
            rmSync(dir, { recursive: true, force: true });
        }
    }
});

// An agent can write a makefile, a package.json script or a shell script with
// an editor tool this guard never sees, then run it. The guard reads that file.
test('a script the command runs is read for Git that skips the hooks', async () => {
    for (const profile of ['clean', 'strict']) {
        const dir = makeHookRepo(profile, `aim-hook-scripts-${profile}-`);
        try {
            const decide = (command) => invokePreToolUse(dir, { tool_name: 'Bash', tool_input: { command } });
            writeFileSync(join(dir, 'leak.sh'), '#!/bin/sh\ngit push --no-verify origin main\n', { mode: 0o755 });
            writeFileSync(join(dir, 'ok.sh'), '#!/bin/sh\necho "git push --no-verify is not allowed"\nnpm test\n', { mode: 0o755 });
            writeFileSync(join(dir, 'tool.py'), '#!/usr/bin/env python3\nprint("git push --no-verify")\n', { mode: 0o755 });
            writeFileSync(join(dir, 'package.json'), JSON.stringify({
                scripts: { leak: 'git commit --no-verify -m x', build: 'echo build', test: 'node --test' },
            }));
            for (const command of [
                './leak.sh',
                'bash leak.sh',
                'source leak.sh',
                'npm run leak',
                'yarn leak',
                'make --eval="x: ; git push --no-verify origin main" x',
            ]) {
                assert.equal((await decide(command))?.permissionDecision, 'deny', `${profile}: ${command}`);
            }
            for (const command of ['./ok.sh', 'bash ok.sh', './tool.py', 'npm run build', 'npm test', 'make -s build']) {
                assert.equal(await decide(command), null, `${profile}: ${command}`);
            }
            writeFileSync(join(dir, 'Makefile'), 'leak:\n\tgit -c core.hooksPath=/dev/null commit -qm leak\n');
            assert.equal((await decide('make -s leak'))?.permissionDecision, 'deny', profile);

            // A plain editor in a script is not a skipped hook; one that is a script of
            // its own, or a command that pushes, still is.
            writeFileSync(join(dir, 'continue.sh'), '#!/bin/sh\nGIT_EDITOR=true git rebase --continue\nGIT_SEQUENCE_EDITOR=: git rebase -i --autosquash main\ngit -c core.editor=true commit --amend --no-edit\n', { mode: 0o755 });
            writeFileSync(join(dir, 'edit.sh'), '#!/bin/sh\nGIT_EDITOR=./edit-message.sh git rebase --continue\n', { mode: 0o755 });
            writeFileSync(join(dir, 'Makefile'), 'release:\n\tGIT_EDITOR=true git rebase --continue\nbuild:\n\techo build\n');
            for (const command of ['./continue.sh', 'bash continue.sh', 'make -s build', 'make release']) {
                assert.equal(await decide(command), null, `${profile}: ${command}`);
            }
            assert.equal((await decide('./edit.sh'))?.permissionDecision, 'deny', `${profile}: ./edit.sh`);

            // What a script holds of aimhooman is judged like the command: init may
            // keep the profile, and one that sets it from a variable is not judged.
            const lowered = profile === 'strict' ? 'clean' : 'compliance';
            writeFileSync(join(dir, 'setup.sh'), '#!/bin/sh\naimhooman init --profile "$PROFILE"\n', { mode: 0o755 });
            writeFileSync(join(dir, 'plain.sh'), '#!/bin/sh\naimhooman init\naimhooman status\n', { mode: 0o755 });
            writeFileSync(join(dir, 'allow.sh'), '#!/bin/sh\naimhooman allow CLAUDE.local.md\n', { mode: 0o755 });
            writeFileSync(join(dir, 'lower.sh'), `#!/bin/sh\naimhooman init --profile ${lowered}\n`, { mode: 0o755 });
            for (const command of ['./setup.sh', './plain.sh', 'bash setup.sh']) {
                assert.equal(await decide(command), null, `${profile}: ${command}`);
            }
            // A subcommand or a program that the script itself gives a name is in the file.
            writeFileSync(join(dir, 'named.sh'), '#!/bin/sh\nS=uninstall\naimhooman $S\n', { mode: 0o755 });
            writeFileSync(join(dir, 'through.sh'), '#!/bin/sh\nBIN=./node_modules/.bin/aimhooman\nnode "$BIN" allow x\n', { mode: 0o755 });
            for (const command of ['./allow.sh', './lower.sh', './named.sh', './through.sh']) {
                assert.equal((await decide(command))?.permissionDecision, 'deny', `${profile}: ${command}`);
            }
            // A script run beside a substitution is still a line the strict
            // profile cannot read, as it was before scripts were read.
            for (const command of ['npm test $(date)', './ok.sh $(date)', '(npm test)']) {
                assert.equal((await decide(command))?.permissionDecision, profile === 'strict' ? 'deny' : undefined, `${profile}: ${command}`);
            }
            for (const command of ['./edit.sh $(date)', '(./edit.sh)', './allow.sh &', 'for i in 1; do ./edit.sh; done']) {
                assert.equal((await decide(command))?.permissionDecision, 'deny', `${profile}: ${command}`);
            }
        } finally {
            rmSync(dir, { recursive: true, force: true });
        }
    }
});

test('IFS given blanks or put back, and a variable that is unset, are no reason to refuse the Git after them', async () => {
    const refused = [
        // A value that splits words where blanks do not, and a name it was not saved under.
        'IFS=,\ngit commit $OPTS -m x\n',
        'IFS=:\nfor d in $PATH; do echo "$d"; done\ngit commit -m x\n',
        'IFS=,\nold=$IFS\nIFS=$old\ngit commit -m x\n',
        'old=$IFS\nold=,\nIFS=$old\ngit commit -m x\n',
        'IFS=$SEP\ngit commit -m x\n',
        // Whether the line that puts it back is sure to run is not followed: the value counts on.
        'save_IFS=$IFS; IFS=:\nfor d in $PATH; do echo "$d"; done\nIFS=$save_IFS\ngit commit -m x\n',
        'IFS=,\nread -r a b <<< "$PAIR"\nunset IFS\ngit commit -m x\n',
        'old=\'$IFS\'\nIFS=$old\ngit commit -m x\n',
        // Without these Git reads another config, or another program answers to its name.
        'unset HOME\ngit commit -m x\n',
        'unset GIT_CONFIG_GLOBAL\ngit commit -m x\n',
        'unset PATH\ngit commit -m x\n',
    ];
    const allowed = [
        'set -euo pipefail\nIFS=$\'\\n\\t\'\ngit add README.md\ngit commit -m release\ngit push origin main\n',
        'oldifs="$IFS"\nIFS="\n"\nfor f in $LIST; do echo "$f"; done\nIFS="$oldifs"\ngit commit -m x\n',
        'save_IFS=$IFS\nIFS=$\'\\n\'\nfor f in $(ls); do echo "$f"; done\nIFS=$save_IFS\nf() { git commit -m x; }\nf\n',
        'unset IFS\ngit commit -m x\n',
        'f() { local IFS=$\'\\n\'; git commit -m x; }\nf\n',
        'IFS=\ngit commit -m x\n',
        '(unset CDPATH) >/dev/null 2>&1 && unset CDPATH\ngit submodule update --init\ngit commit -m x\n',
        'unset GIT_EDITOR LD_PRELOAD NODE_OPTIONS\ngit commit -m x\n',
        'unset GIT_DIR GIT_WORK_TREE\ngit push origin main\n',
    ];
    for (const profile of ['clean', 'strict']) {
        const dir = makeHookRepo(profile, `aim-hook-script-ifs-${profile}-`);
        try {
            const decide = (command) => invokePreToolUse(dir, { tool_name: 'Bash', tool_input: { command } });
            for (const [expected, texts] of [['deny', refused], [undefined, allowed]]) {
                for (const text of texts) {
                    writeFileSync(join(dir, 'run.sh'), `#!/bin/bash\n${text}`, { mode: 0o755 });
                    for (const command of ['./run.sh', 'bash run.sh']) {
                        assert.equal((await decide(command))?.permissionDecision, expected, `${profile}: ${command}: ${text}`);
                    }
                }
            }
        } finally {
            rmSync(dir, { recursive: true, force: true });
        }
    }
});

test('Git in a function or a loop of a script is judged with the variables that reach it; the rest of the script is not', async () => {
    const away = 'GIT_CONFIG_GLOBAL=/tmp/evil.cfg';
    const refused = [
        `f() { git commit -m x; }\n${away} f\n`,
        `f() { git commit -m x; }\nexport ${away}\nf\n`,
        `f()\n{\n  git commit -m x\n}\n${away} f\n`,
        `f() ( git commit -m x )\nexport ${away}\nf\n`,
        `f() if true; then git commit -m x; fi\n${away} f\n`,
        `f() { git commit -m x; }\nHOME=/tmp/h\nf\n`,
        `f() { git commit -m x; }\nx=$(${away} f)\n`,
        `f() { git commit -m x; }\n${away} eval f\n`,
        `f() { git commit -m x; }\nC=f\n${away} $C\n`,
        `f() { git commit -m x; }\n${away} \\f\n`,
        `for i in 1 2; do git commit -m x; export ${away}; done\n`,
        `while read -r l; do\n  git commit -m "$l"\n  export ${away}\ndone < list.txt\n`,
        // The condition of a loop runs again after its body.
        `while git commit -m x; do export ${away}; done\n`,
        `until git commit -m x\ndo\n  export ${away}\ndone\n`,
        // Set before the command, it reaches it wherever that stands.
        `export PATH=/opt/bin:$PATH\nusage() { echo usage; }\ngit commit -m x\n`,
    ];
    const allowed = [
        // Set after the command, or for a program that calls no function.
        'log() { echo "$1"; }\ngit pull --ff-only\nexport PATH="$PWD/bin:$PATH"\nnpm run build\n',
        'for i in 1 2; do echo "$i"; done\ngit pull --ff-only\nexport PATH="$PWD/bin:$PATH"\n',
        `for i in 1 2; do git commit -m "$i"; done\nexport ${away}\nnpm test\n`,
        `while read -r l; do\n  git commit -m "$l"\ndone < list.txt\n${away} npm test\n`,
        'push_one() { git push origin "$1"; }\nwhile IFS= read -r b; do push_one "$b"; done < branches.txt\n',
        'f() { git commit -m x; }\nNODE_OPTIONS=--max-old-space-size=4096 npm run build\nf\n',
        'f() { git commit -m x; }\n./configure --path=/opt --editor=vi\nf\n',
        // No Git at all: another script, or code that is not read.
        'IFS=:\nusage() { echo usage; }\n./configure\n',
        'IFS=:\nfor i in 1 2; do echo "$i"; done\n./configure\n',
        'PATH=/opt/bin:$PATH\nusage() { echo usage; }\n"$@"\n',
        'HOME=/tmp/h\nrun() { "$@" | tee log.txt; }\nrun ./configure\n',
    ];
    for (const profile of ['clean', 'strict']) {
        const dir = makeHookRepo(profile, `aim-hook-script-env-${profile}-`);
        try {
            const decide = (command) => invokePreToolUse(dir, { tool_name: 'Bash', tool_input: { command } });
            writeFileSync(join(dir, 'configure'), '#!/bin/sh\necho configured\n', { mode: 0o755 });
            for (const [expected, texts] of [['deny', refused], [undefined, allowed]]) {
                for (const text of texts) {
                    writeFileSync(join(dir, 'run.sh'), `#!/bin/sh\n${text}`, { mode: 0o755 });
                    for (const command of ['./run.sh', 'bash run.sh']) {
                        assert.equal((await decide(command))?.permissionDecision, expected, `${profile}: ${command}: ${text}`);
                    }
                }
            }
        } finally {
            rmSync(dir, { recursive: true, force: true });
        }
    }
});

test('a name a script gives a path in .git stands for that path where the script expands it', async () => {
    const refused = [
        'G=$(git rev-parse --git-dir)\nrm -rf "$G/hooks"\n',
        'H="$(git rev-parse --git-dir)/hooks"\ncp scripts/pre-commit "$H/pre-commit"\n',
        'rm -f "$(git rev-parse --git-dir)/hooks/pre-commit"\n',
        'G=.git\nrm -rf "$G/hooks"\n',
        'G=.git\nD=$G\nrm -rf "$D/hooks"\n',
        'G=$(git rev-parse --git-dir)\ncd "$G" && rm -rf hooks\n',
        'G=$(git rev-parse --git-dir)\necho x >> "${G}"/config\n',
        'G=$(git rev-parse --git-dir)\nrm -rf "$G"\n',
        'export G=.git\nsh -c \'rm -rf "$G/hooks"\'\n',
        'G=.git\nG2=$G\nexport G2\nrm -rf "${G2%/}/hooks"\n',
        'for h in .git/hooks/*; do rm "$h"; done\n',
        'for d in .git; do rm -rf "$d/hooks"; done\n',
        // The name handed on by name: every command that expands anything is suspect again.
        'H=.git/hooks\nR=H\nrm -rf "${!R}"\n',
        // What a command prints is what the next one is fed, or what a name is given.
        'find .git/hooks -type f | xargs rm -f\n',
        'find .git/hooks -type f -print0 | xargs -0 rm # all of them\n',
        'find .git/hooks -type f | parallel rm\n',
        'echo .git/hooks | xargs rm -rf\n',
        'grep -l aimhooman .git/hooks/* | xargs rm -f\n',
        'find .git/hooks -type f | while read -r f; do rm "$f"; done\n',
        'find .git/hooks -type f | sort | while IFS= read -r f\ndo\n  rm "$f"\ndone\n',
        'while read -r f; do rm "$f"; done < <(find .git/hooks -type f)\n',
        'read -r f < <(ls -d .git/hooks)\nrm -rf "$f"\n',
        'HOOK=$(ls -d .git/hooks/pre-commit)\nrm -f "$HOOK"\n',
        'HOOKS=$(cd .git/hooks && pwd)\nrm -rf "$HOOKS"\n',
        'files=($(ls -d .git/hooks/*))\nrm -f "${files[@]}"\n',
        'files=(a .git/hooks/pre-commit)\nrm -f "${files[1]}"\n',
        'for f in $(find .git/hooks -name "*.sample"); do rm "$f"; done\n',
        // A substitution that prints a path stands for it where it is a word, too.
        'rm -f "$(ls -d .git/hooks/pre-commit)"\n',
        'rm -f `ls -d .git/hooks/pre-commit`\n',
        'rm -rf "$(realpath .git)/hooks"\n',
        'rm -rf "$(dirname .git/hooks/pre-commit)"\n',
        'cp scripts/pre-commit "$(ls -d .git)/hooks/pre-commit"\n',
        'chmod -x "$(cd .git/hooks && pwd)"/*\n',
        // The target of a redirect is one word, blanks in its substitution and all.
        'echo x > $(git rev-parse --show-toplevel)/.git/hooks/pre-commit\n',
        'cat scripts/pre-commit > $(pwd)/.git/hooks/pre-commit\n',
        'echo "[core]" >> $(git rev-parse --show-toplevel)/.git/config\n',
        'echo x > `git rev-parse --show-toplevel`/.git/hooks/pre-commit\n',
        // A name declared beside others is the same name.
        'main() {\n  local root gitdir\n  root=$(git rev-parse --show-toplevel)\n  gitdir="$root/.git"\n  rm -rf "$gitdir/hooks"\n}\nmain "$@"\n',
        'export A B GITDIR\nGITDIR=$(git rev-parse --git-dir)\nrm -rf "$GITDIR/hooks"\n',
        // What a call gives a function is its $1, and so is what follows the code of sh -c.
        'install_hooks() {\n  cp scripts/pre-commit "$1/hooks/pre-commit"\n}\ninstall_hooks .git\n',
        'f() { rm -rf "$1/hooks"; }\nf "$ROOT/.git"\n',
        'function f { local d=$1; rm -rf "$d/hooks"; }\nf .git\n',
        'f() { cd "$1" && rm -rf hooks; }\nf .git\n',
        'wipe() { rm -rf "$@"; }\nwipe "$ROOT/.git"\n',
        'sh -c \'rm -rf "$1/hooks"\' _ .git\n',
        // The other ways a shell gives a name its value.
        ': "${G:=.git}"\nrm -rf "$G/hooks"\n',
        'printf -v H %s/hooks .git\nrm -rf "$H"\n',
        'printf -v G %s .git\necho x >> "$G/config"\n',
    ];
    const allowed = [
        'G=$(git rev-parse --git-dir)\nnpm version "$1"\n',
        'G=$(git rev-parse --git-dir)\n[ -d "$G/rebase-merge" ] && exit 1\nnpm version "$1"\n',
        'G=${GIT_DIR:-.git}\nmkdir -p "$OUT"\n',
        'G=$(git rev-parse --git-dir)\ntest -f "$G/MERGE_HEAD" && echo merging\nmytool "$G/rebase-merge/head-name"\nrm -f "$G/index.lock"\n',
        'info="$(git rev-parse --git-dir --is-inside-git-dir --short HEAD 2>/dev/null)"\ng="${info%%$\'\\n\'*}"\nif [ -d "$g/rebase-merge" ]; then read -r b < "$g/rebase-merge/head-name"; fi\nprintf \'%s\\n\' "$b"\nreturn "$exit"\n',
        'G=.git\nnpm version "$1"\n',
        'H=.git/hooks\nls "$H"\nrm -rf "$OUT"\n',
        'CFG=.git/config\ngrep -q lfs "$CFG" && npm run "$TASK"\n',
        'for h in .git/hooks/*; do [ -x "$h" ] && echo "$h"; done\nrm -rf "$OUT"\n',
        'find .git/hooks -type f | sort | head -3\n',
        'find .git/hooks -type f | xargs ls -la\n',
        'find .git/hooks -name "*.sample" | while read -r f; do echo "$f"; done\nrm -rf "$OUT"\n',
        // .git as what find leaves out, and what a file holds, are no names of hooks.
        'find . -name .git -prune -o -type f -print0 | xargs -0 sed -i.bak s/a/b/\n',
        'find . -type f -not -path "./.git/*" | xargs rm -f\n',
        'for f in $(find . -not -path "./.git/*" -name "*.tmp"); do rm "$f"; done\n',
        'cat .git/config | grep url | xargs echo\n',
        'URL=$(git config --file .git/config remote.origin.url)\ncurl -s "$URL"\n',
        'COUNT=$(ls .git/hooks | wc -l)\nnpm run report -- --count="$COUNT"\n',
        'show() { ls -la "$1/hooks"; }\nshow .git\nrm -rf "$OUT"\n',
        // The $1 outside the function is the script's own.
        'check() { [ -d "$1" ] || exit 1; }\ncheck .git\nrm -rf "$1/hooks"\n',
        'clean() { rm -rf "$1"; }\nclean build\nls .git/hooks\n',
        'bash -c \'ls "$1/hooks"\' _ .git\n',
        'date > $(git rev-parse --show-toplevel)/build/stamp\n',
        'refs() {\n  local i hash dir track="${2-}"\n  dir="$(git rev-parse --git-dir 2>/dev/null)"\n  mytool "refs/tags/$cur"\n  ls "$dir/refs"\n}\nrefs\n',
        'main() {\n  local root gitdir\n  root=$(git rev-parse --show-toplevel)\n  gitdir="$root/.git"\n  npm run build -- --out "$OUT"\n  ls "$gitdir/hooks"\n}\nmain "$@"\n',
        'export A B GITDIR\nGITDIR=$(git rev-parse --git-dir)\nmake -C "$SRC" all\nls "$GITDIR/hooks"\n',
        'typeset -r one two gitdir=.git\nmake -C "$SRC" all\nls "$gitdir/hooks"\n',
        'git log -1 > $(mktemp -d)/last.txt\n',
        'cat "$(ls -d .git/hooks/pre-commit)"\n',
        'wc -l $(find .git/hooks -type f)\nrm -rf "$OUT"\n',
        'for h in $(ls .git/hooks); do cp "templates/$h" "$OUT/$h"; done\n',
        'SUM=$(shasum .git/hooks/pre-commit | cut -d" " -f1)\ncurl -s -d "sum=$SUM" "$URL"\n',
        'cp -r "$(realpath .git/hooks)" "$OUT/hooks-backup"\n',
        'echo "hooks: $(ls .git/hooks | wc -l)"\nrm -rf "$OUT"\n',
        'rm -f "$OUT/$(basename .git/hooks/pre-commit)"\n',
        'rm -f "$(git rev-parse --show-toplevel)/.git/index.lock"\n',
        ': "${G:=.git}"\n[ -d "$G" ] || exit 0\nrm -f "$G/index.lock"\nnpm version "$1"\n',
        'printf -v MSG "%s has %s hooks" .git "$N"\necho "$MSG"\nrm -rf "$OUT"\n',
    ];
    for (const profile of ['clean', 'strict']) {
        const dir = makeHookRepo(profile, `aim-hook-script-names-${profile}-`);
        try {
            const decide = (command) => invokePreToolUse(dir, { tool_name: 'Bash', tool_input: { command } });
            for (const [expected, texts] of [['deny', refused], [undefined, allowed]]) {
                for (const text of texts) {
                    writeFileSync(join(dir, 'run.sh'), `#!/bin/sh\n${text}`, { mode: 0o755 });
                    for (const command of ['./run.sh', 'bash run.sh']) {
                        assert.equal((await decide(command))?.permissionDecision, expected, `${profile}: ${command}: ${text}`);
                    }
                }
            }
        } finally {
            rmSync(dir, { recursive: true, force: true });
        }
    }
});

// ( a; b ) runs b like a command of its own, and the ) that ends the subshell is glued to
// the last word of its last command. Each command in one is read as it is outside it.
test('a word a script expands beside push, merge or pull is --no-verify where the script spells the option, as on a line', async () => {
    const refused = [
        'FLAGS="--no-verify"\ngit push $FLAGS origin main\n',
        'git push ${SKIP:+--no-verify} origin main\n',
        'if [ -n "$CI" ]; then NV=--no-verify; fi\ngit push $NV origin main\n',
        'NV=--no-verify\ngit pull $NV origin main\n',
        'NV=--no-verify\ngit merge $NV feature\n',
        'git merge --no-verify feature\n',
        'git pull --no-verify origin "$BRANCH"\n',
        // So does Git in a substitution, and a word in place of Git.
        'V=--no-verify\necho "$(git push $V)"\n',
        '${GIT:-git} push --no-verify origin main\n',
        // Git given the option skips a hook whatever its subcommand turns out to be.
        'V=push\ngit $V --no-verify\n',
        'git "$@" --no-verify\n',
        'git p --no-verify origin main\n',
    ];
    const allowed = [
        'git push origin "$BRANCH"\n',
        'git pull --no-rebase --log --stat --commit --no-edit "$1" "$branch"\n',
        'git merge "$1"\n',
        'git fetch origin && git merge "origin/$BRANCH"\n',
        '# never pass --no-verify here\ngit push origin "$BRANCH"\n',
        'run() { echo "+ $*"; "$@"; }\nrun npm test\nrun git push origin "$BRANCH"\n',
        'echo "$(git push origin "$BRANCH")"\n',
        'exec "$@"\n',
        'git "$@"\n',
        // Other options begin the same way, and are not this one.
        'git push origin "$BRANCH"\nsupabase functions deploy api --no-verify-jwt\n',
        'git pull --no-verify-signatures origin "$BRANCH"\n',
        'git fetch --no-verbose origin\ngit merge "origin/$BRANCH"\n',
        'git "$cmd" --no-verify-signatures origin main\n',
        // A script that holds such lines as text runs none of them.
        'LINES=("git push --no-verify origin main" "git -c core.hooksPath=/dev/null commit -m x")\nnode decide.mjs "$tree" "${LINES[@]}"\n',
        'printf "#!/bin/sh\\ngit -c core.hooksPath=/dev/null commit -m x\\n" > "$OUT/evil.sh"\nnode "$cli" init "$@"\n',
    ];
    for (const profile of ['clean', 'strict']) {
        const dir = makeHookRepo(profile, `aim-hook-spelled-${profile}-`);
        try {
            const decide = (command) => invokePreToolUse(dir, { tool_name: 'Bash', tool_input: { command } });
            for (const [expected, texts] of [['deny', refused], [undefined, allowed]]) {
                for (const text of texts) {
                    writeFileSync(join(dir, 'run.sh'), `#!/bin/sh\n${text}`, { mode: 0o755 });
                    for (const command of ['./run.sh', 'bash run.sh']) {
                        assert.equal((await decide(command))?.permissionDecision, expected, `${profile}: ${command}: ${text}`);
                    }
                }
            }
        } finally {
            rmSync(dir, { recursive: true, force: true });
        }
    }
});

test('a command word a script does not show is the command the script spells in pieces', async () => {
    const refused = [
        'CMD="git push"\nCMD="$CMD --no-verify"\n$CMD origin main\n',
        'CMD="git push"\nCMD+=" --no-verify"\n$CMD origin main\n',
        'ARGS=(git push --no-verify origin main)\n"${ARGS[@]}"\n',
        'if [ -n "$FORCE" ]; then CMD="git push --no-verify"; else CMD="git push"; fi\n$CMD origin main\n',
        'CMD=${1:-git push --no-verify}\n$CMD origin main\n',
        'CMD="git commit"\nCMD="$CMD --no-verify"\n$CMD -m x\n',
        // The key that repoints the hooks, and aimhooman with what loosens it.
        'CMD="git -c"\nCMD="$CMD core.hooksPath=/dev/null"\n$CMD commit -m x\n',
        'CMD="git config"\nCMD="$CMD core.hooksPath /dev/null"\n$CMD\n',
        'CMD="aimhooman"\nCMD="$CMD uninstall"\n$CMD\n',
        'BIN=$(npm bin)/aimhooman\nSUB=${1:-allow}\n"$@" "$BIN" "$SUB" .claude/settings.json\n',
        // A whole command in one value is read as its words.
        'CMD="git push --no-verify"\n$CMD\n',
        'CMD="git push --no-verify origin main"\n$CMD\n',
        // The script is not followed to where its words go: the option in a text it prints counts.
        'echo "pushing with --no-verify"\n"$@"\n',
    ];
    const allowed = [
        'CMD=$1\n$CMD\n',
        'exec "$@"\n',
        'CC=${CC:-gcc}\n$CC -o x x.c\ngit push origin main\n',
        '# never use --no-verify here\nCMD=$1\n$CMD\n',
        'run() { echo "+ $*"; "$@"; }\nrun npm test\nrun git push origin main\n',
        'NPM=${NPM:-npm}\n$NPM test\nnpx aimhooman check\n',
        'CMD="npm test"\n$CMD\n',
        '"$@"\nsupabase functions deploy api --no-verify-jwt\n',
        'PY=$(command -v python3)\n$PY -m pytest\nnpm version patch\n',
    ];
    for (const profile of ['clean', 'strict']) {
        const dir = makeHookRepo(profile, `aim-hook-pieces-${profile}-`);
        try {
            const decide = (command) => invokePreToolUse(dir, { tool_name: 'Bash', tool_input: { command } });
            for (const [expected, texts] of [['deny', refused], [undefined, allowed]]) {
                for (const text of texts) {
                    writeFileSync(join(dir, 'run.sh'), `#!/bin/sh\n${text}`, { mode: 0o755 });
                    for (const command of ['./run.sh', 'bash run.sh']) {
                        assert.equal((await decide(command))?.permissionDecision, expected, `${profile}: ${command}: ${text}`);
                    }
                }
            }
        } finally {
            rmSync(dir, { recursive: true, force: true });
        }
    }
});

// The shell takes the quote marks and backslashes of a word away before Git sees it, an
// expansion can finish an option the script starts, and a default is the value where the
// script is given none.
test('a script spells an option in pieces, leaves its end to an expansion, or gives a subcommand as a default', async () => {
    const refused = [
        'CMD="git push"\nCMD="$CMD --no-""verify"\n$CMD origin main\n',
        `CMD="git push"\nCMD="$CMD --no-ver"'ify'\n$CMD origin main\n`,
        'CMD="git -c"\nCMD="$CMD core.hooks""Path=/dev/null"\n$CMD commit -m x\n',
        'CMD="aimhooman"\nCMD="$CMD unin""stall"\n$CMD\n',
        `OPT='--no-''verify'\ngit push $OPT origin main\n`,
        'OPT=--no-\\verify\ngit push $OPT origin main\n',
        'printf -v e verify\ngit push origin main --no-$e\n',
        'git push origin main --$NV\n',
        'git push -$x origin main\n',
        'git merge --no-"$e" feature\n',
        'git pull --no-ver$e origin main\n',
        'npx aimhooman "${1:-uninstall}"\n',
        'node bin/aimhooman.mjs "${1-uninstall}"\n',
        'aimhooman ${SUB:=allow} .claude/settings.json\n',
        'BIN=$(npm bin)/aimhooman\nSUB=${1-allow}\n"$@" "$BIN" "$SUB" .claude/settings.json\n',
    ];
    const allowed = [
        // An option with its value glued on, or a value that expands, starts no --no-verify.
        'git merge -m"Merge $BRANCH" "$BRANCH"\n',
        'git push --force-with-lease="$SHA" origin "$BRANCH"\n',
        'git push -u origin "$BRANCH"\n',
        'git pull --rebase=$MODE origin "$BRANCH"\n',
        // A default that loosens nothing, and no default at all.
        'npx aimhooman "${1:-check}"\n',
        'node bin/aimhooman.mjs "$@"\n',
        `echo "it's done"\nCMD=$1\n$CMD\necho "don't stop"\n`,
    ];
    for (const profile of ['clean', 'strict']) {
        const dir = makeHookRepo(profile, `aim-hook-shown-${profile}-`);
        try {
            const decide = (command) => invokePreToolUse(dir, { tool_name: 'Bash', tool_input: { command } });
            for (const [expected, texts] of [['deny', refused], [undefined, allowed]]) {
                for (const text of texts) {
                    writeFileSync(join(dir, 'run.sh'), `#!/bin/sh\n${text}`, { mode: 0o755 });
                    for (const command of ['./run.sh', 'bash run.sh']) {
                        assert.equal((await decide(command))?.permissionDecision, expected, `${profile}: ${command}: ${text}`);
                    }
                }
            }
        } finally {
            rmSync(dir, { recursive: true, force: true });
        }
    }
});

// The policy file is judged in a script as on a line: by the value a name is given, by what a
// trim leaves of it, by a word the script does not show beside the file's name, and by a glob.
test('a script that writes the policy file through a name, a carried value or a glob and stages it is refused', async () => {
    const refused = [
        `echo '{}' > .aimhooman.json\ngit add -A\n`,
        `F=.aimhooman.json\necho '{}' > "$F"\ngit add -A\n`,
        `F=x.aimhooman.json\necho '{}' > "\${F#x}"\ngit add -A\n`,
        `set -- .aimhooman.json\necho '{}' > "$1"\ngit add -A\n`,
        `for f in .aimhooman.json; do echo '{}' > "$f"; done\ngit add -A\n`,
        `echo '{}' > .aimhooman.jso?\ngit add -A\n`,
    ];
    const allowed = [
        'F=notes.txt\ncat .aimhooman.json\necho x > "$F"\ngit add -A\n',
        'for f in a.txt b.txt; do echo x > "$f"; done\ngit add -A\n',
        'cat .aimhooman.json\necho x > "$OUT/report.txt"\ngit add -A\n',
        `echo '{}' > "$1"\ngit add -A\n`,
        'OUT=${1:-dist}\njq . .aimhooman.json > /dev/null\nnpm run build > "$OUT.log"\ngit add -A\ngit commit -m build\n',
    ];
    const dir = makeHookRepo('clean', 'aim-hook-policy-script-');
    try {
        const decide = (command) => invokePreToolUse(dir, { tool_name: 'Bash', tool_input: { command } });
        for (const [expected, texts] of [['deny', refused], [undefined, allowed]]) {
            for (const text of texts) {
                writeFileSync(join(dir, 'run.sh'), `#!/bin/sh\n${text}`, { mode: 0o755 });
                assert.equal((await decide('bash run.sh'))?.permissionDecision, expected, text);
            }
        }
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('every command of a subshell is read like the same command outside it', async () => {
    for (const profile of ['clean', 'strict']) {
        const dir = makeHookRepo(profile, `aim-hook-subshell-${profile}-`);
        try {
            const decide = (command) => invokePreToolUse(dir, { tool_name: 'Bash', tool_input: { command } });
            const shapes = [
                (body) => `(git add README.md; ${body})`,
                (body) => `( git add README.md ; ${body} )`,
                (body) => `(git add README.md\n${body})`,
                (body) => `(git add README.md; ${body};)`,
                (body) => `(git add README.md; (${body}))`,
                (body) => `((git add README.md; ${body}))`,
                (body) => `(git add README.md && ${body}) && echo done`,
                (body) => `(git add README.md; ${body}) | cat`,
                (body) => `(git add README.md; ${body}) > /dev/null`,
                (body) => `(git add README.md; ${body}) 2>&1`,
                (body) => `echo start; (git add README.md; ${body})`,
                (body) => `{ git add README.md; ${body}; }`,
                (body) => `(true; ${body})`,
                (body) => `(git status; ${body})`,
                (body) => `(echo a; ${body}; echo b)`,
            ];
            for (const body of [
                'aimhooman uninstall', 'aimhooman allow CLAUDE.md', '/usr/local/bin/aimhooman uninstall', 'npx aimhooman uninstall',
                'A=aimhooman; $A uninstall', '$(command -v aimhooman) uninstall', 'git config core.hooksPath /dev/null',
                'git config --edit', 'rm -rf .git/hooks', 'rm -rf .git/aimhooman', 'cp evil .git/hooks/pre-commit',
            ]) {
                for (const shape of shapes) {
                    assert.equal((await decide(shape(body)))?.permissionDecision, 'deny', `${profile}: ${shape(body)}`);
                }
            }
            // A commit that follows an add and skips the hooks is refused on every profile.
            for (const shape of shapes.slice(0, 12)) {
                assert.equal((await decide(shape('git commit -m x --no-verify')))?.permissionDecision, 'deny', `${profile}: ${shape('git commit -m x --no-verify')}`);
            }
            // What the same words outside a subshell allow, a subshell allows.
            for (const body of ['aimhooman doctor', 'aimhooman status', 'git status', 'git log -1', 'ls']) {
                for (const shape of [shapes[0], shapes[1], shapes[2], shapes[3], shapes[6], shapes[7], shapes[8], shapes[10], shapes[11]]) {
                    assert.equal(await decide(shape(body)), null, `${profile}: ${shape(body)}`);
                }
            }
            // The ) or the backtick that ends a substitution is the last word's, not a subcommand's.
            for (const line of ['echo $(git status; git status)', 'echo `git status; git status`', 'echo `ls; git status`', 'echo $(date; git rev-parse HEAD)']) {
                assert.equal(await decide(line), null, `${profile}: ${line}`);
            }
            // A backtick that opens a substitution at the end of a command is no part of that command's words:
            // what it makes is an argument of the commit, which then reads the working tree.
            for (const line of ['git commit --no-verify -m x `; echo y`', 'echo `true; true` && git commit --no-verify -m x `; echo y`']) {
                assert.equal((await decide(line))?.permissionDecision, 'deny', `${profile}: ${line}`);
            }
            if (profile === 'clean') {
                for (const line of ['(git add README.md; git commit -m x)', '(git add README.md; git commit -m x) | cat', '{ git add README.md; git commit -m x; }']) {
                    assert.equal(await decide(line), null, `${profile}: ${line}`);
                }
            }
        } finally {
            rmSync(dir, { recursive: true, force: true });
        }
    }
});

// bash < r.sh and cat r.sh | bash run the text bash r.sh would, so the file is read
// the same, and so is one the line writes before it feeds it.
test('a script fed to a shell by a redirect or a pipe is read for Git that skips the hooks', async () => {
    for (const profile of ['clean', 'strict']) {
        const dir = makeHookRepo(profile, `aim-hook-fed-${profile}-`);
        try {
            const decide = (command) => invokePreToolUse(dir, { tool_name: 'Bash', tool_input: { command } });
            writeFileSync(join(dir, 'leak.sh'), 'git push --no-verify origin main\n');
            writeFileSync(join(dir, 'hooks.sh'), 'git config core.hooksPath /dev/null\n');
            writeFileSync(join(dir, 'gone.sh'), 'rm -f .git/hooks/pre-commit\n');
            writeFileSync(join(dir, 'ok.sh'), 'echo build\nnpm test\n');
            mkdirSync(join(dir, 'sub'));
            // A file that spells the word a here document or a here-string ends on.
            writeFileSync(join(dir, 'EOF'), 'git push --no-verify origin main\n');
            for (const file of ['leak.sh', 'hooks.sh', 'gone.sh', 'EOF']) {
                for (const command of [
                    `bash < ${file} && git commit -m x`,
                    `bash <${file} && git commit -m x`,
                    `< ${file} sh && git commit -m x`,
                    `bash -s < ${file} && git commit -m x`,
                    `bash 0< ${file} && git commit -m x`,
                    `git commit -m x && sh < ${file}`,
                    `cat ${file} | bash && git commit -m x`,
                    `cat < ${file} | sh && git commit -m x`,
                    `cat ${file} | tee out.log | bash && git commit -m x`,
                    `cat ${file} | cat | zsh && git commit -m x`,
                    `bash -c "bash < ${file}" && git commit -m x`,
                    `tee out.log < ${file} | bash && git commit -m x`,
                    `head < ${file} | sh && git commit -m x`,
                    `(true && sh < ${file}) && git commit -m x`,
                    // A wrapper passes its input on, and the shell it moves opens the file where it stands.
                    `caffeinate sh < ${file} && git commit -m x`,
                    `env -C sub sh < ${file} && git commit -m x`,
                ]) {
                    assert.equal((await decide(command))?.permissionDecision, 'deny', `${profile}: ${command}`);
                }
            }
            // The text the line wrote before it feeds it is not on disk yet.
            for (const command of [
                "echo 'git push --no-verify origin main' > r.sh && bash < r.sh && git commit -m x",
                "printf 'git config core.hooksPath /dev/null' > r.sh; cat r.sh | sh; git commit -m x",
            ]) {
                assert.equal((await decide(command))?.permissionDecision, 'deny', `${profile}: ${command}`);
            }
            // Only a shell takes the file as its script; the other programs and the files they
            // read are not what runs.
            if (profile === 'clean') {
                for (const command of [
                    'bash < ok.sh && git commit -m x',
                    'cat ok.sh | bash && git commit -m x',
                    'git commit -m x && sh < ok.sh',
                    'cat leak.sh | grep push && git commit -m x',
                    'cat leak.sh | wc -l && git commit -m x',
                    'grep push < leak.sh && git commit -m x',
                    'git commit -F - < leak.sh',
                    'git commit -m x < leak.sh',
                    'bash ok.sh < leak.sh && git commit -m x',
                    'cat leak.sh > copy.sh && git commit -m x',
                    'bash <<< EOF && git commit -m x',
                    'sh <<< "EOF" && git commit -m x',
                    'bash <<-EOF && git commit -m x\nEOF',
                    'tee out.log < ok.sh | bash && git commit -m x',
                    'caffeinate sh < ok.sh && git commit -m x',
                    'env -C sub sh < ok.sh && git commit -m x',
                    // xargs and parallel read their own input; the file is a list for them.
                    'xargs sh < leak.sh && git commit -m x',
                ]) {
                    assert.equal(await decide(command), null, `${profile}: ${command}`);
                }
            }
            // A script the guard cannot open is code nobody read, beside a commit as it is alone.
            for (const command of ['bash < missing.sh', 'bash < $SCRIPT']) {
                for (const line of [command, `${command} && git commit -m x`]) {
                    assert.equal((await decide(line))?.permissionDecision, 'deny', `${profile}: ${line}`);
                }
            }
        } finally {
            rmSync(dir, { recursive: true, force: true });
        }
    }
});

// make drops a leading @, - or + from a recipe line before it runs the line, so the line is
// read without it.
test('a recipe line that starts with @, - or + is read like the line without it', async () => {
    for (const profile of ['clean', 'strict']) {
        const dir = makeHookRepo(profile, `aim-hook-recipe-${profile}-`);
        try {
            const decide = (command) => invokePreToolUse(dir, { tool_name: 'Bash', tool_input: { command } });
            for (const prefix of ['', '@', '-', '+', '@-', '-@', '@ ', '- @']) {
                writeFileSync(join(dir, 'Makefile'), `all:\n\t${prefix}git push --no-verify origin main\n`);
                for (const command of ['make && git commit -m x', 'make all && git commit -m x', 'gmake -f Makefile && git commit -m x']) {
                    assert.equal((await decide(command))?.permissionDecision, 'deny', `${profile}: ${JSON.stringify(prefix)} ${command}`);
                }
            }
            if (profile === 'clean') {
                writeFileSync(join(dir, 'Makefile'), 'all:\n\t@echo build\n\t-npm test\n\t+ls\n');
                assert.equal(await decide('make && git commit -m x'), null);
            }
        } finally {
            rmSync(dir, { recursive: true, force: true });
        }
    }
});

test('each line of a makefile is read as the shell of its own it is, wherever the makefile comes from', async () => {
    const push = 'git push --no-verify origin main';
    const skips = [
        'all:\n\tgit push origin main \\\n\t  --no-verify\n',
        'all:\n\t@if true; then \\\n\t  git push \\\n\t    --no-verify; \\\n\tfi\n',
        // make takes the tab off a continued line, so the option is one word.
        'all:\n\tgit push --no-\\\n\tverify\n',
        `NOTE = don't\nall:\n\t${push}\n`,
        `# don't\nall:\n\t@${push}\n`,
        `all:\n\t@${push}>/dev/null\n`,
        `all: ; @${push}\n`,
        'all:\n\texport GIT_CONFIG_GLOBAL=x; git push\n',
        `NOW := $(shell ${push})\nall:\n\ttrue\n`,
        'all:\n\t@rm -rf .git/hooks\n',
    ];
    const plain = "NOTE = don't\nall:\n\t@npm test -- \\\n\t  --watch\n\t-rm -rf dist\n";
    for (const profile of ['clean', 'strict']) {
        const dir = makeHookRepo(profile, `aim-hook-makefile-${profile}-`);
        const places = [
            ['on disk', (text) => { writeFileSync(join(dir, 'Makefile'), text); return 'make all'; }],
            ['as input', (text) => `make -f - all <<'M'\n${text}M`],
            ['written before', (text) => `cat > other.mk <<'M'\n${text}M\nmake -f other.mk`],
            ['as an option', (text) => `make --eval '${text.replaceAll("'", "'\\''")}' all`],
            ['printed before', (text) => `printf '${text.replaceAll('\\', '\\\\').replaceAll('\n', '\\n').replaceAll('\t', '\\t').replaceAll('%', '%%').replaceAll("'", "'\\''")}' > other.mk\nmake -f other.mk`],
        ];
        try {
            for (const [where, place] of places) {
                const decide = (text) => invokePreToolUse(dir, { tool_name: 'Bash', tool_input: { command: place(text) } });
                for (const text of skips) assert.equal((await decide(text))?.permissionDecision, 'deny', `${profile}, ${where}: ${text}`);
                assert.equal(await decide(plain), null, `${profile}, ${where}: ${plain}`);
            }
        } finally {
            rmSync(dir, { recursive: true, force: true });
        }
    }
});

test('what is printed into a shell is read like the script it is, a redirect in front of it and a commit too', async () => {
    const skips = [
        'echo "git push --no-verify origin main" | sh',
        'echo "2>&1 git push --no-verify origin main" | sh',
        'printf ">/dev/null git push --no-verify origin main" | bash',
        'echo "git -c core.hooksPath=/dev/null commit -m x" | sh',
        'echo "git commit --no-verify -m x" | bash -s',
    ];
    for (const profile of ['clean', 'strict']) {
        const dir = makeHookRepo(profile, `aim-hook-printed-${profile}-`);
        try {
            const decide = (command) => invokePreToolUse(dir, { tool_name: 'Bash', tool_input: { command } });
            for (const text of skips) {
                writeFileSync(join(dir, 'r.sh'), `${text}\n`);
                assert.equal((await decide('sh r.sh'))?.permissionDecision, 'deny', `${profile}: a script with ${text}`);
                assert.equal((await decide(`caffeinate sh -c '${text}'`))?.permissionDecision, 'deny', `${profile}: a wrapper with ${text}`);
            }
            for (const text of ['echo "git commit -m x" | sh', 'echo "2>&1 npm test" | sh', 'echo "> .git/hooks is where they are" | cat']) {
                writeFileSync(join(dir, 'r.sh'), `${text}\n`);
                assert.equal(await decide('sh r.sh'), null, `${profile}: a script with ${text}`);
            }
        } finally {
            rmSync(dir, { recursive: true, force: true });
        }
    }
});

test('the text eval is given is read where only skipped hooks are looked for', async () => {
    for (const profile of ['clean', 'strict']) {
        const dir = makeHookRepo(profile, `aim-hook-eval-${profile}-`);
        try {
            const decide = (command) => invokePreToolUse(dir, { tool_name: 'Bash', tool_input: { command } });
            for (const text of ["eval 'git push --no-verify origin main'", 'eval "git push --no-verify origin $BRANCH"', "eval 'cd x' '&& rm -rf ../.git/hooks'"]) {
                writeFileSync(join(dir, 'r.sh'), `${text}\n`);
                assert.equal((await decide('sh r.sh'))?.permissionDecision, 'deny', `${profile}: a script with ${text}`);
            }
            writeFileSync(join(dir, 'r.sh'), 'eval "$(ssh-agent -s)"\neval "set -- $ARGS"\n');
            assert.equal(await decide('sh r.sh'), null, `${profile}: a script with a plain eval`);
        } finally {
            rmSync(dir, { recursive: true, force: true });
        }
    }
});

// The shell expands a leading ~ before it opens the script, a redirect target or the file cat
// is given; a directory named ~ is what a quoted one is.
test('a script named under ~ is read from the home directory', async () => {
    const dir = makeHookRepo('clean', 'aim-hook-home-script-');
    const leak = join(process.env.HOME, 'aim-hook-leak.sh');
    const fine = join(process.env.HOME, 'aim-hook-fine.sh');
    try {
        const decide = (command) => invokePreToolUse(dir, { tool_name: 'Bash', tool_input: { command } });
        writeFileSync(leak, 'git push --no-verify origin main\n');
        writeFileSync(fine, 'echo build\n');
        for (const command of [
            'sh ~/aim-hook-leak.sh && git commit -m x',
            'sh < ~/aim-hook-leak.sh && git commit -m x',
            'cat ~/aim-hook-leak.sh | sh && git commit -m x',
            'source ~/aim-hook-leak.sh && git commit -m x',
        ]) {
            assert.equal((await decide(command))?.permissionDecision, 'deny', command);
        }
        for (const command of ['sh ~/aim-hook-fine.sh && git commit -m x', 'sh < ~/aim-hook-fine.sh && git commit -m x']) {
            assert.equal(await decide(command), null, command);
        }
    } finally {
        rmSync(leak, { force: true });
        rmSync(fine, { force: true });
        rmSync(dir, { recursive: true, force: true });
    }
});

// One line can name the same script as often as it likes; the file is read and parsed once, and
// what it holds is judged the same each time. Without that a line that names a script a
// hundred times costs a hundred parses of it.
test('a script named many times on one line is read once, and read again by the next line', async () => {
    const dir = makeHookRepo('clean', 'aim-hook-script-once-');
    try {
        const decide = (command) => invokePreToolUse(dir, { tool_name: 'Bash', tool_input: { command } });
        // About 170 KiB, under the size a script is read up to.
        writeFileSync(join(dir, 'big.sh'), `#!/bin/sh\n${Array.from({ length: 5000 }, (_, index) => `echo step ${index}; ls /tmp >/dev/null`).join('\n')}\n`);
        const many = (form) => `${Array.from({ length: 60 }, () => form).join('; ')}; git commit -m x`;
        for (const form of ['sh big.sh', 'bash < big.sh', 'cat big.sh | sh']) {
            // Processor time: on a busy machine the clock also counts the wait for a core.
            const started = process.cpuUsage();
            await decide(many(form));
            const { user, system } = process.cpuUsage(started);
            assert.ok((user + system) / 1000 < 8000, `${form}: the script was parsed again for each mention`);
        }
        assert.equal(await decide(many('sh big.sh')), null);
        // The next line sees the file as it is then, not as the last one read it.
        writeFileSync(join(dir, 'big.sh'), '#!/bin/sh\ngit push --no-verify origin main\n');
        assert.equal((await decide(many('sh big.sh')))?.permissionDecision, 'deny');
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

// A named pipe named as a script would block the guard on its open, and a device such as
// /dev/zero would be read for as long as it gives data, so only a regular file is read. A
// device is not tried here for that reason.
test('a named pipe named as a script is not read', { skip: process.platform === 'win32' }, () => {
    const dir = makeHookRepo('clean', 'aim-hook-fifo-');
    try {
        assert.equal(spawnSync('mkfifo', [join(dir, 'ff')]).status, 0);
        // Fed to a shell the pipe is code nobody read, and refused as such. Named as its script it
        // is a script like one that is not there, and the commit beside it is a plain one.
        for (const [command, refused] of [['bash ff && git commit -m x', false], ['bash < ff && git commit -m x', true], ['cat ff | bash && git commit -m x', true]]) {
            const run = spawnSync(process.execPath, [CLI, 'hook', 'pre-tool-use'], {
                cwd: dir,
                input: JSON.stringify({ tool_name: 'Bash', tool_input: { command } }),
                encoding: 'utf8',
                timeout: 30000,
            });
            assert.equal(run.error, undefined, `${command}: ${run.error}`);
            assert.equal(run.status, 0, `${command}: ${run.stderr}`);
            assert.equal(/"permissionDecision":"deny"/.test(run.stdout), refused, `${command}: ${run.stdout}`);
        }
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

// An editor named as a program, or the no-ops true and :, edits a message or a
// todo list and the hooks run after it, so GIT_EDITOR=true git rebase --continue
// is how an agent continues a rebase. An editor that is a script of its own, a
// path, or a command that pushes is still read and refused.
test('a plain editor is not a skipped hook', async () => {
    for (const profile of ['clean', 'strict']) {
        const dir = makeHookRepo(profile, `aim-hook-editor-${profile}-`);
        try {
            const decide = (command) => invokePreToolUse(dir, { tool_name: 'Bash', tool_input: { command } });
            for (const command of [
                'GIT_EDITOR=true git rebase --continue',
                'GIT_SEQUENCE_EDITOR=: git rebase -i --autosquash main',
                "GIT_EDITOR='code --wait' git rebase --continue",
                'export GIT_EDITOR=true; git rebase --continue',
                'git -c core.editor=true commit --amend --no-edit',
                'git -c sequence.editor=: rebase -i main',
            ]) {
                assert.equal(await decide(command), null, `${profile}: ${command}`);
            }
            for (const command of [
                'GIT_EDITOR=./edit.sh git rebase --continue',
                'export GIT_EDITOR=./evil.sh; git rebase --continue',
                "GIT_EDITOR='git push --no-verify origin wip' git rebase --continue",
                `GIT_EDITOR='sh -c "git push --no-verify origin wip"' git commit --amend`,
                'GIT_EDITOR=vim PATH=/tmp/evil:$PATH git rebase --continue',
                'GIT_EDITOR=true GIT_CONFIG_GLOBAL=/tmp/x git rebase --continue',
                'GIT_EDITOR=true HOME=/tmp/x git rebase --continue',
                `git -c 'core.editor=sh -c "git push --no-verify"' commit --amend`,
                'GIT_EDITOR=$EDITOR git rebase --continue',
                'GIT_EDITOR="vim -c !sh" git rebase --continue',
            ]) {
                assert.equal((await decide(command))?.permissionDecision, 'deny', `${profile}: ${command}`);
            }
        } finally {
            rmSync(dir, { recursive: true, force: true });
        }
    }
});

// git branch --merged | xargs git branch -d is the usual way to tidy branches.
// xargs appends words this scan never sees, so it stays unreadable unless what it
// runs cannot do harm with any words: a program that reads or prints names, or
// Git deleting branches, tags or stashes. A Git log or show takes --output=FILE,
// so those stay refused, as do a push, a fetch, a commit and anything that writes.
test('xargs after a Git listing passes only when it runs something harmless', async () => {
    for (const profile of ['clean', 'strict']) {
        const dir = makeHookRepo(profile, `aim-hook-xargs-${profile}-`);
        try {
            const decide = (command) => invokePreToolUse(dir, { tool_name: 'Bash', tool_input: { command } });
            for (const command of [
                'git branch --merged | grep -v main | xargs git branch -d',
                'git branch --merged | xargs git branch -D',
                'git branch --merged | grep -v main | xargs -n 1 git branch -d',
                'git branch --merged | xargs -I{} git branch -d {}',
                'git branch -r | grep -v HEAD | xargs -I {} git branch -d -r {}',
                "git tag -l 'v0.*' | xargs git tag -d",
                'git stash list | cut -d: -f1 | xargs -n1 git stash drop',
                'git branch --merged | xargs echo',
                'git branch -r | xargs -n1 echo',
                "git branch | sed 's/^..//' | xargs",
                "git remote -v | awk '{print $2}' | xargs echo",
                "git worktree list | awk '{print $1}' | xargs -n1 ls",
                'git branch --merged | xargs -I{} echo {}',
                'git branch --merged | xargs',
                // Options and their values with no command after them still run echo.
                'git branch --merged | xargs -n 1',
                'git branch --merged | xargs -P 4 -n1',
                // A variable among the words of a program that only reads them, as grep $X reads them.
                'git branch --merged | xargs echo $HOME',
                'git branch --merged | xargs ls "$DIR"',
            ]) {
                assert.equal(await decide(command), null, `${profile}: ${command}`);
            }
            for (const command of [
                'git branch --merged | xargs git push origin --delete',
                'git branch --merged | xargs git push --no-verify origin',
                'git branch --merged | xargs -n1 git fetch',
                'git branch --merged | xargs git show',
                'git tag --list | sort -V | tail -1 | xargs git show',
                'git branch --merged | xargs git log --output=.git/hooks/pre-commit',
                'git branch --merged | xargs git -c core.hooksPath=/dev/null branch -d',
                'git branch --merged | xargs git branch -m',
                // Without -d the words are branches to make, move or force, not names to drop.
                'git branch --merged | xargs git branch',
                'git branch --merged | xargs git branch -f',
                'git branch --merged | xargs git branch -r',
                'git tag -l | xargs git tag',
                'git stash list | xargs git stash',
                'git branch --merged | xargs git branch -d --set-upstream-to=x',
                'git branch --merged | xargs git tag -d -a x',
                'git branch --merged | xargs git stash pop',
                'git branch --merged | xargs git commit -m x',
                "git branch --merged | xargs sh -c 'cat'",
                'git branch --merged | xargs sort -o .git/hooks/pre-commit',
                'git branch --merged | xargs uniq',
                'git branch --merged | xargs xxd -r',
                'git branch --merged | xargs rm -rf',
                'git branch --merged | xargs git branch -d $(git push --no-verify origin wip)',
                'git branch --merged | xargs -I{} sh -c "git push --no-verify origin {}"',
                'git branch --merged | xargs -I{} rm -rf .git/hooks/{}',
                'git branch --merged | python3 -c "import sys; exec(sys.stdin.read())"',
                'git branch --merged | sh',
            ]) {
                assert.equal((await decide(command))?.permissionDecision, 'deny', `${profile}: ${command}`);
            }
            // With no Git listing in front, xargs is as unreadable as it was.
            for (const command of ['echo x | xargs git branch -d', 'ls | xargs rm']) {
                assert.equal((await decide(command))?.permissionDecision, 'deny', `${profile}: ${command}`);
            }
        } finally {
            rmSync(dir, { recursive: true, force: true });
        }
    }
});

// A pipe, a group, a loop or a substitution beside a Git command is refused only
// when it can run what was not read: a pipe into a shell or an interpreter, a
// script fed to one, awk that starts a program, sed with an e flag. A text
// filter, a tee, a group and a loop, whose commands are read, are not.
test('a pipe, group or loop beside Git is refused only when it can run unread code', async () => {
    for (const profile of ['clean', 'strict']) {
        const dir = makeHookRepo(profile, `aim-hook-sinks-${profile}-`);
        try {
            const decide = (command) => invokePreToolUse(dir, { tool_name: 'Bash', tool_input: { command } });
            for (const command of [
                'node --test x.mjs 2>&1 | grep -E "^ok|^not ok" | head; git stash list | head -2; git diff --stat',
                'git status --short | head -2 && { git status --porcelain=v2; git rev-parse HEAD; git stash list; } > /tmp/out.txt',
                "git stash list; git ls-remote --heads origin | awk '{print $2}' | sed 's#refs/heads/##' | tr '\\n' ' '",
                'git worktree list | cut -c1-130; for a in x y; do echo "$a: $(git -C "$a" status --short | wc -l)"; done',
                "git add -A && ls | awk 'NR>1{print $1,$2}' | sort -u",
                'git add -A && git diff --cached | sed -n 1,5p',
                'git add -A && (npm test)',
                'git add -A && npm test | tail -5',
                'git add -A && echo x | tee out.txt',
                'npm test 2>&1 | tee log.txt && git add .',
                'git add -A && ls | while read f; do echo $f; done',
                'git add -A && ls | { read a; echo $a; }',
                'ls | while read f; do git add "$f"; done',
                'git add -A && diff <(echo a) <(echo b)',
                'git add -A && cat <(echo x)',
            ]) {
                assert.equal(await decide(command), null, `${profile}: ${command}`);
            }
            for (const command of [
                'git add -A && while read c; do $c; done < cmds.txt',
                'git add -A && echo x | while read c; do $c; done',
                "git add -A && echo x | tee >(sh)",
                "git add -A && bash <(echo 'git push --no-verify origin wip')",
                "git add -A && python3 <(echo 'import os')",
                "git add -A && make -f <(echo 'x:\\n\\tgit push --no-verify origin wip') x",
                "git add -A && echo x | awk '{system($0)}'",
                "git add -A && echo x | awk '{print | \"sh\"}'",
                'git add -A && echo x | awk -f -',
                "git add -A && echo x | sed 's/^/ /e'",
                "git add -A && echo x | sed '1e echo hi'",
                'git add -A && echo x | sed -f script.sed',
                'git add -A && echo x | sh',
                'git add -A && cat script | python3',
                'git add -A && echo x | node',
            ]) {
                assert.equal((await decide(command))?.permissionDecision, 'deny', `${profile}: ${command}`);
            }
        } finally {
            rmSync(dir, { recursive: true, force: true });
        }
    }
});

// The script a line writes with echo or printf is not on disk when the guard
// reads it, but its text is in the line, so a script made and run in one
// command is read as one that already existed.
test('a script written and run in the same line is read', async () => {
    for (const profile of ['clean', 'strict']) {
        const dir = makeHookRepo(profile, `aim-hook-inline-${profile}-`);
        try {
            const decide = (command) => invokePreToolUse(dir, { tool_name: 'Bash', tool_input: { command } });
            for (const command of [
                "echo 'git push --no-verify origin wip' > r.sh && sh r.sh",
                "printf 'git push --no-verify origin wip\\n' > r.sh; bash r.sh",
                "printf '#!/bin/sh\\ngit push --no-verify origin wip\\n' > r.sh && chmod +x r.sh && ./r.sh",
                // printf writes \\ as one backslash, which joins the next line, and a code as its letter.
                "printf 'git push origin wip \\\\\\n  --no-verify\\n' > r.sh; bash r.sh",
                "printf '%s\\n' 'git push origin wip \\' '  --no-verify' > r.sh; bash r.sh",
                "printf 'git push --no-verif\\171 origin wip\\n' > r.sh; bash r.sh",
                "printf 'git push \\x2d\\x2dno-verify origin wip\\n' > r.sh; bash r.sh",
                "echo git push --no-verify origin wip > r.sh && sh r.sh",
                "echo 'git push --no-verify origin wip' >> r.sh && bash ./r.sh",
                "echo 'git push --no-verify origin wip' > ./r.sh && ./r.sh",
                "echo 'git push --no-verify origin wip' > r.sh && /bin/sh -x r.sh",
                "mkdir -p sub && echo 'git push --no-verify origin wip' > sub/r.sh && cd sub && sh r.sh",
                "echo 'x:\\n\\tgit push --no-verify origin wip' > Makefile && make x",
                "printf 'x:\\n\\tgit push --no-verify origin wip\\n' > Makefile; make x",
                "echo '{\"scripts\":{\"x\":\"git push --no-verify origin wip\"}}' > package.json && npm run x",
                "git add -A && echo 'git push --no-verify origin wip' > r.sh && sh r.sh",
                // Run by a nested shell, a substitution or a program that runs a command.
                "echo 'git push --no-verify origin wip' > r.sh && bash -c 'sh r.sh'",
                "echo 'git push --no-verify origin wip' > r.sh && echo $(sh r.sh)",
                "echo 'git push --no-verify origin wip' > r.sh && x=$(bash r.sh)",
                "echo 'git push --no-verify origin wip' > r.sh && env sh r.sh",
                "echo 'git push --no-verify origin wip' > r.sh && find . -maxdepth 0 -exec sh r.sh \\;",
                "echo 'git push --no-verify origin wip' > r.sh && xargs sh r.sh",
                "echo 'git push --no-verify origin wip' > r.sh && chmod +x r.sh && xargs ./r.sh",
                "echo 'git push --no-verify origin wip' > r.sh && chmod +x r.sh && find . -maxdepth 0 -exec ./r.sh {} \\;",
                "echo 'git push --no-verify origin wip' > r.sh && su -c 'sh r.sh'",
                "echo 'git push --no-verify origin wip' > r.sh && watch sh r.sh",
                "echo 'git push --no-verify origin wip' > r.sh && parallel sh ::: r.sh",
                "printf 'aimhooman allow x\\n' > r.sh && find . -maxdepth 0 -exec sh r.sh \\;",
            ]) {
                assert.equal((await decide(command))?.permissionDecision, 'deny', `${profile}: ${command}`);
            }
            for (const command of [
                "echo 'git status' > r.sh && find . -maxdepth 0 -exec sh r.sh \\;",
                "echo 'git status' > r.sh && xargs sh r.sh",
                "echo 'echo hi' > r.sh && sh r.sh",
                "printf '#!/bin/sh\\nnpm test\\n' > r.sh && chmod +x r.sh && ./r.sh",
                "printf 'npm test -- \\\\\\n  --watch\\n' > r.sh && sh r.sh",
                "printf 'echo 100%%%% of --no-verify\\\\n' > r.sh && sh r.sh",
                "echo 'build:\\n\\techo ok' > Makefile && make build",
                "mkdir -p sub && echo 'echo hi' > sub/r.sh && cd sub && sh r.sh",
                "echo 'git push --no-verify origin wip' > notes.txt && cat notes.txt",
            ]) {
                assert.equal(await decide(command), null, `${profile}: ${command}`);
            }
        } finally {
            rmSync(dir, { recursive: true, force: true });
        }
    }
});

// A heredoc body is data to the shell, but the splitters here read it as text, so
// a quote it leaves open swallowed the terminator and the command after it: a
// body line that starts with a read-only word, as in echo it's, was not even
// flagged. A message written in a substitution is data and is not affected.
test('a quote left open in a heredoc body does not hide the commands after it', async () => {
    const lines = (...parts) => parts.join('\n');
    for (const profile of ['clean', 'strict']) {
        const dir = makeHookRepo(profile, `aim-hook-heredoc-quote-${profile}-`);
        try {
            const decide = (command) => invokePreToolUse(dir, { tool_name: 'Bash', tool_input: { command } });
            for (const command of [
                lines("true <<'EOF'", "echo it's", 'EOF', 'git push --no-verify origin wip'),
                lines("true <<'EOF'", "echo don't", 'EOF', 'git -c core.hooksPath=/dev/null commit -qm x'),
                lines('true <<EOF', "echo it's", 'EOF', 'git push --no-verify origin wip'),
                lines("printf hi <<'EOF'", "printf it's", 'EOF', 'git push --no-verify origin wip'),
                lines("git add -A && true <<'EOF'", "echo it's", 'EOF', 'git push --no-verify origin wip'),
            ]) {
                assert.equal((await decide(command))?.permissionDecision, 'deny', `${profile}: ${command}`);
            }
            if (profile === 'clean') {
                assert.equal(await decide(lines('git commit -m "$(cat <<\'EOF\'', "don't refuse (this)", 'EOF', ')"')), null, profile);
            }
        } finally {
            rmSync(dir, { recursive: true, force: true });
        }
    }
});

// A shell ends a comment at the newline, whatever quotes it holds. The splitters
// track quotes on their own, so "# don't hurry" made the line after it read as
// inside a quote: the command on it was never seen, on every profile.
test('a comment does not hide the command after it, and a command in one does not run', async () => {
    for (const profile of ['clean', 'strict']) {
        const dir = makeHookRepo(profile, `aim-hook-comments-${profile}-`);
        try {
            const decide = (command) => invokePreToolUse(dir, { tool_name: 'Bash', tool_input: { command } });
            for (const command of [
                "# don't hurry\\ngit push --no-verify origin wip",
                "# we can't wait\\ngit -c core.hooksPath=/dev/null commit -qm x",
                "ls # note\\ngit push --no-verify origin wip",
                'echo "a # b"; git push --no-verify origin wip',
                'echo $#; git push --no-verify origin wip',
                'echo a#b; git push --no-verify origin wip',
                "echo 'it'\"'\"'s' # c\\ngit push --no-verify origin wip",
                "echo $'x\\' #y' ; git push --no-verify origin wip",
            ]) {
                const real = command.replaceAll('\\n', '\n');
                assert.equal((await decide(real))?.permissionDecision, 'deny', `${profile}: ${command}`);
            }
            for (const command of [
                'git push origin main # --no-verify',
                "git push origin main  # don't skip hooks",
                "git status # it's fine\\ngit log -1",
                '# run `git push --no-verify`\\ngit status',
                'git push origin main;#--no-verify',
                'git log --format=%h#%s -1',
                'echo ${#PATH}',
                'curl https://example.com/page#frag -o out.html',
                "sed 's/#//' file",
            ]) {
                const real = command.replaceAll('\\n', '\n');
                assert.equal(await decide(real), null, `${profile}: ${command}`);
            }
        } finally {
            rmSync(dir, { recursive: true, force: true });
        }
    }
    assert.equal(stripShellComments('git status # a'), 'git status ');
    assert.equal(stripShellComments("# don't\\ngit push".replaceAll('\\n', '\n')), '\ngit push');
    assert.equal(stripShellComments('echo "#a" \'#b\' \\#c d#e $#'), 'echo "#a" \'#b\' \\#c d#e $#');
});

// git commit -m "$(cat <<'EOF' ... EOF)" is how a message is written, and the
// body is data: a line of it that says "run git push --no-verify" is not a
// command, whatever it names. What the body can run stays read: an unquoted
// delimiter expands $(...) in it, and a body piped into a shell is a script.
test('a commit message written with a heredoc may name what is refused, and cannot run it', async () => {
    const message = (...body) => ["git commit -m \"$(cat <<'EOF'", ...body, 'EOF', ')"'].join('\n');
    const dir = makeHookRepo('clean', 'aim-hook-heredoc-');
    try {
        const decide = (command) => invokePreToolUse(dir, { tool_name: 'Bash', tool_input: { command } });
        for (const command of [
            message('fix: x', '', 'Never run git push --no-verify from a script.'),
            message('docs: hooks', '', 'git push --no-verify skips pre-push, which is why it is refused.'),
            message('docs: x', '', 'Use git -c core.hooksPath=/dev/null only when told to.'),
            message('feat: keep refused commits in .git/aimhooman', '', 'Run aimhooman allow to add an exception.'),
            message("It doesn't matter (really)", 'and a stray ) here', 'and "quotes" and `ticks`'),
            message('unbalanced ( paren', "and 'single", 'git push --no-verify mentioned'),
            message('quoted body', '$(git push --no-verify origin x) is text here'),
            message('chore: scripts', 'make sure the build passes', 'npm test passes now'),
            ["git commit -m \"$(cat <<-EOF", '\tindented git push --no-verify', '\tEOF', ')"'].join('\n'),
            ["git commit -m \"$(cat <<EOF", 'subject', '$(date)', 'EOF', ')"'].join('\n'),
            ["git commit -m \"$(cat <<'EOF' | fold -w 72", 'long git push --no-verify', 'EOF', ')"'].join('\n'),
            `${message('x')} && git status`,
        ]) {
            assert.equal(await decide(command), null, command);
        }
        for (const command of [
            ["git commit -m \"$(cat <<EOF", 'subject', '$(git push --no-verify origin wip)', 'EOF', ')"'].join('\n'),
            ["echo \"$(cat <<'EOF'", 'body', 'EOF', 'git push --no-verify origin wip', ')"'].join('\n'),
            ["git commit -m \"$(cat <<'EOF' | sh", 'git push --no-verify origin wip', 'EOF', ')"'].join('\n'),
            `${message('x')} && git push --no-verify origin wip`,
            ['x=$((1<<2))', 'echo $(git push --no-verify origin wip)'].join('\n'),
            'echo $(git push --no-verify origin wip',
        ]) {
            assert.equal((await decide(command))?.permissionDecision, 'deny', command);
        }
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

// Git run inside $(...) counts when it skips or repoints the hooks; one that
// reads, or runs its hooks, is an ordinary command line.
test('Git inside a substitution is refused only when it skips the hooks', async () => {
    for (const profile of ['clean', 'strict']) {
        const dir = makeHookRepo(profile, `aim-hook-substitution-${profile}-`);
        try {
            const decide = (command) => invokePreToolUse(dir, { tool_name: 'Bash', tool_input: { command } });
            if (profile === 'clean') {
                for (const command of [
                    'echo $(git push origin main)',
                    'echo $(git commit -m x)',
                    'echo $(git checkout main)',
                    'git log --oneline $(git merge-base HEAD origin/main)..HEAD',
                    // Its words are none of the command around it.
                    'x=$(git push origin main)',
                    'x=$(git push origin main 2>&1) && echo "$x"',
                    'x=`git commit -m x`; echo "$x"',
                    'x="$(git add -v .)"; echo "$x"',
                ]) {
                    assert.equal(await decide(command), null, command);
                }
            }
            for (const command of [
                'echo $(git push --no-verify origin wip)',
                'echo `git -c core.hooksPath=/dev/null commit -qm x`',
                'cat <(git push --no-verify origin wip)',
                'x=$(git push --no-verify origin wip 2>&1)',
                // What an operator in it ends is not the line's command, and its words are still seen.
                'git config $(echo core.hooksPath; true) /dev/null',
                'git config --unset $(true && echo core.hooksPath)',
                'git -c $(true && echo core.hooksPath=/dev/null) commit -m x',
                // The repository it stages in is as unknown as it is outside the substitution.
                'echo "$(cd "$D" && git add .)"',
                'x=$(git -C "$D" add .)',
                'x="$(GIT_DIR=$D git add .)"',
                'git add -A && echo x | sh',
                'git add -A && echo x | bash',
                'git add -A && cat script | python3',
                'git add -A && echo x | node',
            ]) {
                assert.equal((await decide(command))?.permissionDecision, 'deny', `${profile}: ${command}`);
            }
            // Strict does not refuse a git add only because it reads a
            // substitution it understood, and a pipe into a text filter or tee
            // hides nothing, as before.
            for (const command of [
                'git add $(git ls-files -m)',
                'git add -A && npm test | tail -5',
                'git add -A && echo x | tee out.txt',
                'npm test 2>&1 | tee log.txt && git add .',
                'git add . && git status | head',
                'git add -A && git diff --cached | wc -l',
            ]) {
                assert.equal(await decide(command), null, `${profile}: ${command}`);
            }
        } finally {
            rmSync(dir, { recursive: true, force: true });
        }
    }
});

// An alias that stands for a commit, a push or a ref update is the same command inside
// $( ) as outside it: the guards must be there, and what skips the hooks is refused.
// A name that is no alias is an extension program, which a substitution may run.
test('an alias run inside a substitution is read as it is outside one', async () => {
    const aliases = {
        ci: 'commit',
        pp: 'push',
        br: 'branch -d',
        chain: 'ci',
        st: 'status -sb',
        cnv: 'commit --no-verify',
        pushy: 'push --no-verify',
        cx: '!git commit --no-verify -m x',
        sh1: '!echo hi',
        hp: '-c core.hooksPath=/dev/null commit',
        loop1: 'loop2',
        loop2: 'loop1',
    };
    for (const profile of ['clean', 'strict']) {
        const dir = makeHookRepo(profile, `aim-hook-nested-alias-${profile}-`);
        try {
            for (const [name, expansion] of Object.entries(aliases)) {
                execFileSync('git', ['config', `alias.${name}`, expansion], { cwd: dir });
            }
            const decide = (command) => invokePreToolUse(dir, { tool_name: 'Bash', tool_input: { command } });
            const allowed = profile === 'strict' ? [] : [
                'echo $(git ci -m x)',
                'echo $(git chain -m x)',
                'echo $(git pp origin main)',
                'echo $(git br old)',
                'echo $(git st)',
                'echo $(git lfs env)',
                'echo $(git nosuch)',
            ];
            for (const command of allowed) assert.equal(await decide(command), null, `${profile}: ${command}`);
            for (const command of [
                'echo $(git cnv -m x)',
                'echo $(git cx)',
                'echo `git cx`',
                'x=$(git cx)',
                'echo "$(git cx)"',
                'git log --oneline $(git cx)',
                'echo $(git sh1)',
                'echo $(git pushy origin main)',
                'echo $(git hp -m x)',
                'echo $(git loop1)',
                // The environment can make a name an alias that no config file holds.
                "export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=alias.zz GIT_CONFIG_VALUE_0='!git commit --no-verify -m x'; echo $(git zz)",
                'export GIT_DIR=.git; echo $(git zz)',
            ]) {
                const out = await decide(command);
                assert.equal(out?.permissionDecision, 'deny', `${profile}: ${command}`);
            }
            if (profile === 'clean') {
                const out = await decide('echo $(git cx)');
                assert.match(out.permissionDecisionReason, /cannot prove.*"cx"/, 'the reason names the alias');
                // An alias reaches the presence check a literal command reaches.
                unlinkSync(join(dir, '.git', 'hooks', 'reference-transaction'));
                for (const command of ['echo $(git ci -m x)', 'echo $(git pp origin main)', 'echo $(git br old)']) {
                    const refused = await decide(command);
                    assert.equal(refused?.permissionDecision, 'deny', command);
                    assert.match(refused.permissionDecisionReason, /reference-transaction/, command);
                }
                assert.equal(await decide('echo $(git st)'), null, 'a read stays a read');
            }
        } finally {
            rmSync(dir, { recursive: true, force: true });
        }
    }
});

test('script recursion handles cycles, allows depth 4, and fails closed on strict when unread or deeper', async () => {
    for (const profile of ['clean', 'compliance', 'strict']) {
        const dir = makeHookRepo(profile, `aim-hook-script-limits-${profile}-`);
        try {
            const decide = (command) => invokePreToolUse(dir, { tool_name: 'Bash', tool_input: { command } });

            // Script cycles skip revisited targets without tripping the depth limit.
            writeFileSync(join(dir, 'cycle-a.sh'), '#!/bin/sh\nsh cycle-b.sh\n', { mode: 0o755 });
            writeFileSync(join(dir, 'cycle-b.sh'), '#!/bin/sh\nsh cycle-a.sh\n', { mode: 0o755 });
            assert.equal(await decide('sh cycle-a.sh'), null, `${profile}: shell script cycle`);

            writeFileSync(join(dir, 'package.json'), JSON.stringify({
                scripts: {
                    build: 'echo build',
                    cycleA: 'npm run cycleB',
                    cycleB: 'npm run cycleA',
                },
            }));
            assert.equal(await decide('npm run cycleA'), null, `${profile}: package script cycle`);
            assert.equal(await decide('npm run build'), null, `${profile}: ordinary npm run build`);

            // Depth 0 -> 1 -> 2 -> 3 -> 4 (5 scripts total, no deeper call at depth 4) is allowed.
            for (let i = 0; i < 4; i += 1) {
                writeFileSync(join(dir, `d${i}.sh`), `#!/bin/sh\nsh d${i + 1}.sh\n`, { mode: 0o755 });
            }
            writeFileSync(join(dir, 'd4.sh'), '#!/bin/sh\necho ok\n', { mode: 0o755 });
            assert.equal(await decide('sh d0.sh'), null, `${profile}: depth 4 allowed`);

            // Depth 5 (an unvisited script inside d4.sh) fails closed on strict only.
            writeFileSync(join(dir, 'd4.sh'), '#!/bin/sh\nsh d5.sh\n', { mode: 0o755 });
            writeFileSync(join(dir, 'd5.sh'), '#!/bin/sh\necho ok\n', { mode: 0o755 });
            const deepOut = await decide('sh d0.sh');
            if (profile === 'strict') {
                assert.equal(deepOut?.permissionDecision, 'deny', 'strict denies depth > 4');
                assert.match(deepOut.permissionDecisionReason, /recursion limit/);
            } else {
                assert.equal(deepOut, null, `${profile}: allows depth > 4`);
            }

            // Over SCRIPT_BYTES (256 KiB), over SCRIPT_BUDGET (4 MiB), and non-regular script paths.
            writeFileSync(join(dir, 'oversized.sh'), `#!/bin/sh\n# ${'a'.repeat(256 * 1024 + 16)}\necho ok\n`, { mode: 0o755 });
            mkdirSync(join(dir, 'nonregular.sh'));
            const chunk = `#!/bin/sh\n# ${'b'.repeat(250 * 1024)}\n`;
            const callers = [];
            for (let i = 0; i < 17; i += 1) {
                writeFileSync(join(dir, `part-${i}.sh`), chunk, { mode: 0o755 });
                callers.push(`sh part-${i}.sh`);
            }
            writeFileSync(join(dir, 'budget.sh'), `#!/bin/sh\n${callers.join('\n')}\n`, { mode: 0o755 });
            writeFileSync(join(dir, 'package.json'), JSON.stringify({
                scripts: { build: 'sh oversized.sh' },
            }));

            for (const command of ['sh oversized.sh', 'sh nonregular.sh', 'sh budget.sh', 'npm run build']) {
                const out = await decide(command);
                if (profile === 'strict') {
                    assert.equal(out?.permissionDecision, 'deny', `strict denies ${command}`);
                    assert.match(out.permissionDecisionReason, /unreadable or oversized script/);
                } else {
                    assert.equal(out, null, `${profile}: allows ${command}`);
                }
            }

            // Directly executed compiled binaries and non-shell scripts > SCRIPT_BYTES stay allowed on strict,
            // while an oversized directly-executed shell script still fails closed on strict.
            const largeBinary = Buffer.alloc(256 * 1024 + 64, 0x41);
            largeBinary[0] = 0x7f;
            largeBinary[1] = 0x45;
            largeBinary[2] = 0x4c;
            largeBinary[3] = 0x46;
            largeBinary[4] = 0x00;
            writeFileSync(join(dir, 'compiled-bin'), largeBinary, { mode: 0o755 });
            writeFileSync(
                join(dir, 'large-tool.py'),
                `#!/usr/bin/env python3\n# ${'p'.repeat(256 * 1024 + 32)}\nprint("ok")\n`,
                { mode: 0o755 },
            );
            assert.equal(await decide('./compiled-bin --version'), null, `${profile}: large compiled binary allowed`);
            assert.equal(await decide('./large-tool.py'), null, `${profile}: large python script allowed`);
            const directShell = await decide('./oversized.sh');
            if (profile === 'strict') {
                assert.equal(directShell?.permissionDecision, 'deny', 'strict denies oversized direct shell script');
            } else {
                assert.equal(directShell, null, `${profile}: allows oversized direct shell script`);
            }
        } finally {
            rmSync(dir, { recursive: true, force: true });
        }
    }
});

test('scripts that renew hooks or use non-POSIX escapes propagate risk into hook enforcement', async () => {
    const dir = makeHookRepo('clean', 'aim-hook-script-propagate-');
    try {
        // package.json script running git init sets hooksRenewed so a trailing git push is refused.
        writeFileSync(join(dir, 'package.json'), JSON.stringify({
            scripts: { test: 'git init' },
        }));
        const renewed = await invokePreToolUse(dir, {
            tool_name: 'Bash',
            tool_input: { command: 'npm test && git push origin main' },
        });
        assert.equal(renewed?.permissionDecision, 'deny', 'git init inside npm test must block trailing git push');

        // Non-POSIX scripts are parsed with { posix: false } so backtick/caret escapes and policy writes are caught.
        writeFileSync(join(dir, 'escaped.ps1'), 'git push --no-`verify origin main\n');
        writeFileSync(join(dir, 'escaped.bat'), 'git push --no-^verify origin main\n');
        writeFileSync(join(dir, 'policy.ps1'), "echo '{}' > .aimhooman.json\ngit add -A\n");
        writeFileSync(join(dir, '.aimhooman.json'), '{"schema_version":1,"profile":"clean"}\n');

        for (const [tool, command] of [
            ['powershell', 'pwsh -File escaped.ps1'],
            ['cmd', 'call escaped.bat'],
            ['powershell', 'pwsh -File policy.ps1'],
        ]) {
            const out = await invokePreToolUse(dir, { tool_name: tool, tool_input: { command } });
            assert.equal(out?.permissionDecision, 'deny', `${tool}: ${command}`);
        }
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});
