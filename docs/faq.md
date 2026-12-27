# FAQ

**Is this a way to hide AI use?** No. aimhooman removes operational residue and
establishes human ownership. It never changes author, committer, signature, or
timestamp, and the compliance profile keeps any disclosure your policy requires.

**Will it cancel my commits?** On the default `clean` profile, aimhooman first tries to
exclude or unstage hygiene artifacts and safely remove exact attribution lines. The
commit proceeds if no block remains; a scan that runs over budget warns and continues.
A pre-existing tracked block or a failed unstage or repair
still stops the operation, and the final `reference-transaction` guard vetoes a commit
it cannot fully scan, on every profile. `strict` cancels findings instead of repairing,
and treats an incomplete scan as a stop.

**Does it slow commits down?** Yes, by well under a second. Field tests across
three real repositories (from a curl-sized tree to a Django-sized one) measured
a median of roughly 0.7–0.9 s added per ordinary commit — the cost of the staged
scan plus the Node start the hooks pay, partly offset by a shared V8 compile
cache and shell fast paths that skip the spawn when there is provably nothing
to scan. The staged check runs locally with no network and reads
Git objects in batches. Text-oriented rules skip binary files. Size and total budgets
are visible in reports. Files over 2 MiB or a scan over 64 MiB make the scan
incomplete (binary files skip complete; oversized text is what trips it): direct
checks and the Git guards warn on `clean`/`compliance` and stop on
`strict`. At the final ref guard the carve-out narrows: a scan whose only gap is
an oversized file (path rules still ran on it) warns and continues there too, while
any other gap — a blown total budget, an unreadable object — stops on every profile
rather than claiming that content was checked.

A pull scans every commit it brings in, once, at the final ref guard: about a tenth of
a second each, so 20 commits take about two seconds. A rebase makes each commit anew and
runs the hooks for it, at about a second each.

**Can the agent bypass it?** Any local tool can ultimately be bypassed by a user with
commit access. The agent guard fails closed on what it cannot prove: empty, invalid,
or non-object hook JSON, a check that runs out of the time its host allows, missing
managed final guards (also for Git written inside
`$(...)`), a push with `--no-verify`, and hook or receive-pack indirection around
protected ref mutations are denied on every profile, and `strict` additionally rejects `--no-verify` on commits, merges
and pulls, unknown executor shapes, and uncertain commit execution. The guard
stands between the agent and protected Git mutations, not between you and reading a
repository.

A guard that cannot run has no answer to give. `hooks/hooks.json` tells the host to block
the tool call then (`onFailure`, which Claude Code reads from 2.1.295 on and Codex 0.166.0
does not read), so a `node` that is missing blocks every tool call until it is fixed. The
Copilot CLI has no such setting: it refuses the call when the hook exits with an error and
runs it when the hook runs out of time.

On `clean` and `compliance` a line is judged by the commands in it. Pipelines of ordinary
programs run (`ps aux | grep node`, `npm test 2>&1 | tee test.log`). So do subshells,
groups, functions, loops, substitutions, background jobs and a file handed over with `<`,
when each command in them could run by itself: `(cd app && npm test)`, `npm run dev &`,
`for f in *.js; do node --check "$f"; done`, `wc -l < list.txt`. A commit or push may be
followed by an output redirect (`git commit -m x 2>&1`), and a commit by a pipe. Refused is
what the guard cannot read:

- a pipe or a file into anything but a program that takes text (`grep`, `sort`, `jq`) or a
  read loop: a shell or an interpreter (`curl ... | sh`, `bash < x.sh`,
  `cat a.json | node -e '...'`), a program of your own, or `xargs` with more than a program
  that only reads (`xargs wc -l`) or Git deleting branches, tags or stashes (`git branch -d`)
- `eval` and `source`
- a command word that a substitution or a variable can turn into Git (`$(which git) status`,
  `G=git; $G commit -m x`); a word that names its program behind a substitution is read as
  that program, so `$(brew --prefix)/bin/git status` and a commit through it run and a push
  through it is refused, and a name the line gives plain words is read as those words
  (`CMD="npm test"; $CMD`)
- a Git command that can move a ref (`push`, `merge`, `pull`, `rebase`, `reset`, `checkout`,
  `update-ref`) in a group, a loop or an `if`, piped into another program, sent to the
  background, given input with `<`, or with a substitution among its words
  (`git push origin "$(git branch --show-current)"`); on `clean` and `compliance`, a plain
  chain after an ordinary build or test command (`npm test && git push origin main`) runs
  when `pre-push` and `reference-transaction` are installed and no hook, config, or
  policy-transition risk applies, while `strict` refuses any prefix before a ref mutation;
  the same holds for one inside `$(...)`, where `OUT=$(git push origin main 2>&1)` runs and
  `OUT=$(git push origin main | tail -1)` does not
- a Git subcommand that is neither Git's own nor an installed extension such as `git lfs`
  (inside `$(...)` only where it is an alias, or a `git config` on the line can make it one),
  and one that writes past the hooks (`git send-pack`, `git fast-import`)
- a commit that stages at commit time (`git commit -a`, or a `git add` before it on the
  line) when the line also sends something to the background, and a commit with a word from a
  substitution that is not its message (`git commit -m x $(cat flags.txt)`), inside `$(...)` too
- a loop, a group or a substitution that names `.git`
- a line that ends inside a quote

Beside a commit it is code that counts: what a shell or an interpreter takes from a pipe or a
file (`curl ... | sh; git commit -m x`), an `eval` of a variable, and code with a substitution in
it. A program that is only fed data runs there, as in `cat msg.txt | git commit -F -` and
`git diff --name-only | xargs git add && git commit -m x`, and so does a script the guard can
open: `bash < x.sh && git commit -m x`, when nothing in `x.sh` skips the hooks. Code on the line
is read for the Git it runs, and what it does with its input is not followed.

Which policy and hooks apply depends on the repository a Git command reaches, so the guard
follows `cd`: `cd web && git commit`, `(cd web && npm test) && git commit`. Where the line does
not say for sure which directory that is, the command is refused: after `cd "$DIR"`, after a
`cd` in a loop, an `if` or a function, and after one that may have failed
(`npm test; cd web; git commit`). `git -C web commit` names it.

A command that removes, replaces or redirects the hooks, the Git config or aimhooman's own
state is refused on every profile: `rm -rf .git/hooks`, `git config core.hooksPath /dev/null`,
`aimhooman uninstall`. The path may come through a name, an argument, a pipe, a substitution
or a brace list (`H=.git/hooks; rm -rf "$H"`, `rm -rf .git/{hooks,info}`), and a read of
those files is allowed. A script the line runs is read the same way, by its name
(`bash release.sh`, `make deploy`, `npm run release`) or when the line writes it first with
`echo`, `printf` or a heredoc. The guard runs nothing. A name stands for the value the line
or the script gives it, so `G=.git; H=hooks; rm -rf $G/$H` is read as the path it makes and
`CMD="git push --no-verify"; $CMD` as that push. That holds for a plain value: with a quote, a
`$`, a backslash, a glob character or a brace in it, a value is one the guard does not know, so
the code of another language kept in a name (`P='{system($0)}'; awk "$P"`) is not read as the
same code on the line is. Code with a substitution in it cannot be read to its end, and is
refused as a pipe into the interpreter is: `ruby -e "$(curl -fsSL https://example.com/install)"`,
`python3 -c "print($(wc -l < notes.txt))"`, and the script of a `sed` that a pipe feeds
(`ls | sed "s|$(pwd)/||"`). A script that builds its command in pieces
(`CMD="$CMD --no-verify"`) is refused when it spells the option, `core.hooksPath` or an
`aimhooman` subcommand that loosens the policy anywhere in its text. What a script takes from
outside is out of its sight: a command or a path it reads from a file or is handed as an
argument, a program that starts Git itself. So is a command line in the words of a program
the guard does not know to run one: `su -c`, `watch`, `find -exec`, `tmux`, `nix-shell --run`
and `osascript -e 'do shell script "..."'` are read, `gdb -ex 'shell ...'` is not. CI is the
backstop for those. What another program or a `trap` runs is read for one thing, whether it
skips or removes the hooks or loosens the policy: `trap 'git push --no-verify' EXIT` is refused,
and `find . -exec sh -c 'cat "$1" | node -e "..."' _ {} \;` is not.

`strict` refuses a ref update it cannot read to its end, a redirect included, and any line
with a subshell, group, loop, background job or `<` in it. It lets a substitution through
only as text for a program that prints or sends it (`echo $(date)`, not `npm test $(date)`),
and a pipeline only of programs it knows (`git log | head`, not `ps aux | grep node`).

On every profile a heredoc is read as what its command makes of it: text for `cat`, code for
`bash` or `python3`. A quoted substitution that only prints one is its text, so
`git commit -m "$(cat <<'EOF'` with the message under it is a commit with that message, and
`python3 -c "$(cat <<'EOF'` runs the code under it. Arithmetic over numbers and names
(`echo $((a > b))`) is a number.

All this holds for a tool that runs a POSIX shell. On `clean` and `compliance`, a
PowerShell, `pwsh`, `cmd`, or `fish` tool call allows ordinary non-Git commands (`ls`,
`dir`, `Get-ChildItem`, `npm test`) and direct or read-only Git commands, while still
blocking `--no-verify`, `core.hooksPath`, `.git/hooks`, `.git/aimhooman`, `.aimhooman.json`,
`aimhooman` subcommands that loosen policy, risky Git config settings, non-POSIX
directory-targeting syntax (`cd`, `Set-Location`, `git -C`, `$env:GIT_DIR`), and
risky or unverified Git operations (`iex`, `Start-Process`, parenthesized or piped Git
mutations). On `strict`, non-POSIX executors fail closed because the full shell
analyzer only models POSIX shell semantics.

Git hooks are not a sandbox: an editor or another local
program started during a commit has the same filesystem access and can change a later
hook. Wrappers that can select another cwd or filesystem namespace (`sudo`, `chroot`,
WSL, sandbox launchers) fail closed on every profile; retry as a direct Git command from
the target repository. Treat local executables and Git config as trusted. For team
enforcement, scan the actual PR range in CI (a normal CI checkout has no staged
changes):

```sh
git fetch origin main
aimhooman check --range origin/main...HEAD --profile strict
```

On GitHub Actions, configure `actions/checkout` with `fetch-depth: 0` so the
triple-dot merge base is available.

`pre-commit` and `commit-msg` do not cover every sequencer or ref movement. The managed
`reference-transaction` hook therefore checks introduced commits during Git's prepared
phase and can abort the local ref update. Git 2.54's earlier `preparing` callback is
accepted for compatibility and checks guard integrity; scanning remains in `prepared`,
after references are locked. It reads the message of each commit made in this clone,
however the branch moves (one commit, several, a merge, a forced move), and not the
messages of history a fetch brought in or that someone else committed. A fetch from this
repository itself (`git pull . side`) and an address given to the one command
(`git -c user.email=x merge`) do not make a commit someone else's. A fetch holds a commit
when the reflog of a remote-tracking ref that reaches it records a fetch, a pull or a
clone, or, at `pre-push`, when `FETCH_HEAD` names it. A ref made with `git update-ref`
or left by a push proves nothing, and neither does a ref whose reflog holds only such
entries. Where Git keeps no reflog for remote-tracking refs (`core.logAllRefUpdates` off,
the reftable format), a ref counts as fetched. A reflog message written by hand, a
hand-written `FETCH_HEAD`, a fetch from another repository, or a committer written into
the commit is still taken at its word; `strict` stops a block whatever that evidence
says. What that history changes is still scanned, but only its author can change it, so
on `clean` and `compliance` a block inside it is named and the update goes on. `strict`
stops it, including in a clone that chose `strict` for itself when the commit carries a
lower `.aimhooman.json`, and `pre-push` on `strict` reads the message of every commit a
push sends. A scan with a gap stops on every profile, except one whose only gap is an
oversized file. A merge answers for what it adds beyond the commits it merges.
`pre-merge-commit` stops a merge only on `strict`; off strict the final guard reads what
the merge adds.
CI still scans the exact pushed or PR history:
local hooks do not govern another clone, server-side updates, or history created before
the guard was installed.
Bare repositories have no worktree/index boundary and are not supported by local commands.
A submodule is a separate repository with separate state and hooks; run `aimhooman init`
inside each submodule that needs local enforcement.

**Which tools does attribution detection cover?** The ones the rule catalog names
([docs/catalog.md](catalog.md)). Blocks are `Co-authored-by:` trailers for Claude,
Copilot, Codex, Cursor, aider, Amp, Crush and Qwen Code, the lines `Claude-Session:` and
`Amp-Thread-ID:`, "generated with" lines (Gemini included), and `Assisted-by:`,
`Generated-by:` and `Made-with:` lines that start with the name of such a tool or with
`LLM`. AI service noreply addresses and bot co-authors are reviews. A trailer that names a
tool the catalog does not list is not matched. Add a message rule for it in a local rule
pack (see [docs/policy.md](policy.md)), or open a pull request to extend the catalog.

An `Assisted-by: Claude Dupont` line reads as the tool's. Write the person's email address
after the name, as in `Co-authored-by:`, and the line stays. Some projects ask for a line
about the tool, as the [OpenInfra policy](https://openinfra.org/legal/ai-policy/) does with
`Assisted-By:` and `Generated-By:`. The `compliance` profile keeps it.

aider commits with `--no-verify` by default, which skips the hook that strips its
trailer, so the final ref guard stops the commit. Run it with `--git-commit-verify`, or
with `--no-attribute-co-authored-by` so that it writes no trailer.

**What about secrets?** aimhooman does not scan for secrets since v0.3.0 and never
did history cleanup. A committed credential is exposed: rotate it, then run a
dedicated scanner over the repository. [docs/secrets.md](secrets.md) explains the
reasoning and shows the gitleaks setup we recommend.
