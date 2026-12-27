# CLI reference

```
aimhooman init | status | check | audit | scan | explain | allow | deny | override | review | policy-review | fix | doctor | uninstall | version
```

## Install and init

Node 22.8+ and Git 2.28+, zero runtime dependencies, ships as source. Git 2.28
is required for the prepared-phase reference transaction guard that checks
cherry-pick, revert, rebase, `git am`, and other ref-producing flows.

```sh
npm install -g @rmyndharis/aimhooman
```

Guard a repository:

```sh
aimhooman init        # git hooks + local excludes; normally no worktree files
aimhooman init --gitignore # also write the managed AI-artifact block to the worktree .gitignore
aimhooman status
aimhooman uninstall   # restore hooks/excludes; keep local policy state
aimhooman uninstall --purge-state # also delete common Git-directory state
```

After upgrading the package, run `aimhooman init` again in each guarded repository. The
dispatchers carry their own copy of the shell-side logic, so an upgraded CLI keeps
calling an older dispatcher until `init` rewrites it. `status` marks a dispatcher an
earlier release wrote, and `doctor` fails on it with the same advice. The older
dispatcher keeps guarding in the meantime.

`init --gitignore` is the opt-in for teams that want the ignore set committed:
it writes the same managed pattern block into the worktree `.gitignore`,
records the choice in the local config, and prints a notice to commit the file
so every clone shares it. `status` shows the recorded choice, and `uninstall`
removes the block (and the file, if aimhooman created it and nothing else
remains). The default stays local: `.git/info/exclude` only.

Two honest edges. `uninstall` deletes the `.gitignore` itself only when
aimhooman created it and the removed block leaves it empty — if you committed
the file, that deletion is a tracked worktree deletion you then commit or
restore. And the opt-in record lives in the common Git directory, so linked
worktrees share the choice while each worktree keeps its own `.gitignore`.

For commits you make at the terminal (outside your AI tool), one global setup guards
eligible non-bare repositories that do not override `core.hooksPath` locally:

```sh
aimhooman init --global --yes # advanced: change core.hooksPath after confirmation
aimhooman uninstall --global # unset it
```

Global `core.hooksPath` changes Git behavior for repositories that inherit it and can
replace their default hook directory. A local or worktree-scoped override takes
precedence. Bare repositories are outside the worktree/index policy boundary and the
global dispatchers leave them unchanged. `status` shows both local and global values.
Prefer repository `init` unless the global ordering is understood.

When `core.hooksPath` is set, Git reads hooks only from that effective directory and
ignores `.git/hooks`. Repository `init` installs and chains predecessors only when
that directory is absent or is proven to be owned by the repository: inside it and
not tracked by Git. It refuses to modify a global, shared, external, or tracked
hook directory, because a dispatcher committed from one machine names paths that
exist only on that machine. Those repositories are not guarded, and there is no
way to guard them today. Calling `aimhooman precommit` from an existing hook
manager runs the check but registers no managed guard, so the agent hook still
refuses the commit. Remove the override before retrying, or accept that the
repository is unguarded and do not run `init` there.

Repository `init` installs `pre-commit`, `pre-merge-commit`, `commit-msg`,
`reference-transaction`, and `pre-push`, and preserves an existing hook as a
predecessor. For
`commit-msg`, aimhooman pins the would-be tree before the predecessor runs, so a later
index change cannot select a weaker policy. The prepared reference transaction is the
last local check for cherry-pick, revert, rebase, `git am`, fetch/worktree branch
creation, and direct branch-ref updates. The `pre-push` hook scans every commit a push
would introduce, including one pushed by raw object ID, which moves no local branch
and therefore never passes the reference-transaction guard. The message of a commit
someone else made that a fetch already holds is not read, except by `pre-push` on
`strict`, and neither guard stops `clean` or `compliance` for what it changes (see
below). Only `git push` runs
`pre-push`: `git send-pack` and `git http-push` run no hook, and the message of an
annotated tag or a note is not scanned, so the CI range check stays the boundary for
those. Every profile stops if a
predecessor removes
a required guard; the first running dispatcher that detects the loss aborts the
operation. If the aimhooman CLI file a dispatcher points at is gone (a cleaned `npx`
cache, a switched Node version), `clean` and `compliance` warn and let the operation
through, and `strict` stops it until the guard is reinstalled or removed.

## Commands

`check` accepts one Git target (`--staged`, `--tracked`, `--commit <rev>`, or
`--range <base>...<head>`), plus `--message <file>`, `--profile`, `--advisory-reviews`,
and `--json`. With `--advisory-reviews`, findings whose matched rules are all in
`ambiguous-instructions` or `policy-config` still appear in stderr and `--json` output
while returning exit `0` — intended for CI workflows that gate `AGENTS.md`, `CLAUDE.md`,
and `.aimhooman.json` via `CODEOWNERS` and required reviewers. Findings in
`ephemeral-state`, `local-settings`, `ai-attribution`, and `ai-marker` (and any finding
mixing a hard block with an instruction or policy rule) still fail with exit `10`.
Commit and range targets read commit messages from Git automatically. A range scans each
introduced commit, so a bad file added and deleted before the endpoint is still reported.
Use an all-zero object ID as the base when there is no prior commit; this includes the root
commit. Deleting an ordinary forbidden path is not itself a finding, while removing or
lowering a versioned strict project policy still needs a bound policy review.
`audit` and `scan` are aliases for a full tracked-index scan.
`init --global --yes` and `uninstall --global` manage the advanced terminal-Git guard;
`uninstall --global` cannot be combined with the local `--purge-state` option.
`fix` follows the active profile: clean writes an exact safe repair, compliance makes no
change, and strict previews unless `--apply` is supplied.
`allow` resolves a finding by path or rule ID; an allow entry's scope is `path` or
`rule` (see [docs/policy.md](policy.md#overrides)).

On `clean` and `compliance`, `check`, `fix`, and the commit hooks warn and continue
when a scan is incomplete; `strict` exits 31 instead. The final ref guards
(`reference-transaction`, `pre-push`) stay fail-closed on every profile and still
veto what they cannot fully scan — with one carve-out: a scan whose only gap is a
file over the per-file size budget warns and continues on `clean`/`compliance`,
because path rules still covered that file.

History that came in from elsewhere can only be changed where it was made. A commit
someone else made that a fetch already holds, brought in by a pull, a merge, a
rebase onto fetched commits or a push of such a branch, is scanned for what it changes;
its message is read only by `pre-push` on `strict`, which reads the message of every
commit a push sends. A fetch holds a commit when the reflog of a remote-tracking ref that
reaches it records a fetch, a pull or a clone, or, at `pre-push`, when `FETCH_HEAD` names
it. A ref made with `git update-ref` or left by a push does not count; where Git keeps no
reflog for remote-tracking refs (`core.logAllRefUpdates` off, the reftable format), a ref
counts as fetched. On `clean` and `compliance` a block inside such a commit is named in a
note and the operation goes on. `strict` stops it, whether this clone chose it or the
project policy requires it. A policy or instruction file is acknowledged by the
`aimhooman review` the refusal prints for that commit, which binds to the file the commit
holds; any other path is let through with `aimhooman allow <path>`; the refusal also names the
commands that end the operation under way. A commit made here, a commit a clone refused earlier, and a
scan with a gap other than an oversized file are stopped as before. A merge answers for
what it adds beyond the commits it merges, so a path the other side already holds is not
charged to the merge. `pre-merge-commit` stops a merge only on `strict`; on `clean` and
`compliance` the final guard reads what the merge adds.

Machine reports use `schema_version: 1` and include target policy identity, completeness,
scan statistics, commit and object metadata. Schemas are published in [`schemas/`](../schemas/).
Report-level fields are snake_case (`policy_object_id`, `stats.files_scanned`); `stats.skippedPaths`
and the fields of each entry in `findings` are camelCase (`ruleId`, `objectId`). Both
spellings are part of schema version 1.

For an existing repository, start with `aimhooman audit --json`. If a residue path is
already tracked, remove it from the index with `git rm --cached <path>` and add an
appropriate ignore/exclude. aimhooman does not scan for secrets; if one was committed,
rotate it first — [docs/secrets.md](secrets.md) covers why and what to run instead.
History cleanup is deliberately outside aimhooman's scope.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | clean, or non-blocking review |
| 10 | policy violation (block) |
| 11 | review-required on a non-clean profile |
| 20 | usage, configuration, or rule-pack error |
| 30 | Git or I/O error |
| 31 | scan incomplete on `strict`, or at the final ref guard for any gap other than a per-file size-limit on `clean`/`compliance` (those warn and continue) |
