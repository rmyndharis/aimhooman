# Integrations

aimhooman runs wherever commits get checked: as a pre-commit.com hook, as a
GitHub Action, and next to other hook tooling. This page shows each setup and
what it does and does not cover.

## pre-commit.com

The repository ships a `.pre-commit-hooks.yaml`, so pre-commit installs
aimhooman straight from Git. Add this to `.pre-commit-config.yaml` and run
`pre-commit install`:

```yaml
default_install_hook_types: [pre-commit, commit-msg]
repos:
  - repo: https://github.com/rmyndharis/aimhooman
    rev: v0.8.0
    hooks:
      - id: aimhooman
        stages: [pre-commit]
      - id: aimhooman-message
```

pre-commit npm-installs the package at the pinned revision. On every commit it
runs `aimhooman check --staged` for the files, then `aimhooman check --message`
for the commit message. Pin `rev` to a tag and bump it deliberately.

Attribution lives in the message, so without `aimhooman-message` and the
`commit-msg` hook type a `Co-authored-by:` line for an AI tool goes through. The
check does not edit the message: it refuses the commit and names the line.

`aimhooman-message` needs 0.8.0 or later. With `rev` at an older tag, leave
that entry out: pre-commit refuses a hook id the pinned revision does not have.

Any non-zero exit fails a hook: 10 for a policy violation, 11 for a
review-required finding on a non-clean profile, 20 for a usage or configuration
error, 30 for a Git or I/O error, 31 when a scan budget leaves the scan
incomplete on `strict` or at the final ref guard (`clean`/`compliance` warn and
continue). On the default `clean` profile a review-only finding exits 0, so
reviews alone do not fail the hook. Blocks always do.

These hooks are the CLI check only. They do not install aimhooman's managed Git
hooks or the agent guard; `aimhooman init` in the repository adds those.

`pre-commit run --all-files`, the usual CI and pre-commit.ci invocation, runs
`aimhooman` against an empty index and `aimhooman-message` not at all, so it
checks nothing there. In CI, scan the pull-request range with the action below
instead.

## GitHub Actions

The repository root has an `action.yml`, so a workflow can scan the exact
pull request range:

```yaml
# .github/workflows/aimhooman.yml
name: aimhooman
on: [pull_request]

jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: rmyndharis/aimhooman@v0.8.0
        with:
          base: ${{ github.event.pull_request.base.sha }}
          head: ${{ github.event.pull_request.head.sha }}
```

`fetch-depth: 0` is required. The range is triple-dot, so the scan starts at
the merge base of the two commits, and a shallow checkout does not have that
commit. The action runs the bundled CLI from the pinned action ref and defaults
to the `strict` profile.

`profile:` under `with:` follows the same rule as `check --profile`: it can
repeat the repository's own profile or raise it to `strict`, nothing else.
`strict` works in any repository. `clean` works where `.aimhooman.json` is
absent or says `clean`, and `compliance` only where the committed
`.aimhooman.json` says `compliance`. Any other combination stops with exit 20
and names the profile the repository uses.

Under `strict`, a pull request that adds or changes an agent instruction file
(`AGENTS.md`, `CLAUDE.md`, `.github/copilot-instructions.md`, `.cursor/rules/`
and the others the [README](../README.md#what-it-catches) lists) or
`.aimhooman.json` fails the check, and the action has no step that approves
it. Under `clean` those changes are notices and the check passes; under
`compliance` they exit 11 and fail it. aimhooman's own repository accepts them
from its owner through CI scripts that the npm package does not carry and the
action never runs ([docs/policy.md](policy.md#owner-authorization-in-ci)).

### Delegating instruction and policy reviews to CODEOWNERS

If your team enforces approval on `AGENTS.md`, `CLAUDE.md`, `.cursor/rules/**`,
and `.aimhooman.json` with GitHub `CODEOWNERS` and branch-protection required
reviewers, set `advisory-reviews: true` (or pass `--advisory-reviews` to
`aimhooman check`):

```yaml
      - uses: rmyndharis/aimhooman@v0.8.0
        with:
          base: ${{ github.event.pull_request.base.sha }}
          head: ${{ github.event.pull_request.head.sha }}
          advisory-reviews: true
```

```text
# .github/CODEOWNERS
/AGENTS.md                      @your-org/platform-owners
/CLAUDE.md                      @your-org/platform-owners
/.aimhooman.json                @your-org/platform-owners
/.cursor/rules/                 @your-org/platform-owners
/.github/copilot-instructions.md @your-org/platform-owners
```

With `advisory-reviews: true`, findings whose matched rules are all in
`ambiguous-instructions` or `policy-config` still appear in CI logs and `--json`
output, while returning exit `0` so GitHub branch protection gates the merge on
the `CODEOWNERS` approval. Findings in `ephemeral-state`, `local-settings`,
`ai-attribution`, and `ai-marker` (including any multi-rule finding that mixes a
hard block with an instruction or policy path) still fail the check with exit
`10`. Without `advisory-reviews: true` (the default `false`), `action.yml`
keeps `profile: strict` and `aimhooman check --profile compliance` still exits
`11` on review findings.

Pinning the action tag (`@v0.8.0`) pins both the action and the CLI: the action
runs the bundled zero-dependency CLI directly with no network install. Set
`version:` under `with:` (for example `version: 0.8.0`) only when you want a
specific npm version installed instead.

For `push` events, use `base: ${{ github.event.before }}` and
`head: ${{ github.event.after }}`. On the first push to a branch `before` is
all zeros. The action then scans from the branch's merge base with
`origin/<default branch>` and passes when the branch adds no commits, so
history the default branch already carries is not judged again. An orphan
branch, the first push of the default branch itself, and a push whose
`before` a force-push left unreachable scan from the root commit, so check
out with `fetch-depth: 0`.

CI is the enforcement tier that travels with the repository: local hooks do
not govern another clone, and a laptop can skip its own hooks. The action
cannot.

## Secrets

aimhooman does not scan for secrets. Pair it with
[gitleaks](https://github.com/gitleaks/gitleaks), either as a pre-commit.com
hook or as a second CI job next to the action above.
[docs/secrets.md](secrets.md) explains why the built-in scanner was removed
and shows both gitleaks setups.

## husky

husky 9 sets `core.hooksPath` to `.husky/_` (older versions used `.husky`).
`aimhooman init` refuses to install into or over an external or shared hooks
directory by design: it is worktree content, and a dispatcher written there
would stage this machine's absolute CLI and Node paths for everyone who clones
(`src/githooks.mjs` has the full rule set). Three ways out:

- Keep husky and call `aimhooman check --staged` from `.husky/pre-commit` and
  `aimhooman check --message "$1"` from `.husky/commit-msg`, where the
  attribution lines are. You get the CLI check only. The agent-tier guard
  (PreToolUse) requires aimhooman's own managed hooks and refuses an agent's
  commit, push or ref update without them, so in this setup an agent's Git writes
  are refused, not guarded.
- Drop husky for the guarded hooks and let `aimhooman init` manage them.
  Existing hooks are not lost: init preserves each one as a chained
  predecessor, and the dispatcher runs it before its own check.
- Keep the hooks path local: add it to `.git/info/exclude` (for husky 9,
  `.husky/_/`) and re-run `aimhooman init`. It then manages that directory and
  chains husky's shim, and nothing machine-specific is shared with clones.

## lint-staged

lint-staged builds a list of staged files and runs one command per batch.
aimhooman does not fit that shape: it reads the whole index and commit from
Git and takes no file list, so a per-batch invocation would check the same
index several times. Run it at hook level instead, through its own managed
hooks or the pre-commit.com setup above.
