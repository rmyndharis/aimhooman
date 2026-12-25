# Contributing to aimhooman

Thanks for considering a contribution. aimhooman is a small,
zero-runtime-dependency Node ESM tool, so most changes are approachable.

## Prerequisites

- **Node.js 22.8 or newer**
- **Git 2.28 or newer**
- **Go 1.25.x** for the pinned `actionlint` release gate

The published runtime has no dependencies. Development tools are locked in
`package-lock.json`.

## Getting started

```sh
git clone https://github.com/rmyndharis/aimhooman.git
cd aimhooman
node --version    # needs >= 22.8
npm ci --ignore-scripts
npm run verify    # schemas, workflows, dead code, coverage, package, installed hooks
```

## Ways to contribute

- **New detection rules** for an AI tool aimhooman doesn't cover yet.
- **New host adapters** for an AI coding tool not in the support matrix.
- **Bug fixes** and **documentation** improvements.

## Adding a rule

Rules live in `rules/` as JSON arrays: `paths.json` (staged paths),
`attribution.json` (commit-message lines), `markers.json` (staged content).
Each rule has the shape:

```json
{
  "id": "provider.state",
  "version": 1,
  "provider": "provider",
  "category": "ephemeral-state",
  "confidence": "high",
  "kind": "path",
  "match": { "paths": ["**/.provider/**"] },
  "actions": { "clean": "block", "strict": "block", "compliance": "block" },
  "reason": "Provider artifacts are local, not repository content.",
  "remediation": ["git restore --staged <path>"]
}
```

Notes:

- `kind`: `"path"`, `"message"`, or `"code"`.
- `match.paths` use glob syntax (`*`, `**`, `?`, `[class]`). In a pattern such as
  `**/.x/**`, the leading globstar matches zero or more directories, so one pattern
  covers both `.x/file` and `nested/.x/file`. An explicit `.x/**` companion is
  allowed for readability but is not required.
- `match.content` are regular expressions; prefix `(?i)` for case-insensitive.
  Local packs use the safe flat subset in
  [docs/policy.md](docs/policy.md#local-rule-packs); built-in packs are
  package-reviewed and may use the wider JavaScript syntax.
- Path matching is case-sensitive unless `match.path_case` is `"insensitive"`.
  Use that per rule only when the security name itself is case-insensitive; Git path
  and override identities remain unchanged.
- `actions` per profile (`clean` / `strict` / `compliance`). Residue should
  `block` on all three. Exact high-confidence AI attribution may `block` on
  clean/strict and `allow` on compliance; ambiguous identities should remain review-only.
- Add positive and near-miss fixtures in `tests/rule-contracts.test.mjs`. The
  contract test fails when a catalog rule has no fixture.

## Adding a host adapter

- **Plugin-tier** (live `PreToolUse` guard): see `.claude-plugin/`,
  `.codex-plugin/`, `.github/hooks/`. Claude and Codex load the packaged hook
  manifest. The Copilot repository hook calls `aimhooman` from `PATH`.
- **Instruction-tier** (ruleset text): copy `AGENTS.md` verbatim into the host's
  rule file, register it in `docs/hosts.json`, then run
  `npm run sync:ruleset` and `npm run sync:hosts`. The copy
  and package gates derive required adapter paths from that registry, check exact
  ordered ruleset regions, and reject unregistered copies.

See `docs/design/agent-portability.md` for the full host matrix.

### Local rules (don't commit these)

Personal, per-clone detection belongs in `<git-common-dir>/aimhooman/rules/*.json`
(local, never committed). Linked worktrees share it. Contribute general-purpose
rules to `rules/` instead.

## Commits

Subject lines follow [Conventional Commits](https://www.conventionalcommits.org/):
`type(scope): summary`.

| Type | Use for |
| --- | --- |
| `feat` | a new rule, host adapter, or CLI capability |
| `fix` | a bug fix |
| `docs` | documentation only |
| `test` | tests and fixtures only |
| `refactor` | restructuring that leaves behavior identical |
| `perf` | a speedup you can measure |
| `ci` | workflows and release automation |
| `chore` | dependency bumps, version stamping, housekeeping |

Scopes track the project layout: `rules`, `hook`, `githooks`, `cli`, `state`,
`adapter`, `deps`, `release`. Drop the scope when a change spans several.

The `type(scope):` prefix is the only part that is a format. Everything after the
colon stays a plain imperative sentence that names what actually changed:

```
fix(state): retry the rename when Windows reports a transient lock
fix(hook): allow Git operations when the aimhooman CLI or Node is missing
ci: run the test matrix once per change instead of twice
chore(release): 0.1.1
```

PRs land as squash merges, so the PR title is the commit message that lands on
`main`. Title the PR the same way.

### Policy (important)

This project keeps AI tooling residue out of history — **including its own**.
Commits must read as if a human wrote them:

- **No AI attribution** in commit messages: no `Co-authored-by:` naming an AI,
  no "Generated with/by …", no AI-service noreply emails. (Yes, aimhooman
  enforces this on itself.)
- Keep commits focused — one logical change per commit.

## Pull requests

1. Open a PR against `main`. Title it `type(scope): summary` — it becomes the
   commit message on `main`.
2. Include tests for any new behavior and run `npm run verify`.
3. Update `CHANGELOG.md` and `docs/` where relevant.
4. Make sure the PR follows the commit conventions above.

By participating, you agree to abide by the [Code of Conduct](CODE_OF_CONDUCT.md).

## Releases

Releases publish to npm automatically when a `v*` tag is pushed. A read-only job
installs dependencies and runs `npm run verify`; a second job publishes the tarball
it tested, with npm build provenance, once the tag's commit is on `main` and the tag
is `v` plus the `package.json` version.
To cut a release, bump the version (keep `package.json`, `.claude-plugin/plugin.json`,
`.codex-plugin/plugin.json`, and `.claude-plugin/marketplace.json` in sync), add the
`## [version]` CHANGELOG entry and the matching README version badge, land that
commit on `main` (the publish job refuses a tag whose commit is not there), then
push the tag on its own:

```sh
git tag -a v0.1.0 -m v0.1.0 <release commit on main>
git push origin v0.1.0
```

Publishing authenticates through npm trusted publishing: the job exchanges its
GitHub OIDC identity for a short-lived credential, so the repository holds no
npm token. The publisher registered on npmjs.com pins this repository and the
`release.yml` filename — renaming that file stops releases until the publisher
is updated. Avoid publishing or moving dist-tags manually while a release job
is running.
