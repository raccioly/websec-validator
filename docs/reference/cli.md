# CLI reference

This page lists every `websec` command, option, default and exit code. It comes from the argparse
tree in [`src/websec_validator/cli.py`](../../src/websec_validator/cli.py) (`build_parser()`). A test
binds this page to that parser. If a subcommand or long option is not documented here, CI fails.

Options that send data off the machine are marked **[network]**. All other options read local files
and write local artifacts only.

## Contents

- [Global options](#global-options)
- [Exit codes](#exit-codes)
- [Environment variables](#environment-variables)
- Review: [`run`](#websec-run) · [`init`](#websec-init) · [`baseline`](#websec-baseline) · [`doctor`](#websec-doctor) ·
  [`update-check`](#websec-update-check) · [`demo`](#websec-demo) · [`explain`](#websec-explain) ·
  [`capabilities`](#websec-capabilities)
- Agent integration: [`gate`](#websec-gate) · [`hooks`](#websec-hooks) ·
  [`install`](#websec-install) · [`emit-context`](#websec-emit-context) · [`mcp`](#websec-mcp)
- Evidence and triage: [`attest`](#websec-attest) · [`feedback`](#websec-feedback) ·
  [`repair-verify`](#websec-repair-verify)
- Workbench: [`intel`](#websec-intel) · [`research`](#websec-research)
- Live testing: [`dynamic`](#websec-dynamic)
- [Development commands](#development-commands): [`recon`](#websec-recon) ·
  [`proof`](#websec-proof) · [`calibrate`](#websec-calibrate)

## Global options

```text
websec [-h] [--version] <command> ...
websec <path> [run options]
```

`python -m websec_validator …` is the same CLI with the same options and exit codes. Use it when the
`websec` console script is not on `PATH` (since 0.22.2).

| Option | Description |
|---|---|
| `--version` | Print `websec-validator <version>` and exit 0. The version comes from the installed package metadata. A source tree that is not installed reports `0.0.0+source`. |
| `-h`, `--help` | Print help for `websec` or for any subcommand. |

Dispatch rules (from `main()`):

- `websec` with no arguments prints the help and exits 0.
- `websec <path>` with no subcommand becomes `websec run <path>`, but **only if the path exists**.
  An unknown word that is not an existing path is an error (exit 2) with a "did you mean"
  suggestion. A typo such as `websec atest .` therefore never silently becomes a run on `.`.
- The usage line lists every user-facing command, including `emit-context`, `gate` and `attest`.
  The help leaves out `recon`, `proof` and `calibrate` on purpose (see
  [Development commands](#development-commands)). They work when you invoke them by name.

```bash
websec --version
websec ./my-app                 # same as: websec run ./my-app
websec run --help
```

## Exit codes

`websec run` and `websec gate` follow a four-code contract. CI can then tell a vulnerability from a
broken toolchain. The constants are `EXIT_OK`, `EXIT_FINDINGS`, `EXIT_USAGE` and `EXIT_INCOMPLETE`
in `cli.py`.

| Code | Meaning | What to do |
|---|---|---|
| `0` | Clean: the gate ran and nothing met the threshold, or no gate was requested. | Ship. It does not prove protection. |
| `1` | Findings at or above `--fail-on`. A fact about the code. | Fix or acknowledge the findings. |
| `2` | Usage or configuration error, or `websec doctor` found an incompatible scanner. Nothing was scanned. | Fix the invocation or the toolchain. |
| `3` | Requested checks did not complete (`--require-complete`, or `--fail-on` with an execution gap), or `--require-analyzed` found no analyzable source. | The result is **not** a pass. Read `coverage.gaps` in `coverage.json`. |

**Both failing and incomplete.** A run with findings at or above `--fail-on` **and** an execution
gap exits `1`. It prints both facts on stderr. The finding is definite, and the count is a floor,
not a total. The ledger records the exact combination, so the single exit code loses nothing.

**The verdict is evidence, not only an exit code.** `findings-ledger.json` carries a `gate` object.
websec writes it before any artifact, so the artifact and the exit code cannot disagree:

| `gate.verdict` | `gate.failure_kind` | Exit |
|---|---|---|
| `fail` | `findings` or `findings+incomplete` | `1` |
| `incomplete` | `incomplete` | `3` |
| `no-analyzable-source` | `no-analyzable-source` | `3` |
| `pass` | `null` | `0` |
| `not-evaluated` (no `--fail-on`) | `null` | `0` |

The same object records `threshold`, `count_at_or_above`, `require_complete`, `require_analyzed`,
`new_only` (baseline mode), `diff_scoped`, `network_findings_excluded`, and an `enforcement` note:
a client-side gate is advisory unless it runs as a required status check.

> [!IMPORTANT]
> **Changed in 0.17.0.** Exit `2` used to mean *incomplete execution* as well as usage errors, and
> an incomplete run short-circuited the gate so a real CRITICAL could be reported as `2`. Incomplete
> is now `3` and is evaluated after the findings count. A CI job that tested for `2` to detect an
> incomplete run should test for `3`, or read `coverage.execution_complete`, which is unchanged.

**Without a gate.** If you pass neither `--fail-on` nor `--require-complete`, an incomplete run
still exits `0`. It does not advance the `latest` pointer, and `coverage.json` records the gap.

Other commands have their own codes, listed in each section, and follow the same meanings: every
usage or configuration error (a target that is not a directory, a missing or malformed input file,
an invalid argument combination) exits `2` with the message on stderr.

> **Changed in 0.22.0:** before 0.22.0, a target that was not a directory and several `dynamic` and
> `calibrate` argument errors exited `1` — the "findings" code. They now exit `2`. A `calibrate` fit
> that measured nothing (corpus unavailable) exits `3`, not `1`.

## Environment variables

These are all the variables that the CLI, hooks, MCP server and update check read. A plain
`websec run` needs none of them.

| Variable | Read by | Meaning |
|---|---|---|
| `WEBSEC_ACTOR` | `run` | Fallback for `--actor`. Stored under `attribution.declared` and labeled self-asserted. |
| `WEBSEC_AGENT_MODEL`, `WEBSEC_AGENT_HARNESS`, `WEBSEC_AGENT_SESSION` | `run` | Optional agent labels stored under `attribution.declared.agent`. Self-asserted, never verified. |
| `WEBSEC_MCP_TOKEN` | `mcp --http` | Required bearer token. Must be non-empty visible ASCII (no spaces or control characters). Startup is refused without it. |
| `WEBSEC_UPDATE_HOME` | `update-check`, `doctor`, MCP `websec_check_updates` | Directory for the release-metadata cache (`release.json`). Must be absolute; a path with a `.local` component is refused. Default: `~/.cache/websec-validator/`. |
| `WEBSEC_ENRICH_DIR` | `intel`, `run --scan` | Threat-intelligence (EPSS/KEV) cache directory. `--cache-dir` takes precedence for `intel` commands. |
| `XDG_CACHE_HOME` | `intel`, `run --scan` | When `WEBSEC_ENRICH_DIR` is unset, the cache is `$XDG_CACHE_HOME/websec`, else `~/.cache/websec`. |
| `WEBSEC_CALIBRATION_HOME` | `run`, `gate`, `dynamic`, `feedback`, `calibrate`, MCP | Directory of the local calibration overlay (`calibration-local.json`, pending feedback candidates, `calibration-synthetic.json`). Default: `~/.cache/websec-validator/`. |
| `WEBSEC_HOOK_FAIL_ON` | git hooks | Pre-push severity threshold: `critical`, `high`, `medium` or `low`. Default `high`. Any other value makes the hook's execution incomplete. |
| `WEBSEC_HOOK_SCAN` | git hooks | Default on pre-push: a dependency scan (osv-scanner, else trivy) that blocks on vulnerable dependencies. `1` runs every static scanner (`--scan`), `deps` the dependency scan, `0` none. Default on post-commit: recon only. |
| `WEBSEC_HOOK_SCANNERS` | git hooks | Comma-separated scanners to require. Needs scanning on (`WEBSEC_HOOK_SCAN` unset on pre-push, `deps` or `1`), otherwise the hook's execution is incomplete. |
| `WEBSEC_SKIP_HOOK` | git hooks | `1` skips the git hook for one invocation. The bypass is appended to `$GIT_DIR/websec-guardrail/bypass.jsonl`. The agent hook ignores it on purpose. |
| `WEBSEC_GATE_FAIL_ON` | agent hook | Threshold for the PostToolUse gate. Default `medium`; an unrecognized value falls back to `medium`. |
| `WEBSEC_GATE_MIN_CONFIDENCE` | agent hook | Confidence floor for the PostToolUse gate. Default `low` (no filtering); an unrecognized value means no filtering. |
| `WEBSEC_MAX_SOURCE_BYTES`, `WEBSEC_MAX_DATA_BYTES`, `WEBSEC_MAX_SQL_FILES` | `run`, `gate`, MCP | Read limits, the same as `--max-source-bytes`, `--max-data-bytes` and `--max-sql-files`. An invalid value falls back to the default (since 0.24.0). |
| `CLAUDE_PROJECT_DIR` | agent hook | Used as the working directory when the hook event carries no `cwd`. |
| `GITHUB_ACTIONS` + `GITHUB_*`, `GITLAB_CI` + `CI_*` / `GITLAB_USER_LOGIN` | `run` | When a recognized runner sets them, `attribution.ci` records repository, commit, run and actor fields and a `corroborate_at` link. Read only. |

Also relevant:

- websec removes every `GIT_*` variable from the environment of its own `git` subprocesses. A
  stray `GIT_DIR` therefore cannot redirect what websec reads.
- Staged probe scripts under `probes/` read their own variables (`TARGET`, `TOKEN_A`, `TOKEN_B`,
  `COOKIE_A`, `APIKEY`, `OBJ_A`, and others). The CLI never reads them. See
  `probes/_lib.py` in a run directory.
- `WEBSEC_INPUT_*` and `WEBSEC_ACTION_PATH` are internal to [`action.yml`](../../action.yml). Set
  the action's inputs instead.

[configuration.md](configuration.md) describes the configuration that lives in files, not in
variables.

## `websec run`

The full pipeline: recon, optional scanners, findings ledger, staged probes and the agent briefing.

```text
websec run <target> [--scan] [--scanners A,B] [--sarif REPORT ...] [--out DIR]
                    [--exclude PATH ...] [--include-fixtures] [--only PATH ...] [--only-changed]
                    [--format {briefing,sarif,json}] [--fail-on {critical,high,medium,low}]
                    [--require-complete] [--require-analyzed] [--diff REF] [--baseline PATH]
                    [--graph GRAPH.json] [--sbom [FMT]] [--verify-secrets]
                    [--network | --network-dry-run] [--fail-on-network]
                    [--actor WHO] [--application-id ID] [--build-id ID]
```

**Positional:** `target`, the repository directory to analyze (required).

**Scope and inputs**

| Option | Default | Description |
|---|---|---|
| `--scan` | off | Also execute the static scanners found on `PATH` (see Network below). |
| `--scanners A,B` | all available | Comma-separated scanners to **require** and run. Needs `--scan`. A selected scanner that is not installed is recorded as unavailable and makes the run incomplete (exit 3 under `--fail-on` or `--require-complete`). Selecting `gitleaks` selects both of its passes. Keys are those shown by `websec doctor`, for example `trivy`, `gitleaks`, `semgrep`, `checkov`, `osv-scanner`, `bandit`, `gosec`, `brakeman`. |
| `--sarif REPORT` | none | Import an existing SARIF 2.1.0 report without running its analyzer. Repeatable, at most 8. Source freshness is recorded as unverified. A malformed or missing report makes the run incomplete. |
| `--exclude PATH` | none | Exclude a path from recon **and** scanners. Repeatable. Matches when the value is a substring of the repo-relative path or an `fnmatch` glob of it, so `--exclude docs` also excludes `src/docsgen/`. Quote globs: `--exclude 'docs/**'`. Trivy, Semgrep and gosec receive the patterns as their own exclude flags; since 0.22.0 Checkov receives equivalent `--skip-path` regexes anchored to the target root, so it no longer walks (or fails on parse errors in) excluded trees. Gitleaks and OSV-Scanner have no such flag; their findings in excluded paths are dropped afterwards. This is scanner **scope**; `.websec-ignore` only filters findings and never changes what scanners read. |
| `--max-source-bytes SIZE` | `512M` (`64M` before 0.29.0) | Set the run-wide source cache. When it is exhausted, the output starts with `PARTIAL SCAN` and the exact value to pass. Accepts bytes or a `K`/`M`/`G` suffix. Same as `WEBSEC_MAX_SOURCE_BYTES`. The active value is in `coverage.json` `files.read_policy` (since 0.24.0). |
| `--max-data-bytes SIZE` | `512M` | Run-wide budget for dependency lockfiles and `.sql` files, which have their own budget and a 32 MiB per-file cap. Same as `WEBSEC_MAX_DATA_BYTES` (since 0.24.0). |
| `--max-sql-files N` | `5000` | How many `**/*.sql` files the schema checks read. Above it, the run is partial (`glob_limit`). Same as `WEBSEC_MAX_SQL_FILES` (since 0.24.0). |
| `--include-fixtures` | off | Treat test, example and fixture code as product code: fixture routes count as attack surface and fixture secrets keep full severity. By default they are split out and demoted to LOW. |
| `--only PATH` | whole tree | Narrow **analysis** to these repo-relative files or directories (repeatable). A directory selects every analyzable file below it, on whole path components: `--only src` selects `src/a.py`, never `src2/a.py`. A directory entry only selects files the walker already kept, so it never reaches into a skipped or excluded tree. The tree is still walked, so stack detection, ignore policy and fixture classification are unchanged. A requested path that selects nothing is listed as missed in `FACTS.json` → `analysis_scope.missed` and as a `scope_missed` coverage gap, not reported clean; when no entry selects anything, the report banner reads **REQUESTED SCOPE NOT ANALYZED**. Directory entries are accepted since 0.22.0. Since 0.29.0 the report contains only findings that belong to the selection and counts the others in `outside_scope`; guards, routes and "nowhere in the repository" checks still read the whole tree. |
| `--only-changed` | off | Narrow analysis to the files changed versus the `--diff REF`. This is the pull-request mode for a large repository. Needs `--diff`. Exits 2 when the changes cannot be listed. No changed file means that nothing is analyzed. Adds to `--only` when you give both. See [CI for a large repository](../guides/monorepo.md#ci-for-a-large-repository). Since 0.29.0. |
| `--graph GRAPH.json` | `<target>/graphify-out/graph.json` if present | A graphify graph for blast-radius enrichment. See [configuration.md](configuration.md#graphify-graph-input) for failure behavior. |
| `--baseline PATH` | none | A prior `findings-ledger.json` or compact `websec.baseline.json`. Findings are classified new, unchanged, changed, reopened or no-longer-observed (with `--only` or `--only-changed`, a finding outside the selection is not evaluated); only new, changed and reopened findings count toward `--fail-on`. When written under a different ruleset version or digest, `run` reports the mismatch and lists new findings from added rules/classes. A malformed, missing or oversized (over 16 MiB) baseline makes the run incomplete. |
| `--diff REF` | none | Scope to what changed versus `REF` (three-dot `REF...HEAD`, committed work only). Tags findings `in-changed-file`, writes hunk ranges to `diff-scope.json`, and narrows `--fail-on` to changed files. Works with a subdirectory target: changed paths are made relative to the target, changes outside it are ignored, and `diff-scope.json` records the target's position in the repository as `repo_prefix`. If the ref cannot be resolved the run continues **unscoped** and is marked incomplete. |

**Output and gating**

| Option | Default | Description |
|---|---|---|
| `--out DIR` | `./websec-out` (current directory) | Output root. Each attempt gets a new directory under `DIR/runs/`. The implicit default must not be a symlink. |
| `--format FMT` | `briefing` | What goes to stdout: `briefing` (human progress), `sarif` (SARIF 2.1.0) or `json` (findings envelope). In `sarif` and `json` modes progress goes to stderr so stdout can be piped. `results.sarif` is always written to the run directory. |
| `--fail-on SEV` | none | Exit 1 if any finding at or above `critical`, `high`, `medium` or `low` remains. Acknowledged findings and (by default) registry-existence findings do not count. |
| `--require-complete` | off | Exit 3 when requested checks cannot complete, even without a severity threshold. |
| `--require-analyzed` | off | Exit 3 when source files are present but none could be analyzed (no analyzer for the language). An empty findings list there means "not checked". |
| `--sbom [FMT]` | off; bare flag = `cyclonedx` | Also write an SBOM via Trivy: `cyclonedx` → `sbom.cdx.json`, `spdx` → `sbom.spdx.json`. If Trivy is not on `PATH` the SBOM is skipped and recorded as an execution gap. |

**Network and third parties**

| Option | Default | Description |
|---|---|---|
| `--verify-secrets` | off | **[network]** Needs `--scan`. Runs TruffleHog with live verification, which sends each candidate credential to its provider's API to test whether it is live. |
| `--network` | off | **[network]** Check whether declared dependencies exist on `registry.npmjs.org` and `pypi.org`. Sends bare package **names** only, never versions, paths or repository identity. Names this repo publishes and scopes bound to a private registry are suppressed offline first. Unresolved names are an execution gap, never "clean". |
| `--network-dry-run` | off | Print the exact names `--network` would send, and send nothing. |
| `--fail-on-network` | off | Let registry-existence findings (`dependency-nonexistent`, `dependency-unpublished-or-removed`) count toward `--fail-on`. Off by default because registry availability would become a dependency of shipping; a 404 is an observation, not a proof, and a 200 is not evidence of safety. |

**Identity and attribution**

| Option | Default | Description |
|---|---|---|
| `--actor WHO` | `$WEBSEC_ACTOR` | Who initiated the run. Stored under `attribution.declared` and labeled as not verified. |
| `--application-id ID` | target path | Stable application identity recorded in `verification_context`, used by `repair-verify`. |
| `--build-id ID` | analyzed input digest | Reviewed build identity recorded in `verification_context`. |

**Network:** none by default. `--scan` runs third-party tools as subprocesses. websec itself sends
nothing, but those tools follow their own network behavior. websec invokes `semgrep scan --config
auto`, `osv-scanner scan` and `trivy fs` without offline flags. Check each tool's documentation for
what it fetches or transmits. Only `--verify-secrets` and `--network` make websec send data.

**Files written:** a new directory `DIR/runs/<timestamp>-<random>/` that contains `FACTS.json`,
`coverage.json`, `findings-ledger.json`, `findings.envelope.json`, `results.sarif`,
`repair-plans.json`, `attack-surface.json`, `CONSTITUTION.md`, `AGENT-BRIEFING.md`, `REPORT.md`,
`manifest.json` (with sha256 digests of the artifacts) and `probes/`; plus `findings.json` with
`--scan` or `--sarif`, `sarif-imports.json` with `--sarif`, `diff-scope.json` with `--diff`, the SBOM
with `--sbom`, and each scanner's native output. websec replaces `DIR/latest` atomically **only when
execution completed**. A partial attempt keeps its own directory and leaves `latest` on the previous
completed run. websec never overwrites anything. [outputs.md](outputs.md) describes each field.

**Exit codes:** see [Exit codes](#exit-codes). Argument conflicts (`--scanners` without `--scan`,
`--verify-secrets` without `--scan`, more than 8 `--sarif`) exit 2.

```bash
websec run ./my-app --scan --fail-on high --require-complete
websec run . --diff main --baseline prior/findings-ledger.json --fail-on medium --format sarif > results.sarif
websec run . --network-dry-run
```

## `websec init`

Create a starting `.websec-ignore` for this repository from the test, fixture, seed and vendor
directories that exist in it.

```text
websec init [target] [--dry-run] [--force] [--ledger findings-ledger.json]
```

**Positional:** `target`, the repository directory (default `.`).

| Option | Default | Description |
|---|---|---|
| `--dry-run` | off | Print the proposed `.websec-ignore` without writing it. |
| `--force` | off | Replace an existing `.websec-ignore`. Without it an existing file is never overwritten, because it may hold reviewed `fingerprint:` acknowledgements. |
| `--ledger PATH` | `<target>/websec-out/latest/findings-ledger.json`, then `./websec-out/latest/findings-ledger.json` | A prior run's findings ledger for this target, read only. Secret findings in a proposed directory become fingerprint acknowledgements instead of a glob (see below). A default-location ledger recorded for a different target is ignored; an explicit `--ledger` that is unreadable, not a ledger, or for a different target exits `2`. |
| `--claimspec PATH` | — | Removed in 0.28.0. It now exits `2` with an explanation: claimspec v1 has no `ignore` kind for finding suppressions. |

`init` prints every proposal with its file count before it writes anything. Since 0.22.0:

- Every proposed directory glob carries the comment `also suppresses FUTURE findings here,
  including real secrets; prefer fingerprint: acks`. A glob hides findings that do not exist yet.
  That includes a real credential that someone commits to that directory later.
- When a prior ledger is available and the **only** findings it records under a proposed directory
  are secrets, `init` does not apply the glob. It writes one
  `fingerprint:<fp> expires:<today+90d>  # REVIEW: test/fixture credential, confirm it is fake or rotate it (<file>:<line>)`
  line per finding and leaves the directory line commented out. A new secret in that directory still
  gates. The `REVIEW:` reason is a placeholder: confirm each value is fake, or rotate it, and
  rewrite the reason before committing. A directory that also holds non-secret findings, or whose
  findings cannot all be tied to a file in this working tree, keeps the (warned) glob.
- Without a ledger, `init` says so and suggests that you run `websec run . --scan` first. `latest`
  advances only on a completed run. After a partial run, pass that run's ledger with `--ledger`.

`init` never runs scanners. The file grammar is in [configuration.md](configuration.md#websec-ignore).

**Network:** none. **Files written:** `<target>/.websec-ignore`.
**Exit codes:** `0` written or dry run; `2` when the file exists without `--force`, cannot be
written, an explicit `--ledger` is not a readable findings ledger for this target, or `--claimspec`
is given.

```bash
websec init --dry-run
websec init ./my-app
websec init --dry-run --ledger websec-out/runs/<run-id>/findings-ledger.json
```

## `websec baseline`

Create a small, deterministic, committable baseline file from an existing `findings-ledger.json`.

```text
websec baseline write --from LEDGER.json [--out FILE]
```

### `websec baseline write`

Project a completed `findings-ledger.json` into sorted semantic fingerprints (without evidence
prose, citations or remediation text), stamped with the current tool version, ruleset digest and
known rules/classes. Either form (`findings-ledger.json` or `websec.baseline.json`) works with
`websec run --baseline`.

| Option | Default | Description |
|---|---|---|
| `--from LEDGER.json` | required | Source `findings-ledger.json` to project into compact fingerprints. |
| `--out FILE` | `websec.baseline.json` | Output file path. Refuses symlinks and writes atomically. |

**Exit codes:** `0` written; `2` when the input is missing, malformed, oversized (> 16 MiB), `--from` is the ledger of a narrowed run (`--only` or `--only-changed`), or `--out` is a symlink or unwritable.

```bash
websec baseline write --from websec-out/latest/findings-ledger.json --out websec.baseline.json
```

## `websec doctor`

Show which scanners are installed, their versions, and whether each is compatible with the
command line that websec builds.

```text
websec doctor [target]
```

**Positional:** `target`, an optional repository used to scope scanner relevance to its detected
languages.

`doctor` also prints the engine's provenance (which installation is running) and the offline
release-check advisory. A scanner marked `✗` is too old for websec's argv. A scanner marked `?` has
an unknown version.

Two more sections (since 0.22.0):

- **not applicable to this target** lists scanners that are relevant to the stack but whose own
  precondition fails for this target, so they are skipped even when installed. Today that is
  Brakeman without an `app/` directory at the target root.
- **route engine** reports OWASP Noir, which is not a scanner: `✓` with its version when
  `noir --version` works, `?` when it prints no version, `✗` when it crashes or times out (every run
  then falls back to regex route discovery), or the install hint when it is absent. A broken Noir
  does not change the exit code.

**Network:** none (the release check reads the local cache only). **Files written:** none.
**Exit codes:** `0`; `2` when an installed scanner is incompatible. A CI preflight can then stop
before it trusts a run that would silently produce nothing.

```bash
websec doctor
websec doctor ./my-app
```

## `websec update-check`

Advisory release metadata. Offline unless you pass `--online`.

```text
websec update-check [--online] [--format {text,json}]
```

| Option | Default | Description |
|---|---|---|
| `--online` | off | **[network]** Fetch `https://pypi.org/simple/websec-validator/` metadata to find the newest stable, non-yanked release. Installs nothing. Ask the human before using it. |
| `--format` | `text` | `text` or `json`. |

Without `--online`, it reads the cached result of the last online check. It labels the result
`cached` (under 24 hours old) or `stale`. The cache holds only `latest_version` and `checked_at`.
The command prints an approval rule. AI agents must follow it: ask before checking, and treat an
upgrade as a separate decision. See [mcp.md](mcp.md#update-check-approval-rule).

**Files written:** `release.json` in `$WEBSEC_UPDATE_HOME` or `~/.cache/websec-validator/`, after an
online check only. **Exit codes:** always `0`; release advice is never a gate.

```bash
websec update-check
websec update-check --online --format json
```

## `websec demo`

Run websec against a bundled sample application. You can see the output before you use the tool on
your own code.

```text
websec demo
```

No options. websec writes the sample to a temporary directory and deletes it afterwards. It does
not touch the current project. **Network:** none. **Exit codes:** `0`; `1` if the sample produced
no findings. That indicates a detector regression, not a clean result.

```bash
websec demo
```

## `websec explain`

What an attack class means, how to confirm it, and what its calibrated number is worth. Offline.

```text
websec explain [term] [--list] [--format {text,json}]
```

**Positional:** `term`, an attack class (for example `bola`) or a CWE id (for example `CWE-918`).

| Option | Default | Description |
|---|---|---|
| `--list` | off | List every attack class this build cites. |
| `--format` | `text` | `text` or `json`. |

**Exit codes:** `0`; `2` for an unknown term, or when neither `term` nor `--list` is given.

```bash
websec explain bola
websec explain CWE-918 --format json
websec explain --list
```

## `websec capabilities`

Print the offline matrix of named security profiles, their checks and limitations, plus the
per-class triage disposition policy, as JSON.

```text
websec capabilities
```

No options. Reads no target. **Exit codes:** `0`. Profile details are in
[languages.md](languages.md).

```bash
websec capabilities
```

## `websec gate`

A fast pass/fail result for the files you just changed. Use it inside an agent loop. It writes no
artifacts and never advances a baseline or the `latest` pointer.

```text
websec gate [target] [--only PATH ...] [--fail-on {critical,high,medium,low}]
                     [--min-confidence {low,medium,high}] [--exclude PATH ...]
                     [--fail-on-missed] [--format {text,json}]
```

**Positional:** `target`, the repository (default `.`).

| Option | Default | Description |
|---|---|---|
| `--only PATH` | working-tree changes | Analyze these files or directories instead of the changed set (repeatable). A finding in a file under a requested directory is in scope. |
| `--fail-on SEV` | `medium` | Block at or above this severity. The default is medium because command injection and SSRF in agent-written code are often rated MEDIUM. |
| `--min-confidence LEVEL` | `low` | Ignore findings below this calibrated confidence. `low` means no filtering. A finding with an unrecognized confidence is never filtered out. |
| `--exclude PATH` | none | Exclude a path or glob (repeatable), with the same matching as `run`. |
| `--fail-on-missed` | off | Exit 1 when a requested path was never analyzed (unsupported language, excluded or absent). Off by default in the loop; turn it on at merge time. |
| `--format` | `text` | `text` is what a harness feeds back to the model; `json` for tooling. |

**Default scope** is the working tree: tracked modifications plus untracked files with an
analyzable suffix, deletions excluded, at most 200 files (websec records more files as an execution
gap). The scope is not `base...HEAD`, which would miss uncommitted agent edits. When the target is a
subdirectory of the repository, websec makes the changed paths relative to it and ignores changes
outside it. `.websec-ignore` applies exactly as in `run`. A finding attributed to a *different*
existing repository file is reported under `outside_scope` and does not block. A finding that names
no file still blocks.

> [!NOTE]
> Outside a git repository, with no `--only`, there is no changed-file set. Since 0.22.0 `gate`
> exits `3` with `error: no VCS to derive changed files from; pass paths explicitly with --only`
> instead of reporting a pass. Pass `--only` explicitly there.

A scoped pass is a fast signal to retry. It is not a review. **Network:** none. **Files written:**
none.

**Exit codes:** `0` pass (or nothing changed); `1` blocking findings, or missed paths with
`--fail-on-missed`; `2` target is not a directory; `3` the changed-file set could not be determined
(not a git repository, or `git` failed) or analysis was incomplete and nothing blocked.

```bash
websec gate
websec gate --only src/api/users.py --format json
websec gate --fail-on high --fail-on-missed
```

## `websec hooks`

Install, remove or inspect the git guardrail hooks or the agent-loop hook.

```text
websec hooks {install,uninstall,status} [--pre-push] [--agent] [--path DIR]
```

**Positional:** `action`, one of `install`, `uninstall`, `status`.

| Option | Default | Description |
|---|---|---|
| `--pre-push` | off | Install a blocking pre-push gate instead of the advisory post-commit hook. |
| `--agent` | off | Act on the agent-loop hook instead of a git hook: a `PostToolUse` entry (matcher `Write\|Edit\|MultiEdit`, command `websec-agent-hook`, 30 s timeout) in `.claude/settings.json`. `--pre-push` is ignored with `--agent`. |
| `--path DIR` | current directory | Repository directory. |

**Git hooks.** websec finds the hook directory with `git rev-parse --git-path hooks`. Worktrees,
`core.hooksPath` and Husky's durable `.husky/<hook>` script therefore work. websec keeps existing
shell hooks and inserts a marked section. It refuses non-shell hooks. The hook launches the
installed package with an isolated interpreter. Both hooks run with `--require-complete`. The
pre-push hook adds `--fail-on` (`WEBSEC_HOOK_FAIL_ON`, default `high`) and a baseline that the
previous successful gate accepted under the same policy. Advisory runs and failed gates never
advance that accepted baseline. Artifacts live in `$GIT_DIR/websec-guardrail/` (websec keeps the
five most recent runs). The hooks inspect the working tree, not the pushed objects. See the
git-hook variables in [Environment variables](#environment-variables).

**Agent hook.** It runs the same evaluation as `websec gate` in-process on each file that the agent
writes with an analyzable suffix. It blocks the loop (hook exit 2, finding text on stderr) on a
finding at or above `WEBSEC_GATE_FAIL_ON` (default `medium`). If the gate cannot run, the hook
**fails open, loudly**: it exits 0 with a stderr warning that the edit was not checked. It does not
honor `WEBSEC_SKIP_HOOK`, because the agent can set environment variables. Installing is an
idempotent JSON merge that leaves your other hooks alone. websec refuses an unparseable
`settings.json` and does not overwrite it.

> [!WARNING]
> Both kinds of hook help developers. They are not a control. You can skip them with
> `git push --no-verify`, an uninstalled hook, or an edited settings file, and websec cannot
> observe those bypasses. For enforcement, run `websec run --fail-on ...` as a required CI status
> check.

**Exit codes:** `0`; `2` when there is no git repository, the existing hook is not a shell script,
or `settings.json` is invalid. `status --agent` prints JSON.

```bash
websec hooks install
websec hooks install --pre-push
websec hooks install --agent
websec hooks status --agent
```

## `websec install`

Teach an AI coding agent to use websec. The command writes a marked instruction block or a
dedicated skill file where that host reads its standing instructions.

```text
websec install {claude,cursor,codex,gemini,aider,generic,status} [--user] [--project-dir DIR] [--uninstall]
```

**Positional:** `host`, an agent host or `status` (list what is installed).

| Option | Default | Description |
|---|---|---|
| `--user` | off | Install into your home directory (all repositories) instead of the project. |
| `--project-dir DIR` | current directory | Project directory to install into. |
| `--uninstall` | off | Remove the websec block or skill instead. |

| Host | Style | Project path | `--user` path (under `~`) |
|---|---|---|---|
| `claude` | skill file | `.claude/skills/security-pass/SKILL.md` | `.claude/skills/security-pass/SKILL.md` |
| `cursor` | skill file | `.cursor/rules/websec-validator.mdc` | `.cursor/rules/websec-validator.mdc` |
| `codex` | marked block | `AGENTS.md` | `.codex/AGENTS.md` |
| `gemini` | marked block | `GEMINI.md` | `.gemini/GEMINI.md` |
| `aider` | marked block | `CONVENTIONS.md` | `.config/aider/CONVENTIONS.md` |
| `generic` | marked block | `AGENTS.md` | `AGENTS.md` |

websec owns a skill file and deletes it on uninstall. A block is the region between
`<!-- websec-validator:start -->` and `<!-- websec-validator:end -->` in a file you also edit. websec
replaces or removes only that region. It refuses a file with duplicated or broken markers and does
not guess. Destinations must resolve inside the project or home directory. **Exit codes:** `0`;
`2` on an invalid host, an unsafe destination, or ambiguous markers.

```bash
websec install claude
websec install codex --user
websec install status
```

## `websec emit-context`

Print recon as a Claude Code `SessionStart` `additionalContext` JSON envelope. An agent session then
starts with the attack-surface map already in context. This command runs recon only, with no
scanners.

```text
websec emit-context <target> [--markdown]
```

**Positional:** `target`, the repository directory (required).

| Option | Default | Description |
|---|---|---|
| `--markdown` | off | Print the raw `## SECURITY CONTEXT` block instead of the JSON envelope, for other harnesses. |

Since 0.22.0, the block states its own uncertainty inline, on the `Attack surface` line. It adds no
lines:

- The route count is marked as a floor, for example `1 route(s) [⚠ route discovery likely
  INCOMPLETE (~13 handler-ish functions; hand-rolled/dynamic router) — count is a floor]`, when
  `routes.coverage_warning` is set (the surface-coverage warning, or unresolved Django URL
  candidates), when an installed OWASP Noir failed, or when routes came from the regex fallback.
- The auth scheme reads `<scheme> (LOW-CONFIDENCE guess, unverified: <basis>)` when
  `FACTS.json` → `auth.scheme_confidence` is `low`, and `<scheme> (inferred, unverified — route
  discovery incomplete)` when `routes.coverage_warning` is set. A failed Noir or a regex-fallback
  engine on its own caveats the count, not the scheme. Evidence with no caveat is stated plainly.

**Network:** none. **Files written:** none. **Exit codes:** `0`. [ai-agents.md](../guides/ai-agents.md)
shows how to wire it into a session hook.

```bash
websec emit-context .
websec emit-context ./my-app --markdown
```

## `websec mcp`

Serve websec's recon as typed Model Context Protocol tools over stdio (default) or authenticated
loopback HTTP.

```text
websec mcp [--http] [--host HOST] [--port PORT] [--allow-root PATH ...]
```

| Option | Default | Description |
|---|---|---|
| `--http` | off (stdio) | Serve JSON-RPC over HTTP POST on a loopback address. Requires `WEBSEC_MCP_TOKEN`. |
| `--host HOST` | `127.0.0.1` | Bind address. Must be a loopback IP or `localhost`; anything else is refused. |
| `--port PORT` | `8733` | HTTP port. |
| `--allow-root PATH` | none | A directory the HTTP tools may scan (repeatable). **At least one is required with `--http`**; the server refuses to start without it. |

[mcp.md](mcp.md) describes the tools, limits, and client registration. **Network:** the server
listens on loopback only. The `websec_check_updates` tool contacts PyPI only when called with
`online: true`.

**Exit codes:** stdio returns `0` when stdin closes; `--http` exits `2` on a refused startup
(missing token, non-loopback host, missing or invalid root, port in use).

```bash
websec mcp
websec mcp --http --allow-root /absolute/path/to/project
```

## `websec attest`

Show an existing run as an audit-evidence table, with gaps first. It computes nothing and renders
no verdict, score or badge.

```text
websec attest [--run DIR] [--out DIR] [--repo DIR] [--format {text,json,in-toto}]
```

| Option | Default | Description |
|---|---|---|
| `--run DIR` | see below | The run directory to project. |
| `--out DIR` | `./websec-out` | Output root to search when `--run` is not given. |
| `--repo DIR` | `.` | Repository whose `$GIT_DIR/websec-guardrail/bypass.jsonl` supplies honored `WEBSEC_SKIP_HOOK` bypass records. |
| `--format` | `text` | `text`, `json`, or `in-toto` (an **unsigned** in-toto Statement for you to sign with your own key; a websec-signed one would attest only that websec ran). |

Without `--run`, `attest` projects `<out>/latest` — the newest **completed** run. It never picks a
partial attempt silently. If attempts exist under `<out>/runs/` but none was published as `latest`,
it exits `3` and asks for `--run`.

The bypass record cannot see `--no-verify`, an uninstalled hook or a deleted hook. An empty list is
not evidence that no bypass occurred. **Network:** none. **Exit codes:** `0` whenever a run is
found (it reports, it does not judge); `3` when only unpublished (incomplete) attempts exist;
`2` when no run directory or no `findings-ledger.json` is found.

```bash
websec attest --run websec-out/latest
websec attest --run websec-out/latest --format in-toto > statement.json
```

## `websec feedback`

Record, offline, that a detector is wrong. By default it records metadata only. It sends nothing.

```text
websec feedback --verdict {false-positive,severity-wrong,false-negative} --reason TEXT
                [--fingerprint FP] [--expected-severity {INFO,LOW,MEDIUM,HIGH,CRITICAL}]
                [--attack-class CLASS] [--file-extension EXT] [--ledger PATH]
                [--include-snippet [--yes]] [--out DIR] [--format {text,json}]
```

| Option | Default | Description |
|---|---|---|
| `--verdict` | required | `false-positive` (not a real issue), `severity-wrong` (real but misrated) or `false-negative` (a missed issue). |
| `--reason TEXT` | required | Why the detector is wrong, at most 1000 characters. |
| `--fingerprint FP` | none | The finding's fingerprint from the ledger. Required for `false-positive` and `severity-wrong`; rejected for `false-negative`. |
| `--expected-severity SEV` | none | Required with `severity-wrong`. |
| `--attack-class CLASS` | none | What was missed. Required with `false-negative`. |
| `--file-extension EXT` | none | Optional language hint for a false negative. Accepts `.ex`, `ex` or a file name such as `controller.ex`; only the extension is kept. A value with no derivable extension is refused (exit `2`). |
| `--ledger PATH` | `<out>/latest/findings-ledger.json` | The ledger to look the fingerprint up in. |
| `--include-snippet` | off | Also include title, route, file and evidence. Shows the record and asks before writing; fails closed when stdin is not a terminal. |
| `--yes` | off | Skip the `--include-snippet` prompt (for scripts). |
| `--out DIR` | `websec-out` | Output directory for `feedback.jsonl`. |
| `--format` | `text` | `text` or `json`. |

A `false-positive` verdict also queues a pending calibration candidate. It changes no probability
until a human runs `websec calibrate --accept`. Feedback never suppresses a finding. To suppress one,
use a `fingerprint:` line in `.websec-ignore`. The command prints a prefilled issue link. Opening
the link is your choice. **Files written:** `<out>/feedback.jsonl`, and the candidate in the local
calibration overlay. **Exit codes:** `0`; `2` on invalid input, missing ledger or a declined prompt.

```bash
websec feedback --fingerprint b9c7f23e49bdab85 --verdict false-positive --reason "behind an nginx auth_request"
websec feedback --verdict false-negative --attack-class ssrf --file-extension .py --reason "requests.get(url) from a query param"
```

## `websec repair-verify`

Validate repair evidence that the operator supplies, offline. It never executes tests or any
command from the artifacts.

```text
websec repair-verify --plan PLAN --record RECORD --rerun LEDGER --evidence-root DIR
                     [--plan-id ID] [--out RESULT.json]
```

| Option | Default | Description |
|---|---|---|
| `--plan` | required | A repair plan JSON, or a run's `repair-plans.json`. |
| `--plan-id ID` | none | Which plan to use when the file contains more than one. |
| `--record` | required | The operator-supplied verification record JSON. |
| `--rerun` | required | The findings ledger from the fixed build. |
| `--evidence-root` | required | Directory containing the test reports the record references. |
| `--out RESULT.json` | none | Also persist the result. Refuses to overwrite an existing file. |

The result always carries `tests_executed_by_websec: false`. The
[evidence examples](../security-review/examples/README.md) list the field requirements. **Exit codes:** `0` accepted; `2`
rejected, invalid input, or `--out` already exists.

```bash
websec repair-verify --plan websec-out/latest/repair-plans.json --plan-id <plan-id> --record record.json --rerun fixed/findings-ledger.json --evidence-root ./evidence --out verification.json
```

## `websec intel`

Refresh the public threat feeds (EPSS and CISA KEV) when you ask, and reassess known CVEs offline.

```text
websec intel {refresh,status,reassess} [--cache-dir DIR] [--out FILE]
```

Shared options for all three actions:

| Option | Default | Description |
|---|---|---|
| `--cache-dir DIR` | `$WEBSEC_ENRICH_DIR`, else `$XDG_CACHE_HOME/websec`, else `~/.cache/websec` | Local snapshot directory. |
| `--out FILE` | stdout only | Also write the JSON result to a new file. Existing files are refused. |

### `websec intel refresh`

**[network]** Download the EPSS scores and the CISA KEV catalog, validate them, and publish a new
local snapshot atomically. websec rejects a feed that is older than the current snapshot. A failed
refresh keeps the last valid snapshot. websec fetches only the public feeds and uploads no project
data.
**Exit codes:** `0` on success, `2` otherwise.

```bash
websec intel refresh
```

### `websec intel status`

Report the local snapshot's availability, feed dates, age and freshness (`fresh` within 7 days,
then `stale`) without any network access. **Exit codes:** `0`.

```bash
websec intel status --out intel-status.json
```

### `websec intel reassess`

Re-evaluate the known CVEs in an existing ledger against the local snapshot, offline. The input
ledger is never overwritten.

| Option | Default | Description |
|---|---|---|
| `--ledger` | required | The `findings-ledger.json` to reassess. |

Finding identities and source evidence stay the same. An acknowledged CVE that becomes
known-exploited or crosses EPSS 0.5 reopens for review. If the detector changed since the ledger was
written, websec reports `detector-changed-rescan-required`. This does **not** discover new CVEs.
For that, you need a fresh `run --scan`. **Exit codes:** `0` when the snapshot is fresh and no finding was
blocked; `2` when intelligence is stale or unavailable, a finding's provenance blocks the update, or
the input is invalid.

```bash
websec intel reassess --ledger websec-out/latest/findings-ledger.json --out reassessment.json
```

## `websec research`

Evaluate data-only detector proposals against an allowlist of shipped detectors, offline. websec
turns source snippets into disposable text fixtures and never executes them.

```text
websec research {example,catalog,evaluate} [--out FILE]
```

All three actions accept `--out FILE`, which writes the JSON result to a new file and refuses
existing files.

### `websec research example`

Print a current, detector-bound synthetic proposal to start from. **Exit codes:** `0`.

```bash
websec research example --out proposal.json
```

### `websec research catalog`

List the shipped regression suites without evaluating them. **Exit codes:** `0`.

```bash
websec research catalog
```

### `websec research evaluate`

| Option | Default | Description |
|---|---|---|
| `--proposal FILE` | one of `--proposal` / `--suite` is required | A proposal object, or a bundle containing `proposal` and `cases`. |
| `--suite NAME` | | Evaluate every proposal in a shipped suite. Current choice: `control-scope`. |
| `--cases FILE` | none | Separate synthetic cases when the proposal is not bundled. Not allowed with `--suite`. |

A pass means the proposal is **eligible for human review**. It does not mean automatic promotion.
The authored holdout is regression evidence, not an independent benchmark. **Exit codes:** `0` when promotion-eligible,
`2` otherwise or on invalid input.

```bash
websec research evaluate --suite control-scope --out suite-evaluation.json
websec research evaluate --proposal proposal.json --out evaluation.json
```

## `websec dynamic`

Run live probes against a **running test instance you own**. Never point it at production.

```text
websec dynamic --unauth --target URL [--probe-writes] [--facts FACTS.json] [--out DIR]
websec dynamic --config CONFIG.json [--facts FACTS.json] [--out DIR]
```

| Option | Default | Description |
|---|---|---|
| `--unauth` | off | **[network]** Unauthenticated mode, needs `--target`. GETs each data-read endpoint with no credentials, then presents a deliberately invalid JWT to routes that were gated without auth (forged-token probe). Side-effecting paths and paths with unfilled `{params}` are skipped; redirects are never followed. |
| `--target URL` | none | Base URL of the test instance, for `--unauth`. |
| `--probe-writes` | off | **[network]** With `--unauth`: also send `POST`/`PUT`/`PATCH`/`DELETE` with an empty JSON body and dummy ids, both unauthenticated and with the forged token, to check write-verb auth enforcement. Refused unless `--target` is `localhost`, `127.0.0.1`, `::1` or `0.0.0.0`. Empty bodies reduce impact but cannot guarantee a handler will not mutate. |
| `--config CONFIG.json` | none | **[network]** Authenticated cross-tenant BOLA: log in two roles (one `POST` to the login path each), then test with `GET` requests only whether each role can read the other tenant's data. The target is not restricted to localhost. See [configuration.md](configuration.md#dynamic-configjson). |
| `--facts FACTS.json` | `<out>/latest/FACTS.json` | Recon from a prior `websec run`. |
| `--out DIR` | `./websec-out` | Output root. |

If you give both `--unauth` and `--config`, `--unauth` runs. Status codes are observations, not
proof. websec labels candidate results `inconclusive` unless the configured controls confirm them.
If nothing enforced auth in a run, websec flags the test instance as a suspected fail-open
environment.

**Files written:** a new run directory with `dynamic-unauth-findings.json` or
`dynamic-findings.json`, plus `findings-ledger.json`, `CONSTITUTION.md`, `REPORT.md`, `FACTS.json`
and `coverage.json`. Confirmed results are folded into the local calibration overlay.

**Exit codes:** `0` when the checks completed and found no CRITICAL with dynamic evidence; `1` when
a finding with dynamic evidence (a verified cross-tenant leak) is CRITICAL — checked first, so a
leak plus inconclusive checks still exits `1`, with a stderr note and
`gate.failure_kind = findings+incomplete`; `3` when checks are incomplete and nothing was confirmed;
`2` for argument errors (missing or malformed `FACTS.json` or config, a config without `target` or
`roles`, `--unauth` without `--target`,
`--probe-writes` against a non-localhost target — no run directory is reserved) or when the output
run cannot be reserved. Static findings carried from `FACTS.json` are in the ledger but do not set
the exit code; `run` already gated them (`gate.static_findings_not_gated` counts them).

```bash
websec dynamic --unauth --target http://127.0.0.1:3000
websec dynamic --unauth --target http://localhost:3000 --probe-writes
websec dynamic --config dynamic-config.json
```

## Development commands

`recon`, `proof` and `calibrate` are for work on websec itself or for narrow uses. `websec --help`
does not list them, but they work when you invoke them by name.

## `websec recon`

Recon only: write `FACTS.json`, with no ledger, briefing or probes. This is a subset of `run`.

```text
websec recon <target> [--out DIR]
```

| Option | Default | Description |
|---|---|---|
| `--out DIR` | `./websec-out` | Directory for `FACTS.json`. Unlike `run`, the file is written directly into `DIR`, not into a new run directory. |

**Exit codes:** `0`; `2` if the output cannot be written.

```bash
websec recon ./my-app --out recon-out
```

## `websec proof`

**[network]** Clone the vulnerable-app corpus and score whether recon surfaces each app's
documented attack surface. This is an indirect measure. It is not vulnerability precision or
agent-lift evidence.

```text
websec proof [--corpus FILE] [--workdir DIR]
```

| Option | Default | Description |
|---|---|---|
| `--corpus FILE` | bundled `corpus.json` | Corpus definition. |
| `--workdir DIR` | `~/.cache/websec-corpus` | Where corpus applications are cloned. |

**Exit codes:** `0` all evaluated checks passed; `1` some failed; `2` an application was
incomplete or unavailable, a check was unknown, or nothing was evaluated.

```bash
websec proof
```

## `websec calibrate`

Fit, inspect and export the confidence calibration. The calibration gives each finding its `P(real)`.

```text
websec calibrate [--corpus FILE] [--workdir DIR] [--out FILE]
websec calibrate --review | --accept ID --reason TEXT | --reject ID   [--format {text,json}]
websec calibrate --ingest FILE
websec calibrate --ingest-dast REPORT.json --ledger findings-ledger.json
websec calibrate --synthetic [--pairs PAIRS.json] [--format {text,json}]
websec calibrate --claimspec PATH
```

| Option | Default | Description |
|---|---|---|
| `--corpus FILE` | bundled | Corpus JSON with `truth` blocks, for a fit. |
| `--workdir DIR` | `~/.cache/websec-corpus` | Where corpus applications are cloned. **[network]** on first run. |
| `--out FILE` | the bundled `calibration.json` next to the package | Where a fit writes its table. |
| `--ingest FILE` | none | Fold a hand-labeled findings JSON (`attack_class`, `confidence`, `is_real`) into the local overlay. Only evidence-backed rows (`evidence_verified`, `sample_id`, `provenance`) become measured samples. |
| `--ingest-dast REPORT.json` | none | Match a **ZAP JSON** report (numeric `pluginid` at an exact context) against a ledger's DAST-predictable findings; alerts confirm, only explicit `checks[]` rows refute, and scanner silence leaves findings unjudged. Nuclei reports are not parsed. Needs `--ledger`. Malformed JSON exits `2`. |
| `--ledger FILE` | none | The ledger `--ingest-dast` matches against. |
| `--synthetic` | off | Score the authored paired fixtures into a separate `calibration-synthetic.json`. Never merged into `P(real)`. |
| `--pairs PAIRS.json` | bundled `pairs.json` | Pair manifest for `--synthetic`. |
| `--review` | off | List pending candidates queued by `websec feedback --verdict false-positive`. |
| `--accept ID` | none | Promote one candidate into a measured `is_real=False` sample. Requires `--reason`; refuses a candidate reported against a different detector build. Permanent for every project on this machine. |
| `--reject ID` | none | Discard one pending candidate. |
| `--reason TEXT` | none | Why the finding is wrong. Required with `--accept`. |
| `--claimspec PATH` | none | Export the calibration the runtime uses (shipped table plus local overlay) as a claimspec v1 `calibration` document. `-` writes to stdout. |
| `--format` | `text` | Output format for `--review`, `--accept`, `--reject` and `--synthetic`. |

Only one mode runs per invocation. websec checks the modes in this order: review/accept/reject,
`--synthetic`, `--claimspec`, `--ingest-dast`, `--ingest`, then a corpus fit. The overlay lives in
`$WEBSEC_CALIBRATION_HOME`. **Exit codes:** `0`; `2` for usage errors (a missing or malformed
`--ingest`, `--ingest-dast` or `--ledger` file, `--ingest-dast` without `--ledger`, an unwritable
overlay) and when nothing could be matched, exported or reviewed; `3` when a corpus fit produced
no labeled findings (usually an uncloned corpus), because nothing was measured.

```bash
websec calibrate --review
websec calibrate --accept <candidate-id> --reason "route is behind an auth proxy"
websec calibrate --claimspec -
```

## See also

- [configuration.md](configuration.md): `.websec-ignore`, `dynamic-config.json`, caches and tokens
- [mcp.md](mcp.md): the MCP server, its tools and client registration
- [outputs.md](outputs.md): every artifact a run writes
- [triage-and-suppression.md](../guides/triage-and-suppression.md)
- [github-actions.md](../guides/ci/github-actions.md) and [other-ci.md](../guides/ci/other-ci.md)
- [pre-commit-and-git-hooks.md](../guides/ci/pre-commit-and-git-hooks.md)
- [troubleshooting.md](../troubleshooting.md)
