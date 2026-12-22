# Upgrade

This page explains how to move to a newer `websec-validator`, how its version numbers work, and which
releases changed a contract that you may depend on. It is for anyone who maintains a CI job, a git hook or
an agent integration that uses websec. At the end, you have upgraded the CLI, refreshed what it
installed into your repositories, and checked the migration notes that apply to you.

The per-release record is [CHANGELOG.md](../CHANGELOG.md). A release that asks you to do something
has a `Migration:` line (or section). The table in
[Migration guides and notable changes](#migration-guides-and-notable-changes) lists the releases
that changed behavior you may depend on.

## Check whether a newer release exists

websec never checks for updates on its own and never installs anything. Two commands exist.

```bash
websec update-check            # offline: reads only cached release metadata
websec update-check --online   # asks PyPI for release metadata; downloads and installs nothing
```

`--online` contacts `pypi.org`, so agents that follow websec's instructions ask you before they run it
(the MCP equivalent is `websec_check_updates` with `online: true`). If you decline, or the check fails, the
review continues and its findings do not change. The result is cached per user in
`~/.cache/websec-validator/release.json` (override with an absolute path in `WEBSEC_UPDATE_HOME`).
`websec doctor` prints the same advisory line from the cache.

## Upgrade the CLI

1. Upgrade with the tool that you used to install it:

   ```bash
   pipx upgrade websec-validator                 # pipx
   uv tool upgrade websec-validator              # uv
   python -m pip install -U websec-validator     # pip, inside the venv
   ```

   For a Git or editable install, reinstall. Then the package metadata (and so
   `websec --version`) matches the code:

   ```bash
   pipx install --force git+https://github.com/raccioly/websec-validator   # Git URL install
   git pull && pipx install --force --editable .                         # editable clone
   ```

   For Docker, pull the new source and rebuild the image (`docker build -t websec-validator .`, or
   with `--target core`).

2. Verify which engine now runs:

   ```bash
   websec --version
   websec doctor
   ```

   `doctor` shows where the engine came from. You can expect it to say that a package index supplied the engine. If it does not, see
   [Troubleshooting](troubleshooting.md#websec---version-or-doctor-shows-an-old-or-unexpected-engine).

3. Read the changelog entries between your old and new version. Also read any migration guide listed
   [below](#migration-guides-and-notable-changes).

4. Refresh what websec wrote into your repositories. A package upgrade does not change those files:

   ```bash
   websec install status                 # which agent instructions are installed
   websec install <host>                 # re-run per host to refresh the managed instructions
   websec hooks status                   # which git hooks are installed
   websec hooks install                  # re-run with the same flags (e.g. --pre-push) if release notes ask
   ```

   Re-run `websec install <host>` only after you verify the engine (step 2). The command refreshes known generated skills and
   complete managed blocks in place. It refuses foreign files and ambiguous markers, and writes nothing for them.

5. Before you accept a new baseline, review new, changed and reopened findings and any coverage gaps.
   Keep earlier run directories and accepted baselines as history. A finding that disappears after
   an upgrade is "no longer observed". That is not proof of a fix.

### Pinning and rolling back

Pin an exact release with a normal version specifier, for example in CI:

```bash
pipx install --force "websec-validator==<version>"
```

For the GitHub Action, pin a reviewed commit (`uses: raccioly/websec-validator@<reviewed-commit-sha>`),
not a branch. See the [GitHub Actions guide](guides/ci/github-actions.md).

## Two delivery paths: CLI and Claude Code plugin

The CLI and the Claude Code plugin have separate delivery paths:

| Component | Delivered by | Updated by |
|---|---|---|
| CLI engine (`websec`, `websec-agent-hook`, `websec-mcp`) | PyPI releases (semver) | Your package manager, as above |
| Claude Code plugin (skill and hook definition) | Reviewed Git content from this repository | An explicit marketplace refresh in Claude Code's `/plugin` |

The plugin manifests deliberately carry no version field of their own. Neither component
upgrades the other. When an agent's instructions look stale, check both. Check the engine with
`websec --version` and `websec doctor`, and check the plugin through `/plugin`. The `security-pass` skill
checks the engine's version and provenance. It reports a missing or stale engine and does not
install one.

## How versions work

- The version is declared once, in [`pyproject.toml`](../pyproject.toml). `websec --version` reads
  it from the installed package metadata.
- The project is in the **0.x** series. A **minor** bump (0.20 to 0.21) means new features or an
  incompatible contract change. A **patch** bump (0.21.0 to 0.21.1) is for fixes and performance.
- Patch releases can still change behavior that you can observe. For example, 0.15.2 made two commands that
  had wrongly exited `0` exit `2`. Always read the `Migration:` line when there is one.
- Machine-readable artifacts carry their own version. `FACTS.json`, `findings-ledger.json` and
  `findings.envelope.json` use `schema_version: "2.0"` (since 0.14.0). SARIF output is 2.1.0. Check
  `schema_version` explicitly in anything that parses these files. JSON Schemas ship in the package
  under [`src/websec_validator/schemas/`](../src/websec_validator/schemas/).
- Only the latest release receives security fixes (see [SECURITY.md](../SECURITY.md)).

## The 0.17.0 exit-code change

0.17.0 split the exit codes so that CI can tell a vulnerability from a broken toolchain. This change
is the most likely to break an older CI script.

| Code | Meaning since 0.17.0 | Before 0.17.0 |
|---|---|---|
| `0` | The gate ran and nothing met the threshold (or no gate was requested). This does not prove protection. | Same |
| `1` | Findings at or above `--fail-on`. | Same |
| `2` | Usage or configuration error, or `websec doctor` found an incompatible scanner. Nothing was scanned. | Also meant *requested checks did not complete* |
| `3` | Requested checks did not complete (`--require-complete`, or `--fail-on` with an execution gap), or `--require-analyzed` found nothing analyzable. The result is **not** a pass. | Did not exist |

What to change:

- A CI step that tested for `2` to detect an incomplete run must test for `3` now. It can also read
  `coverage.execution_complete` from the artifacts, which did not change.
- A run that fails the gate and is also incomplete exits `1`. It prints both facts and records
  `gate.failure_kind` as `findings+incomplete` in the ledger. The finding count is then a floor.

This handler keeps the four outcomes distinct:

```bash
set +e
websec run . --fail-on high --require-complete
status=$?
set -e
case "$status" in
  0) echo "gate passed (requested checks ran; not proof of protection)" ;;
  1) echo "findings at or above the threshold"; exit 1 ;;
  2) echo "usage or configuration error; nothing was scanned"; exit 2 ;;
  3) echo "requested checks did not complete; read coverage.json gaps"; exit 3 ;;
  *) echo "unexpected exit $status"; exit "$status" ;;
esac
```

> [!NOTE]
> Before 0.22.0, some early argument errors (a target that is not a directory, several `dynamic`
> and `calibrate` errors) exited `1`, the same code as findings. From 0.22.0, every usage error exits
> `2`. See the [0.22.0 migration notes](MIGRATING-0.22.0.md).

## Migration guides and notable changes

| Release | What changed | Read |
|---|---|---|
| 0.14.0 | Schema 2.0 for facts, ledger and envelope; one immutable directory per run under `websec-out/runs/` with a `latest` pointer; fingerprint V2 with V1 aliases; ignore files discovered from the target, not the working directory; GitHub Action and integration contracts. | [MIGRATING-0.14.0.md](MIGRATING-0.14.0.md) |
| 0.15.2 | An unknown subcommand that is not an existing path now exits `2` with a suggestion instead of being scanned as a path. | [CHANGELOG](../CHANGELOG.md) |
| 0.17.0 | **Breaking:** exit codes split (`2` = usage error, `3` = incomplete). `websec init` and `websec doctor` version checks added. | [Above](#the-0170-exit-code-change), [CHANGELOG](../CHANGELOG.md) |
| 0.17.1 | No behavior change. Corrected `--help` text that still described the old exit codes. | [CHANGELOG](../CHANGELOG.md) |
| 0.18.0 | Opt-in `--require-analyzed` (exit `3` when no source could be analyzed). `run` no longer version-probes scanners unless `--scan` is given. Measured `P(real)` from a relabeled corpus. | [CHANGELOG](../CHANGELOG.md) |
| 0.19.1 | Husky users: re-run `websec hooks install` (and `--pre-push`) to move the guardrail into the durable `.husky/<hook>` script. | [CHANGELOG](../CHANGELOG.md) |
| 0.21.0 | Changed findings from bounded source analysis; budget overruns now persist as incomplete execution. Consent and exit contracts unchanged. | [MIGRATING-0.21.0.md](MIGRATING-0.21.0.md) |
| 0.22.0 | Exit codes follow the contract everywhere (usage errors `2`; `dynamic` gates only dynamic evidence; `attest` never picks a partial run). Subdirectory `--diff`/`gate` now gate what changed. websec now scans `security/`. `.websec-ignore` path patterns match on path components, with warnings for lines that relied on substring matching. | [MIGRATING-0.22.0.md](MIGRATING-0.22.0.md) |
| 0.23.0 | The pre-push hook now scans dependencies by default: a known-vulnerable dependency at or above `WEBSEC_HOOK_FAIL_ON` (default `high`) blocks the push. `WEBSEC_HOOK_SCAN=0` turns it off. Hard-coded credential rules report at least HIGH. | [CHANGELOG](../CHANGELOG.md) |
| 0.24.0 | Lockfiles and `.sql` files get their own read budget, so large repositories complete more often. Java SQL concatenation of a request parameter is HIGH. Angular, Vue and Svelte code gets no server-only rules. | [CHANGELOG](../CHANGELOG.md) |
| 0.25.0 | Mule, DataWeave, Salesforce and Visualforce files are classified by suffix, path or content. AMPscript/SSJS in `.html` counts as a language with no analyzer, so `--require-analyzed` fails when it is the only source. | [CHANGELOG](../CHANGELOG.md) |
| 0.26.0 | New detection classes (gateway path trust, tenant header trust, fail-open auth and others) can add findings to an existing gate. | [CHANGELOG](../CHANGELOG.md) |
| 0.27.0 | `websec baseline write` creates a compact, committable `websec.baseline.json`; `--baseline` accepts it or a full ledger. The GitHub Action gains `diff`, `sbom` and `sarif-import` inputs and a step summary. | [CHANGELOG](../CHANGELOG.md) |
| 0.27.1 | Fixes only. Semgrep 1.186+ runs with `--config auto` again. | [CHANGELOG](../CHANGELOG.md) |
| 0.28.0 | **Breaking:** `websec init --claimspec` (the claimspec `ignore` export) is removed and exits `2`. claimspec v1 no longer has an `ignore` kind for finding suppressions, so every exported file was invalid. Keep acknowledgements in `.websec-ignore`. `websec calibrate --claimspec` is unchanged. | [CHANGELOG](../CHANGELOG.md) |
| 0.29.0 | A full scan reads up to 512 MiB of source (64 MiB before), so a repository that had an incomplete scan can show more findings. `--only` reports only the selected files, and `--only-changed` is new. Undecided Spring routes are one finding for each service. Write the baseline again after the update. | [CHANGELOG](../CHANGELOG.md) |

> [!NOTE]
> The "Interpret exit codes" section of [MIGRATING-0.14.0.md](MIGRATING-0.14.0.md) describes the
> pre-0.17.0 meaning of exit `2`. For current behavior, use the table above.

## See also

- [CHANGELOG.md](../CHANGELOG.md): every release, with its migration line.
- [Installation](installation.md): install channels, verification and uninstalling.
- [Troubleshooting](troubleshooting.md): stale engines, exit codes and incomplete runs.
- [CLI reference](reference/cli.md) and [outputs reference](reference/outputs.md).
