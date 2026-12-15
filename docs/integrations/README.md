# Opt-in security review integrations

These examples reuse the existing CLI, [native hooks](../../src/websec_validator/hooks.py),
[composite Action](../../action.yml), and [agent skill](../../skills/security-pass/SKILL.md).
Adding files to this documentation directory activates nothing. Review the configuration before
you copy it into a target repository. This work installed no hooks or hosted schedule.
These contracts are introduced in 0.14.0. The historical v0.13.0 tag does not contain them.

## pre-commit framework

The root [.pre-commit-hooks.yaml](../../.pre-commit-hooks.yaml) publishes `websec-security` for a
reviewed 0.14.0-or-later commit that contains this manifest. Its Python environment installs the
**trusted engine repository**, not the application being analyzed. The hook launches isolated
Python and runs on the repository root. It fails on incomplete execution or HIGH/CRITICAL findings.
It does not automatically accept a baseline. This default hook does not run optional external
analyzers with `--scan`. Noir route discovery may run if installed. Inspect the coverage manifest for
unavailable/manual scope.

For a trusted local checkout, use the
[local config example](pre-commit-config.yaml.example). Replace the explicit absolute Python path
with a trusted venv that contains the reviewed engine. Do not point it to the application's own
package, Python environment or editable source. This `language: system` local entry performs no
package installation. If pre-commit is already available, opt in yourself:

```bash
# First copy/configure the example as .pre-commit-config.yaml and ignore websec-out/.
pre-commit validate-config
pre-commit run websec-security --all-files --hook-stage manual
# Optional activation, after reviewing the result:
pre-commit install --hook-type pre-commit --hook-type pre-push
```

`pass_filenames: false` makes this a whole-repository check. `always_run` covers changes such as
file deletions. At the pre-commit stage, pre-commit temporarily hides unstaged changes to tracked
files. The scanner can still see untracked files under its normal policy, so this is not an exact
Git-index snapshot. Manual and pre-push runs inspect the working tree, not every pushed Git object.
The framework itself manages its temporary stash. The example does not issue Git stash commands.
[pre-commit documentation](https://pre-commit.com/)

If you adopt a remote configuration, use a reviewed full commit SHA that contains this manifest
as `rev`, not a floating branch or the old version tag. Review target `.pre-commit-config.yaml`
changes before you run them. pre-commit can execute any configured hook, beyond this one. Do not
replace an existing hook dispatcher blindly. Do not install two dispatchers for the same event.

## Native hooks and agent skills

The existing `websec hooks install` provides advisory post-commit review. `--pre-push` adds a gate.
These native hooks already keep approved baseline policy separate from advisory/failed runs.
They inspect the working tree and use trusted isolated Python. Choose a single dispatcher for each
Git event. `websec install <host>` installs the reviewed agent guidance and refuses ambiguous or
foreign ownership. Neither example needs a duplicate hook runner or a new CLI command.

## Pull-request and weekly workflow

The [workflow example](security-review.yml.example) is inactive until you copy it to
`.github/workflows/`. Set the repository variable `WEBSEC_REVIEWED_SHA` to a reviewed
**40-character upstream commit SHA** that contains the hardened Action. The repository is fixed to
`raccioly/websec-validator`. Revision validation reads an environment variable. It does not
substitute the value into shell code. A well-formed SHA is only validation, not trust. The operator
must inspect that upstream revision before setting it.

The engine and review target occupy separate directories. The workflow never invokes the target's
package installer, tests, Git hooks or local Action. The job uses `pull_request`, not
`pull_request_target`, with `contents: read` and no persisted checkout credentials. The Action
builds only the selected trusted engine. The workflow reuses existing official Action SHAs. Follow
[GitHub's secure-use guidance](https://docs.github.com/en/actions/reference/security/secure-use).

The example runs core review with `scan: false`, `require-complete: true` and a HIGH findings gate.
It uploads artifacts only from the Action's **current attempt** output, including partial results.
Missing current output never falls back to `latest`. Reports can contain sensitive source evidence,
so review repository/artifact access and retention. SARIF stays in the artifact bundle. Uploading to
Code Scanning is a separate opt-in. It requires suitable `security-events: write` permissions. Do
not add privileged fork-PR execution to work around upload restrictions.

A weekly run uses the default branch. GitHub's scheduling rules can delay or disable it. It is not
a guarantee of continuous coverage. A pinned engine does not gain new detection rules without a
deliberate reviewed revision update. The default workflow does not refresh intelligence or scan a
vulnerability database. To review changing CVEs, explicitly provision reviewed scanner
executables/databases, enable `scan`, and name required `scanners` so a missing tool fails visibly.
Alternatively, use authorized `websec intel refresh` and offline reassessment of an existing CVE
ledger. Reassessment does not perform a new source analysis. Record engine, scanner and feed
provenance. [GitHub schedule behavior](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#schedule)


## Validation limits

Tests execute the documented hook argv in an isolated stdlib venv containing a trusted engine copy,
including target import-shadowing, finding-gate and incomplete-read controls. The copy prunes private
`.local` trees case-insensitively and skips every symlink before descent or payload copying.
Configuration tests check the examples' limited scalar structure and revision-validation code.
An opt-in development test now executes pre-commit 4.6.2 in an owned disposable environment:
manifest/config validation, installation, an actual rejected staged commit, a clean index commit
with unsafe unstaged content restored, manual/pre-push framework gates, no baseline acceptance,
and restoration of an owned foreign hook on uninstall. No consumer hooks are activated by this
test. An actual push to an owned local bare repository rejects unsafe working-tree input, then
accepts clean input; no public-network push occurs. Normal stdlib tests
skip this development-only dependency; the dedicated workflow runs it explicitly.

The [adoption contract workflow](../../.github/workflows/adoption-contracts.yml) also executes the
actual separate-engine Action with clean, unsafe and oversized owned target fixtures, hostile inert
install/import surfaces, and current-attempt artifact checks. All four jobs passed on 2026-10-01 in
[run 36818626389](https://github.com/raccioly/websec-validator/actions/runs/36818626389)
at head `b383d2e221722d9beb73fff75618d170b045eaca`. This is controlled fixture execution, not a
claim of a full consumer two-checkout deployment or a scheduled run. Review your selected engine
revision and configured workflow result before adoption.

The post-release convergence extension now creates an owned inert Git seed, clones a second target
checkout without inherited templates/hooks or hard links, and detaches at the captured exact head.
Hostile local hooks/fsmonitor remain in the target for metadata-intake controls. Four local methods
verify real checkout identity, three actual CLI outcomes, unchanged target trees, inert hook/import/
installer surfaces and runner metadata. All four hosted adoption jobs passed in
[run 36825412497](https://github.com/raccioly/websec-validator/actions/runs/36825412497) at
`eaac95e3f0f383d96d89a5b0ca96ba3a90d1c54b`; all five required CI checks passed at the same head.
This is controlled local-repository evidence, not an arbitrary fork or
consumer schedule deployment. That evidence was taken with the 0.21.0 analysis engine.

## Container policy and reviewed downloads

`docker build --target core -t websec-core .` builds the stdlib engine without bundled scanners;
the default `bundled` target includes optional analyzers. Both run as a nonroot user. Pass an
operator-selected UID/GID for mounted output ownership. The build context is allowlisted and
private `.local` trees are excluded case-insensitively; no target checkout is installed in an image.

The Python multi-architecture index and official Noir/Gitleaks/Trivy archive digests are fixed in
reviewed source. The installer accepts only amd64/arm64, verifies all downloaded archives before
any extraction/package installation, and refuses scanner-version overrides without digest review.
Semgrep/Checkov top-level versions are pinned; apt packages, build tools and transitive Python
dependencies are not fully locked. These controls detect substituted bytes, not upstream compromise
or complete reproducibility. See the [installer](../../scripts/install-container-scanners.sh).

`HEALTHCHECK NONE` is deliberate for the default one-shot CLI: no recurring self-scan, network
check or health assurance is implied. For an explicitly selected long-lived `websec mcp --http`
service, an operator may add an in-container loopback `GET /health` liveness check with a short
timeout. `/health` is not open: like every request it must carry the bearer token
(`Authorization: Bearer $WEBSEC_MCP_TOKEN`; `401` without it) and an allowed loopback `Host`
(`403` otherwise), so the check command needs the token. That endpoint reports transport liveness
only, not successful recon or authorization; MCP tool calls are additionally confined to the
allowed roots. HTTP remains loopback-only,
so publishing a container port does not expose its loopback listener. Do not weaken the bind or
install an automatic target scan to obtain a green health indicator.
[Docker healthcheck reference](https://docs.docker.com/reference/dockerfile/#healthcheck)

The native amd64/arm64 [image contract workflow](../../.github/workflows/container-contracts.yml)
builds core/bundled targets, records image identity, runs offline source-only fixtures and invokes
bundled scanner versions. All four native jobs passed on 2026-10-01 in
[run 36817563117](https://github.com/raccioly/websec-validator/actions/runs/36817563117),
against PR head `89ede34473b4d0122c4ff6ef4eddf8851a3649ba`. The
[evidence ledger](../security-review/backlog-reconciliation.md#executed-container-matrix)
retains the resulting image identities. These checks validate image construction, nonroot/core
execution and scanner executable versions—not every scanner's rules/database or adapter coverage.
The local Docker daemon remains unavailable; hosted native execution supplied this evidence.
