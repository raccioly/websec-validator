# Outputs

Every `websec run` writes a set of artifacts into its own run directory. This page lists each
artifact: when websec writes it, its format and schema, the fields that matter, and who uses it. The
names and conditions come from the code that writes the artifacts (`cli.py`, `scanners.py`,
`probes.py`). We checked them against real runs.

> [!WARNING]
> Artifacts can quote source evidence, file paths, routes and secret locations. Add `websec-out/` to
> the target repository's `.gitignore`. Handle uploaded artifacts with the same care as the source.

## Where artifacts land

```text
websec-out/
├── latest -> runs/20261010-102331-osixyn8w      # symlink to the last COMPLETED run
├── partial -> runs/20261010-104512-k3j9x2aa     # symlink to the last PARTIAL run (since 0.24.0)
└── runs/
    ├── 20261010-102331-osixyn8w/                # one directory per attempt
    │   ├── AGENT-BRIEFING.md
    │   ├── FACTS.json
    │   └── …
    └── 20261010-104512-k3j9x2aa/                # a partial attempt keeps its own directory
```

- **Base directory.** `./websec-out` in the *current working directory*, not in the target. Choose
  another with `--out DIR`. websec refuses an implicit `websec-out` that is a symlink. Pass `--out`
  deliberately if you need that.
- **One directory per attempt.** Each run reserves `websec-out/runs/<YYYYMMDD-HHMMSS>-<random>/`.
  websec does not overwrite anything from an earlier run.
- **The `latest` pointer.** `latest` is a relative symlink to one run directory. websec replaces it
  atomically. It does this only after a run whose execution completed (`coverage.execution_complete`
  is `true`) has written all of its artifacts. A partial attempt keeps its own directory and leaves
  `latest` on the previous completed run. Completed execution describes the requested checks. It
  does not mean complete protection against vulnerabilities.
- **The `partial` pointer.** Since 0.24.0, a partial attempt is published as `partial`, so a first
  partial run can be found and is never confused with an older `latest`. `--format json` also
  prints the run's own directory in the envelope's `run` field.
- **Do not assume `latest` is the run you just started.** If your run was incomplete, `latest` still
  points at an older one. Scripts and agents should take the run directory from the console output
  or, in CI, from the GitHub Action's `run-directory` output. The instructions that `websec install`
  writes for agents select the run from the current JSON output. They reject stale `latest` or
  symlink aliases.
- **`websec dynamic`** reserves its own run directory under the same `runs/`. It also advances
  `latest` when it completes. That directory holds the dynamic results, a rebuilt ledger, report and
  constitution. It has no `AGENT-BRIEFING.md` or `results.sarif`. After a dynamic run, `latest` no
  longer points at a directory with a briefing.

These commands write elsewhere, or write nothing:

| Command | Writes |
|---|---|
| `websec recon` (development) | `FACTS.json` directly into the output base directory, not into a run directory |
| `websec gate` | Nothing. No artifacts, no run directory. It never advances `latest` or an accepted baseline |
| `websec demo` | A temporary directory only. It never touches the current project |
| `websec emit-context`, `websec capabilities`, `websec explain` | Standard output only |

## Artifact index

| Artifact | Written when | Format | Schema | Main consumers |
|---|---|---|---|---|
| `AGENT-BRIEFING.md` | Every run | Markdown | — | Your AI coding agent |
| `REPORT.md` | Every run | Markdown | — | Humans; the immutable run record |
| `FACTS.json` | Every run | JSON, `schema_version: "2.0"` | [`facts.schema.json`](../../src/websec_validator/schemas/facts.schema.json) | Agents, MCP `websec_recon`, `websec dynamic`, custom tooling |
| `coverage.json` | Every run | JSON | [`coverage.schema.json`](../../src/websec_validator/schemas/coverage.schema.json) | CI gates, auditors, anyone deciding whether a clean run means anything |
| `findings-ledger.json` | Every run | JSON, `schema_version: "2.0"` | [`ledger.schema.json`](../../src/websec_validator/schemas/ledger.schema.json) | `--baseline`, `websec feedback`, `websec intel reassess`, `websec calibrate --ledger`, `websec attest`, dashboards |
| `websec.baseline.json` | `websec baseline write` | JSON, `schema_version: "1.0"` | [`baseline.schema.json`](../../src/websec_validator/schemas/baseline.schema.json) | Checked-in PR gating (`--baseline websec.baseline.json`), GitHub Action `baseline` input |
| `findings.envelope.json` | Every run | JSON, `schema_version: "2.0"` | None shipped; wraps the ledger | Non-GitHub CI, dashboards |
| `results.sarif` | Every run, even with no findings | SARIF 2.1.0 | [OASIS SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/sarif-v2.1.0-os.html) | GitHub Code Scanning, GitLab, Azure DevOps, DefectDojo, VS Code SARIF viewer |
| `attack-surface.json` | Every run | JSON | — | Planning; briefing §3a |
| `repair-plans.json` | Every run | JSON array | — | `websec repair-verify`, fix workflows |
| `CONSTITUTION.md` | Every run | Markdown | — | Agent and human: invariants to confirm or refute |
| `manifest.json` | Every run | JSON | — | Integrity checks, run indexing |
| `probes/` | Every run | Scripts + `probe-context.json` | — | Agent and human, against a TEST instance |
| `findings.json` | `--scan`, or `--sarif` without `--scan` | JSON array | — | Scanner-level triage |
| `scanners/<key>.json` | `--scan`, per executed scanner | Each scanner's native JSON | The scanner's own | Debugging a scanner adapter |
| `sarif-imports.json` | `--sarif REPORT` | JSON array | — | Provenance of imported analysis |
| `diff-scope.json` | `--diff REF` | JSON | — | PR reviewers, LLM reviewers |
| `sbom.cdx.json` / `sbom.spdx.json` | `--sbom` / `--sbom spdx`, Trivy installed | CycloneDX / SPDX JSON | The SBOM standard's | Supply-chain gates, downstream rescans |

The JSON Schemas ship inside the package under `websec_validator/schemas/`, so they match the
installed version.

## The briefing and the report

### `AGENT-BRIEFING.md`

The main product: instructions for your agent. Sections include what the app is (1), the tenant
boundary to confirm first (2), attack surface and targeting (3), the ranked attack-surface inventory
(3a), access control (3b), config/CI/client-side risks (3c), API-contract shadow endpoints (3e),
static findings (4), predicted DAST alerts and scanner blind spots (4b), pre-triage tags (4c), the
three axes of severity, likelihood and who acts (4d), staged probes (5), the phased pentest
runbook (5b), fix prompts (5c), how to verify and fix (6) and what to hand back (7). Tell your
agent to use it:

> Read `websec-out/runs/<run-id>/AGENT-BRIEFING.md` and follow it.

See [How it works](../concepts/how-it-works.md#aim-the-pentest-instead-of-competing-with-it) for
§4b and §5b.

### `REPORT.md`

The full record of the run, written for people: executive summary, the findings ledger with evidence
chain, standards and confidence (§1), the clustered view (§1a), acknowledged findings shown but not
gating (§1b), access control, attack surface, config/CI/client-side risks, staged probes and the
endpoint inventory. It starts with the coverage status: **REQUESTED CHECKS COMPLETED**, **PARTIAL
SCAN — REQUESTED CHECKS INCOMPLETE**, **NO ANALYZABLE SOURCE**, or **REQUESTED SCOPE NOT
ANALYZED** when `--only` was given and none of its paths selected an analyzable file.

### `CONSTITUTION.md`

The app's security invariants as Given/When/Then statements. websec derives them from the recon
(for example tenant isolation and secret hygiene). Each starts unchecked. The agent confirms or
refutes it with a probe. A confirmed dynamic missing-auth finding marks the authentication
invariant as violated. See
[METHODOLOGY: the security constitution](../METHODOLOGY.md#layer-3c--the-security-constitution).

## Structured recon

### `FACTS.json`

The full recon output. It has one top-level key per extractor (`stack`, `routes`, `auth`, `authz`, `tenant`,
`password_policy`, `surface`, `upload_security`, `schemas`, `iac_ci`, `client_exposure`,
`client_integrity`, `transport_security`, `pii_exposure`, `graphql`, `integrations`,
`llm_security`, `crypto_usage`, `authz_dataflow`, `webext`, `agent_config`, `dependencies`), plus
`openapi`, an embedded `coverage` block, the read accounting fields `files_scanned`,
`files_truncated` and `file_cap`, and `target_id` (see [Paths and secrets in artifacts](#paths-and-secrets-in-artifacts)). Required top-level fields: `tool`, `version`, `target`,
`stack`, `schema_version`, `coverage`.

Fields worth knowing:

- `stack.languages`, `stack.frameworks`, `stack.service_inventory`, `stack.profiles`: the detected
  stack and the named-profile results. See [Languages](languages.md).
- `routes.endpoints`, `routes.engine`, `routes.targeting` (write endpoints, IDOR, SSRF,
  open-redirect, upload and auth-endpoint candidates).
- `routes.noir`: `{state, reason}`, where `state` is `ok`, `absent` or `failed`. `failed` means an
  installed OWASP Noir crashed, timed out or wrote unusable output, and the routes came from the
  regex fallback. `reason` says why.
- `analysis_scope` (with `--only`): `requested` entries, `matched` files and `missed` entries. A
  missed entry selected no analyzable file, and websec never analyzed it.
- `routes.fixture_endpoints`: test/example/fixture routes that websec splits out of the attack
  surface. It keeps them visible and does not drop them. `--include-fixtures` treats them as
  product code.
- `auth.scheme` (the primary scheme), `auth.schemes_detected` and, since 0.22.0,
  `auth.scheme_confidence` (`high`, `medium` or `low`) with `auth.scheme_basis`, the evidence in
  words. Since 0.23.2, `auth.scheme_evidence` maps each grep-level signal (`hmac`, `cookie`,
  `session`, `apikey`, `passport`) to the first five files that produced it, `scheme_basis` names
  those files for the primary scheme, and test files are not evidence. A `jwt (bearer)` reading needs a JWT library imported or called in the same file as a JWT
  mention; a JOSE `alg` value or a JWKS reference can confirm a mention but never creates a reading
  on its own, and a bare `Authorization: Bearer` header is not JWT evidence. A name-only mention (a
  comment, an identifier, a `token_required` error code) is kept as `jwt? (weak evidence: …)`,
  ranked after every other scheme, and is `low`. NextAuth and confirmed JWT are `high`;
  HMAC-signed cookies, session libraries and Passport are `medium` (grep-level); `api-key` (read
  off header and variable names) and `unknown` are `low`; with no HTTP route mapped and no NextAuth,
  every scheme is `low`, because the repository may not serve HTTP at all. `auth.signal_counts.jwt` is the permissive name-level count that still stages JWT
  probes; `auth.signal_counts.jwt_strong` counts the files whose mention is backed by real
  evidence.
- `authz.endpoint_guards[]` (since 0.24.0, for Java/Kotlin handlers): `guard_evidence` (the Spring
  Security rule or method annotation that guards the route), `public_rule` (the `permitAll()` rule
  that makes it public), `central_auth_unresolved` (Spring Security is a dependency but no chain rule
  covering the route was resolved) and `unverified_controls`.
- `surface.sink_occurrences[]`: since 0.24.0, a Java/Kotlin or Apex SQL sink carries
  `dynamic_operands` and, when a request parameter is concatenated in, `request_bound`; those rank
  HIGH in the ledger.
- `stack.profiles.apex_entrypoints[]` (since 0.24.0): exposed Apex methods (`file`, `line`,
  `method`, `kind`, and `http_method`/`path` for `@RestResource`). Since 0.25.0, `called_from_lwc`
  lists the LWC files that import the method, and `stack.profiles.lwc_apex_links[]` lists every
  `@salesforce/apex/Class.method` import.
- `coverage.files.dialects` (since 0.25.0): integration and low-code files read by a named profile
  instead of the code extractors (`mule-flow-xml`, `dataweave`, `salesforce-flow`, `visualforce`,
  `aura-markup`), with a count each.
- `surface.assigned_flow`: the bounded JS/Python assignment-flow lane. `errors[]` (`file`, `kind`,
  `detail`, at most 50) names each file where analysis stopped, usually `LimitReached` at a
  budget; `limits` holds the budgets and `work` what was spent. Since 0.22.0 the per-file scope
  budget scales with file size, `min(max(scopes_per_file, bytes / scope_bytes),
  scopes_per_file_cap)`, and a right-hand side longer than `expression_chars` draws on a bounded
  extension (`extended_chars_per_source_char`, capped by `extended_chars_per_file` and
  `total_extended_chars` per run) instead of ending the file's walk.

### `coverage.json`

The execution and scope manifest. `FACTS.json`, the ledger and the envelope also embed it.

| Field | Meaning |
|---|---|
| `execution_complete` | `true` when every requested check ran. Drives `latest` and exit code `3` |
| `protection_complete` | Always `false`. Completed execution is not protection |
| `limitation` | The statement above, in words |
| `gaps[]` | `{kind, detail, execution}`. `execution: true` means a requested check did not complete; `false` is a scope limit (`language_without_analyzer`, `thin_language_coverage`, `walker_policy`, `excluded_scope`, `profile_scope`, `skipped_directory_code`, `scope_missed`, `route_engine` and others). `skipped_directory_code`: a skipped `build`, `dist`, `out`, `target`, `vendor` or `coverage` directory, or a websec output directory under another name, holds files with an analyzable suffix. `scope_missed`: a `--only` path selected nothing. `scope_narrowed` (since 0.29.0): the run reports only the selected files. `dependency_resolution` (since 0.25.0): osv-scanner could not resolve transitive dependencies for the named packages (for example a connector outside Maven Central) and checked the direct dependencies; a scope limit, not an execution gap. `fixture_excluded_routes` (since 0.24.0): routes in test, example or fixture code were excluded; the count is also in the top-level `fixture_excluded_routes` field. `compiled_binary_sca`: compiled executables are in scope, but no scanner read their embedded modules (osv-scanner 2.2.3 or later scans Go binaries). `route_engine`: an installed Noir failed and routes came from the regex fallback. `scanner_file_limits` (since 0.22.0): a scanner completed but could not parse, or only partly parsed, the named in-scope files; every other file was analyzed, and those files' absence of findings is not a clean result. Execution gaps include `scanner` (a scanner did not complete), `scanner_rules` (named rules did not complete), `extractor`, and `source_flow_limit` (since 0.22.0): the files, lane and reason where bounded source-flow analysis stopped at a budget. Like an oversized file, that leaves the file not fully analyzed, so the run is incomplete. A `graph` gap is an execution gap only for an explicit `--graph` |
| `extractors` | Outcome per extractor |
| `scanners` | Per scanner: `installed`, `runnable`, `selected`, `ran`, `outcome`, `reported_version`, `version_verified`, `report_details` (the native diagnostics websec parsed) and, when present, `rules_incomplete` and `file_limitations`. A `file_limitations` row is `{path, reason, native_type, framework?, message}`: `reason` is `parse_failed` (the file was not analyzed) or `partial_parse` (it was partly analyzed). `report_details.file_limitations_excluded` counts diagnostics for files under `--exclude` or a skipped directory, which are otherwise ignored |
| `files` | `seen`, `scanned`, `read`, `unsupported`, `unanalyzed_languages`, `no_analyzable_source`, `skipped_counts` (reasons include `skip_directory`, `websec_output`, a directory this tool wrote, and `generated_copy`, a Capacitor `cap sync` copy of the web build), caps and read losses. `source_bytes` and `data_bytes` (since 0.24.0) are the bytes read into the source cache and the separate lockfile/`.sql` budget; `read_policy` gives the active limits (`max_cached_raw_bytes_per_context`, `data_inputs.max_bytes`, `data_inputs.max_sql_files`) and the options that raise them. `skipped_code_files` (total analyzable-suffix files under skipped build, dependency and output directories) and `skipped_code_dirs[]` (`path`, `code_files`, `count_truncated`; at most 50 listed). With `--only`, `analysis_scope`: `requested` and `matched` counts and the `missed` entries |
| `profiles`, `service_inventory` | Named-check status per service |
| `route_discovery` | Django, Connexion and tRPC route-parser candidates and gaps |
| `detector_revision`, `analyzed_input_digest`, `scope_digest` | Hashes that bind the run to the detector code, the bytes read and the scope |
| `imports` | SARIF import outcomes, when `--sarif` is used |

To judge a clean run with it, see [Languages: what a clean run means](languages.md#what-a-clean-run-means-for-your-stack).

### `attack-surface.json`

The ranked planning table, one row per endpoint, behind briefing §3a. `endpoints[]` rows carry `method`,
`path`, `handler`, `service_id`, `technology`, `auth`, `params`, `sinks`, `risk`, `why` and
`is_write`. `summary` counts endpoints, unguarded endpoints and writes, high-risk sinks and IDOR
candidates.

## Findings

### `findings-ledger.json`

The traceable ledger. It correlates recon findings, scanner findings and imported SARIF into one
ranked set. Each finding (required: `title`, `attack_class`, `severity`, `confidence`, `location`)
can carry:

- `evidence`, `standards` (CWE, ASVS, OWASP API Top 10), `remediation`;
- `fingerprint` (version 2) and `fingerprint_aliases`, the stable identity used by
  `.websec-ignore` acknowledgements, baselines, SARIF and `websec feedback`;
- `calibrated`: `p`, `ci` (95% Wilson interval), `n`, `basis` and a `note` carrying the caveat. See
  [How it works: calibrated confidence](../concepts/how-it-works.md#calibrated-confidence);
- `triage`: the disposition (`agent-fixable` or `human-required`) with its reason;
- `baseline_state` with `--baseline`; `members` (since 0.29.0) on a
  finding that groups undecided routes of one service (`rule_id: central-auth-unresolved`): the
  method, path, file, severity and fingerprint of each route; `graph` with a knowledge graph (`--graph` or
  `graphify-out/graph.json`); `in_tree` and commit fields on secrets; `reachability` and EPSS/KEV
  data on dependency CVEs;
- on dependency CVEs, the fix to make: `fix_target` (the lowest fix on the installed release line),
  `fix_major_bump` (`true` when only a major upgrade fixes it), `fix_all_target` (the version that
  clears every advisory on that package version), `dependency_path` (`direct`, `transitive` or
  `bundled`, from an npm lockfile) with `introduced_by` (the parent packages), and `artifact: binary`
  when the module is embedded in a compiled executable. The `remediation` text uses these fields;
- `attack_class: deprecated-dependency` (with `deprecated: true`) for a package version its registry
  marks deprecated (osv-scanner 2.3.1 or later). It is LOW severity: there is no known flaw yet, but
  there will be no fixed release for the next one. `introduced_by` names the parent to upgrade.

Top-level blocks: `total`, `by_severity`, `by_confidence`, `suppressed`, `acknowledged`,
`calibration`, `coverage`, `verification_context`, `attribution`, `clusters` and `cluster_summary`
(a presentation view; `total`, gate counts and per-site fingerprints are unchanged), and `gate`.
A cluster `kind` is `rule` (one detector at many sites), `incident` (secrets deleted in one commit)
or `artifact` (all advisories in one compiled binary, which have one fix).

`outside_scope` (since 0.29.0) is present in a run with `--only` or `--only-changed`: `count` and
`by_class` of the findings that belong to other files, and `routes`, the number of routes in other
files. With `--baseline`, `not_evaluated` and `not_evaluated_count` list the baseline findings that a
narrowed run cannot decide.

When the read budget was exhausted, `files.budget_advice` in `coverage.json` (since 0.29.0) gives the
option and the value that complete the scan.

Suppression transparency (since 0.22.0, see
[how path patterns match](../guides/triage-and-suppression.md#how-path-patterns-match)):

- `suppressed_legacy_substring`: how many of the `suppressed` findings were hidden only by the
  legacy substring rule, not by the component-aware path rule.
- `suppressed_legacy[]`: those findings (`title`, `category`, `location`, and `suppression` with
  `patterns` and `legacy_substring: true`), at most 200 records.
- `suppression_warnings[]`: one entry per `.websec-ignore` line involved: `pattern`,
  `pattern_kind` (`path`, `word` or `category`), `hidden`, `replacement` (the exact lines that
  would hide the same findings without the legacy rule) and up to three `examples`. The same
  warnings are printed to stderr.

`gate` records the verdict that produced the exit code: `threshold`, `verdict` (`pass`, `fail`,
`incomplete`, `no-analyzable-source` or `not-evaluated`), `exit_code`, `failure_kind`
(`findings`, `incomplete`, `findings+incomplete` or `no-analyzable-source`), `count_at_or_above`,
`exit_code_contract` and an `enforcement` note that a client-side gate is advisory unless run as a
required status check.

A `websec dynamic` ledger carries its own `gate` with `command: "dynamic"`, `threshold:
"critical"` and `scope: "dynamic-evidence"`: only findings with dynamic evidence count toward
`count_at_or_above`, `verdict` is `fail`, `incomplete` or `pass`, and `static_findings_not_gated`
counts the CRITICAL static findings from `FACTS.json` that are in the ledger but do not set the
exit code (`websec run` gates those).

### Paths and secrets in artifacts

Since 0.25.0, no artifact in a run directory contains an absolute local path or a raw secret value.
Paths under the target are root-relative, and paths under the run directory are relative to it.
`target` is the target's directory name, and `target_id` is `sha256:` plus the first 32 hex digits
of the SHA-256 of the resolved root path. The default `verification_context.application_id` is the
same digest. `websec init` and `websec dynamic` match a run to a checkout by `target_id`. The stored
`scanners/gitleaks*.json` and `scanners/trufflehog.json` reports replace each matched value with
`REDACTED:sha256:<12 hex>`.

### `findings.envelope.json`

A versioned wrapper around the ledger that describes itself. Use it when a consumer should not
depend on the ledger's internal shape. It has these fields: `schema_version`, `tool`, `tool_version`, `generated` (the run id), `target`,
`summary` (totals by severity and confidence, suppressed, acknowledged), `calibration`,
`verification_context`, `attribution`, `coverage` and `findings`. `websec run --format json` prints
the same envelope to standard output. On standard output it also has `run` (since 0.24.0):
`directory`, `execution_complete`, `published_as` (`latest` or `partial`) and `pointer`.

### `results.sarif`

SARIF 2.1.0, written on every run. Upload it to GitHub Code Scanning. Each finding then appears
inline on the pull-request diff and in the Security tab.

- `runs[0].invocations[0].executionSuccessful` mirrors `coverage.execution_complete`, so a partial
  run is visible to the consumer.
- Each result has `partialFingerprints.websecFingerprintV2`, so Code Scanning tracks it across runs.
- `properties.security-severity` is a numeric band. GitHub uses it to rank and color alerts. The
  CWE, ASVS and OWASP citations and the remediation travel with the rule.
- Acknowledged findings stay in the log with a `suppressions` entry. They stay visible and
  attributable.
- Baseline lifecycle states use SARIF's `baselineState` values. Richer lifecycle detail stays in
  `properties`.

`websec run --format sarif` also prints the log to standard output for piping.

### `findings.json`

Scanner results after normalization (`--scan`). websec parses each scanner's native JSON,
de-duplicates it across tools by fingerprint (`cve|package|id`, `secret|file|rule|line`,
`iac|file|check`), ranks it by severity and enriches it with reachability and EPSS/KEV. A merged
row lists every tool that reported it in `tools`. With `--sarif` and no `--scan`, the file holds
the imported findings instead.

### `sarif-imports.json`

With `--sarif REPORT` (repeatable): one entry per imported report with its `report` provenance
(hashes, native tool and rule identities, limits, outcome), the mapped `findings` and
`observations`. websec never executes imported reports and never loads the source they reference.
Source freshness stays unverified, and imported absence cannot verify a repair.

## Remediation and planning

### `repair-plans.json`

One plan per finding, binding the remediation to the original application, source digest, finding
and detector scope: `plan_id`, `finding_id`, `original`, `original_scope_digest`, `attack_class`,
`affected`, `prerequisites`, `suggested_remediation`, `triage`, `verification` (the positive and
negative evidence required) and `prompt`. `websec repair-verify` validates operator-supplied
evidence against a plan. It never executes commands. See the
[validated evidence examples](../security-review/examples/README.md).

### `diff-scope.json`

With `--diff REF`: `base`, `error`, `repo_prefix` (where the target sits in the repository, for
example `services/api/`, or empty at the root), `files` (changed files, relative to the target,
mapped to added or modified line ranges) and `counts` (findings in changed files and hunks versus
pre-existing ones). If websec cannot compute the diff, it sets `error` and the run continues
unscoped over the whole repository. That records a `diff` execution gap, so the run is incomplete
and `latest` does not advance.

### `probes/`

The probe drafts that websec selected for this app, plus their context:

- `probe-context.json`: the app's real routes, auth location, sensitive fields, tenant keys and a
  `target_base_url` placeholder.
- Probe scripts (`.sh`, `.py`). websec always stages `unauth-baseline` and `rate-limit-burst`. It
  stages the rest (BOLA, mass assignment, JWT, SSRF, upload, webhook forgery and others) only when
  the recon supports them.
- `_lib.py` and `_lib.bash`: the shared transport. It refuses to send a mutating request to any
  host other than localhost.

Probes are drafts. The agent finalizes them against `probe-context.json`. You supply a TEST
instance and test credentials, and you approve each run. `websec run` stages the probes and never
executes them. See
[Dynamic testing](../guides/dynamic-testing.md).

## Supply chain and integrity

### `sbom.cdx.json` and `sbom.spdx.json`

`--sbom` (CycloneDX, the default) or `--sbom spdx` asks Trivy for an SBOM of the target. If Trivy is
not installed or the SBOM is invalid, the run records an `sbom` gap. This is an execution gap, so
the run is incomplete and `latest` does not advance.

### `manifest.json`

The run index: artifact names, detected scanners (including `not_applicable` scanners whose target
precondition failed and the `route_engine` status) and scan results, SBOM status, attack-surface
summary, staged probes, the run timestamp, and `artifact_digests`: SHA-256 of `FACTS.json`,
`coverage.json`, the ledger, envelope, SARIF, `findings.json`, `repair-plans.json`,
`attack-surface.json`, `REPORT.md`, `AGENT-BRIEFING.md`, `diff-scope.json` and
`sarif-imports.json` when present. The digests detect later edits. They do not prove authorship,
and the manifest does not hash itself. They are useful only when you also keep an external copy,
such as a CI artifact.

## Versioned contract

`FACTS.json`, `findings-ledger.json` and `findings.envelope.json` carry `schema_version: "2.0"`.
JSON Schemas ship in the package: `schemas/facts.schema.json`, `schemas/ledger.schema.json`,
`schemas/coverage.schema.json`, and `schemas/baseline.schema.json`. Coverage is embedded in facts, ledger and envelope, and SARIF's
execution status reflects partial checks. Fingerprint V2 preserves V1 migration aliases. SARIF
lifecycle states use its legal enum and keep richer lifecycle metadata in properties.
websec reads `.websec-ignore` from the selected target by default, through the same contained read
policy. An unrelated working directory does not add implicit suppressions. The
[0.14.0 migration guide](../MIGRATING-0.14.0.md) explains the move to schema 2.0.

## See also

- [CLI reference](cli.md): `--out`, `--format`, `--scan`, `--sbom`, `--diff`, `--sarif`, `--baseline`, exit codes
- [Languages and frameworks](languages.md): reading `coverage.json` for your stack
- [GitHub Actions](../guides/ci/github-actions.md): uploading `results.sarif` and the `run-directory` and `exit-code` outputs
- [Other CI systems](../guides/ci/other-ci.md): SARIF and the envelope outside GitHub
- [Triage and suppression](../guides/triage-and-suppression.md): fingerprints, acknowledgements, clusters, baselines
- [docs-canonical/ARCHITECTURE.md](../../docs-canonical/ARCHITECTURE.md#output-artifacts-websec-out): design intent for the output tree
