# Architecture

<!-- docguard:version 0.9.0 -->
<!-- docguard:status approved -->
<!-- docguard:last-reviewed 2026-12-22 -->
<!-- docguard:owner @raccioly -->
<!-- docguard:quality negation-load off — this tool is defined by what it deliberately omits (no LLM, no server, no running app, no runtime deps, no database); the negations describe real architectural properties, not phrasing defects. -->

> **Canonical document** — Design intent. This file describes WHAT the system is designed to be.
> ⚠️ Changes to this file require review. Update `DRIFT-LOG.md` if code deviates.

| Metadata | Value |
|----------|-------|
| **Status** | ![Status](https://img.shields.io/badge/status-approved-green) |
| **Version** | `0.9.0` |
| **Last Updated** | 2026-09-14 |
| **Owner** | @raccioly |

---

## System Overview

`websec-validator` is a **local-first security-recon CLI that briefs an AI coding agent**. It does the
deterministic half a machine is good at — read supported source, map the visible attack surface, run and
de-duplicate the static scanners it finds, and stage a probe library tailored to what it discovered —
then emits an `AGENT-BRIEFING.md` an agent (Claude Code, Codex, Gemini, Cursor) executes with a human
in the loop. **Code in, artifacts out: the core pass contains no LLM/server and needs no running app**
for its core pass. It is *not* an autonomous scanner and *not* a SaaS — it is the precise front-half
that makes the agent + human dramatically more effective.

## Component Map

The tool is a single pure-Python package, `src/websec_validator/`. Recon walks the repo **once** into a
shared `RepoContext`, then runs 22 extractors over it; the downstream modules turn those facts into
scanner runs, a calibrated findings ledger, staged probes, and the briefing/report artifacts.

| Component | Responsibility | Location | Tests |
|-----------|---------------|----------|-------|
| CLI entry point | Arg parsing for `run`, `doctor`, `dynamic`, `mcp`, `gate`, `attest`, `baseline`, `capabilities`, `feedback`, `demo`, `explain`, `intel`, `research`, `repair-verify`, `update-check`, `install`, `hooks`, `init`, `emit-context` and advanced `recon` / `proof` / `calibrate` | `src/websec_validator/cli.py` | `tests/test_recon.py`, `tests/test_hardening.py`, `tests/test_workbench_cli.py` |
| Recon driver | Thin wrapper that runs the extractor registry over one repo walk; Noir, a separate process, works beside the extractors | `src/websec_validator/recon.py` | `tests/test_recon.py` |
| Extractors (22) | One focused question each → the merged `FACTS.json`; `extractors.REGISTRY` is the ordered authority (including policy consistency and offline dependencies) | `src/websec_validator/extractors/` | `tests/test_recon.py`, `tests/test_pentest_regressions.py`, `tests/test_entitlement_webext.py` |
| Static scanners | Detect + (with `--scan`) shell out to the 11 `scanners.REGISTRY` entries (Trivy, Gitleaks (history and working tree), Semgrep/OpenGrep, Checkov, Bandit, gosec, Brakeman and OSV-Scanner; TruffleHog only with `--verify-secrets`; Prowler detected only, no invocation) and de-duplicate across tools | `src/websec_validator/scanners.py` | `tests/test_recon.py` |
| Findings ledger | Correlate recon + static + dynamic into one ranked, standards-cited, calibrated record set | `src/websec_validator/findings.py` | `tests/test_pentest_regressions.py` |
| Analysis scope | Narrow what is READ AND MATCHED to named files while inventorying the eligible tree and reporting exclusions. Guards, routes and absence checks still read the whole tree; the ledger keeps only findings of the selection and counts the rest | `src/websec_validator/extractors/base.py`, `scoping.py` | `tests/test_analysis_scope.py`, `tests/test_large_monorepo_scope.py`, `tests/test_gate_policy_and_scope.py` |
| Search prefilter | Skip a pattern when the text cannot contain a match; the result is the same as the full search | `src/websec_validator/extractors/prefilter.py` | `tests/test_large_monorepo_performance.py` |
| Agent-loop gate | Fast scoped pass/fail on the files just changed; applies `.websec-ignore` exactly as `run` does; gates requested-file and unattributed findings (confirmed outside-scope findings remain reported); requires completed source reads and execution; writes nothing, publishes nothing, never advances a baseline | `src/websec_validator/gate.py` | `tests/test_gate_command.py`, `tests/test_gate_policy_and_scope.py`, `tests/test_security_fix_boundaries.py` |
| PostToolUse hook | Run the gate on each file an agent writes and block the loop on a finding or completed-but-incomplete analysis; unexpected internal crashes fail open, loudly | `src/websec_validator/agenthook.py` | `tests/test_agent_hook.py`, `tests/test_gate_policy_and_scope.py`, `tests/test_security_fix_boundaries.py` |
| Dependency existence | Opt-in registry check for hallucinated/removed packages, with offline suppression applied before any request | `src/websec_validator/registry.py` | `tests/test_registry_existence.py` |
| Audit evidence | Project an existing run into a per-control table, gaps first; no verdict, no score, no badge | `src/websec_validator/attest.py` | `tests/test_attest.py` |
| Run attribution | Which change a finding set describes, graded ci-minted / vcs-observed / self-asserted | `src/websec_validator/attribution.py` | `tests/test_attribution.py` |
| Calibration (CJE) | Wilson-interval `P(real)` per `(attack-class, confidence)` bucket; self-improving local overlay | `src/websec_validator/calibration.py` | `tests/test_recon.py` |
| Probe staging | Choose + stage the probe templates that match the extracted surface | `src/websec_validator/probes.py` | `tests/test_recon.py` |
| Briefing / Report | Render `AGENT-BRIEFING.md` (marching orders) and `REPORT.md` (immutable run record) | `src/websec_validator/briefing.py`, `report.py` | `tests/test_recon.py` |
| Machine formats | Render the ledger as **SARIF 2.1.0** (`results.sarif`, for GitHub Code Scanning) and a versioned JSON envelope; carries `schema_version` | `src/websec_validator/formats.py` | `tests/test_formats.py` |
| Baseline / diff | Fingerprint V2 + V1 aliases; new/unchanged/changed/reopened/no-longer-observed lifecycle; gate new, changed, reopened findings; `websec baseline write` projects a ledger into a committable compact `websec.baseline.json`, which accepts as many findings of one identity as it holds | `src/websec_validator/baseline.py` | `tests/test_formats.py`, `tests/test_lifecycle.py` |
| MCP server | Typed stdio tools and authenticated loopback-only HTTP; approved root identities, framing/body limits, bounded workers and absolute receive deadline | `src/websec_validator/mcp_server.py` | `tests/test_formats.py` |
| Named profiles | Twelve explicit check catalogs and manifest-based service boundaries; native analysis remains manual | `src/websec_validator/extractors/profiles.py` | `tests/test_profiles.py` |
| Intelligence | Explicit public-feed refresh, validated snapshots and offline known-CVE reassessment | `src/websec_validator/intel.py` | `tests/test_intel.py` |
| Research | Data-only proposal evaluation against shipped detectors; human-review promotion | `src/websec_validator/research.py` | `tests/test_research.py` |
| Demo | Runs the real recon + ledger path against a bundled sample in a temp directory and summarizes the findings, so the output can be seen before adopting. The sample ships as `.txt` and carries no credential-shaped strings | `src/websec_validator/demo.py`, `templates/demo/` | `tests/test_demo.py` |
| Explain | Offline lookup for an attack class or CWE id: citations, what would confirm or refute it, the remediation pattern and whether a calibrated cell exists. Reads the shipped STANDARDS/REMEDIATION/calibration data, so there is no second source of truth | `src/websec_validator/explain.py` | `tests/test_explain.py` |
| Provenance | Classifies how the running engine was installed — index, local file, editable, VCS or source tree — from PEP 610 `direct_url.json` and the metadata directory, with no network. `doctor` prints it because a version string alone does not identify the engine | `src/websec_validator/provenance.py` | `tests/test_provenance.py` |
| Release advice | Offline metadata and consent-driven PyPI checks; no installer, target data, finding or gate mutation | `src/websec_validator/updates.py` | `tests/test_updates.py` |
| Feedback | Operator verdict that a detector is wrong; metadata-only record appended to `websec-out/feedback.jsonl` plus a printed issue link. Offline: builds a URL, sends nothing. Distinct from `.websec-ignore`, which suppresses locally and is never written here | `src/websec_validator/feedback.py` | `tests/test_feedback.py` |
| Coverage | Execution outcomes, read losses, scope limitations and actual analyzed-input/detector digests | `src/websec_validator/coverage.py` | `tests/test_coverage.py` |
| Repair evidence | Build-bound remediation plans and offline validation of contained, hashed before/after test artifacts | `src/websec_validator/repairs.py` | `tests/test_lifecycle.py`, `tests/test_coverage.py` |
| Output schemas | Published JSON Schemas for FACTS, ledger, coverage and the compact baseline, versioned in lockstep with `formats.SCHEMA_VERSION` | `src/websec_validator/schemas/` | — |
| Constitution | Derive Given/When/Then security invariants → `CONSTITUTION.md` | `src/websec_validator/constitution.py` | `tests/test_recon.py` |
| Dynamic phase | Optional, gated live probing against a TEST instance (read-only BOLA, unauth reachability, localhost write-verb) | `src/websec_validator/dynamic.py` | `tests/test_hardening.py` |
| Proof harness | Score recon coverage against the labeled vuln-app corpus (VAmPI/NodeGoat/DVGA) | `src/websec_validator/proof.py` | `tests/test_recon.py` |
| Probe scripts (23, plus the `_lib` transport helpers) | Scaffolds staged into the target's `probes/` for the agent + human to review and run; mutating transports enforce localhost | `src/websec_validator/templates/probes/` | `tests/test_security_fix_boundaries.py` |

### Feedback record redaction

A finding points at security-relevant code, so `feedback` is metadata-only by default: stable
identity (fingerprint, aliases, version, `identity_precision`), classification (`attack_class`,
`category`, `rule_id`, `severity`, `confidence`), calibration provenance, public standards
citations, and the file **extension** alone. Titles, routes, `location`, file paths, `method`,
`service_id` and evidence prose are withheld, because each can carry target structure or, for a
secret finding, the secret itself. `--include-snippet` adds the contextual fields, records
`"redaction": "with-context"` so a reader can tell which records were widened, shows the operator
the exact record first, and refuses without `--yes` when stdin is not a terminal. The record shape
is versioned by its `schema_version` field; no JSON Schema is shipped because nothing in the
package validates it at runtime.


### Release advice is not scan evidence

`update-check` and `websec_check_updates` consume cached metadata unless explicitly given
`--online` / `online: true`. Doctor and briefing rendering remain offline. AI guidance asks the
human before online checking, respects a decline for that review, and requests separate approval
before upgrading. MCP trusts the client's consent assertion; it cannot attest a human interaction.
Only this metadata tool is independent of a repository path; HTTP authentication still applies,
and every repository tool retains approved-root checks. Metadata is outside FACTS/ledger schemas,
source digests, execution completeness and gate decisions. It cannot verify dirty/editable engine
provenance or guarantee install compatibility. No package or plugin is installed or refreshed.

## Layer Boundaries

The package is a pipeline, not a layered service. The ordering constraints that prevent drift:

| Stage | Reads | Must run after |
|-------|-------|----------------|
| `stack` extractor | the raw repo | nothing (runs first; others read `facts['stack']`) |
| `routes` extractor | the raw repo | `stack` |
| `authz` extractor | `facts['routes']` | `routes` |
| all other extractors | `facts['stack']` (+ their own files) | `stack` |
| scanners / probes / ledger / briefing | the merged `FACTS.json` | all extractors |
| dynamic phase | a prior run's `FACTS.json` + a live TEST target | a `run` (or `--facts`) |

Adding a dimension = drop a module in `extractors/` and append it to `REGISTRY` in
`extractors/__init__.py`. That is the whole extension model.

## Tech Stack

| Category | Technology | Version | License |
|----------|-----------|---------|---------|
| Language | Python | 3.11+ | — |
| Runtime deps | **none** (stdlib only) | — | — |
| Packaging | setuptools (`pyproject.toml`) | ≥68 | MIT |
| Route engine | OWASP Noir (external, optional) | latest | shelled out, not imported |
| Static scanners | Trivy, Gitleaks, Semgrep/OpenGrep, Checkov, Bandit, gosec, Brakeman, OSV-Scanner, TruffleHog (opt-in); Prowler detected only | — | shelled out when present |
| Database | none | — | — |
| Auth | core CLI has no accounts; HTTP MCP requires bearer token and approved roots | — | loopback-only optional transport |
| Hosting | none — runs locally / in CI / in Docker | — | — |
| CI/CD | GitHub Actions (test + Trusted-Publishing to PyPI) | — | — |

## External Dependencies

The tool **shells out** to these when present. Missing unselected tools are reported as limitations
with install hints; a missing explicitly requested scanner is an execution gap and cannot pass
completeness gating. None are Python imports — there are zero runtime package dependencies.

| Tool | Purpose | Fallback |
|------|---------|----------|
| OWASP Noir | route engine (50+ frameworks) | built-in regex/AST route extractors |
| Gitleaks | committed-secret detection | scanner reported missing |
| Trivy | dependency CVEs | scanner reported missing |
| Semgrep / OpenGrep | code-level SAST (ships 2 bundled rules) | scanner reported missing |
| Checkov | IaC misconfiguration | scanner reported missing |
| Bandit / gosec / Brakeman | language SAST for Python, Go and Ruby | scanner reported missing |
| OSV-Scanner | dependency CVEs (preferred by the pre-push dependency gate) | Trivy, else scanner reported missing |
| TruffleHog | live secret verification, only with `--verify-secrets` (sends candidate secrets to their providers) | not run |
| Prowler | cloud-account posture (detected only — never executed) | scanner reported missing |
| Docker | core-only or selected-scanners-bundled run, checksum-bound archives and native architecture contracts; transitive builds remain variable | run natively with whatever is installed |

Connexion's bounded AST adapter maps literal top-level, import-bound local JSON or supported
literal-subset YAML `add_api`
registrations even without Noir. It keeps source registration and spec provenance separate from
the exact operation handler used for authorization hints. An unregistered specification is
documentation, not a probe target. Registered YAML is a strict bounded data subset, distinct from
the general informational OpenAPI partial parser: tags, anchors, aliases, merges, block routing
identifiers, path/operation references and document composition cannot supply targets. Templates,
dynamic composition and unknown handler bindings remain review gaps. Exact dotted operation IDs,
not normalized slash paths or security declarations, select handler bodies. Literal Flask config
items do not replace the registration receiver or supply authentication evidence.
Source/node/route-budget failures enter execution coverage. No target module
is imported or executed, and source evidence is not deployed-handler or auth enforcement proof.

The Django response observer pairs supported import-bound literal `render()` calls with the
exact returned response and its latest literal header assignments. Unknown branches, aliases,
mutations, overwritten responses and sibling views cannot lend header credit. A strict CSP shape
is only a source observation: template loaders, middleware, nonce generation and deployment remain
unverified. Work caps enter execution coverage; this lane never imports Django or target code.

## Configuration Files

| File | Purpose |
|------|---------|
| `pyproject.toml` | Single source of truth for name, version, entry point, and packaged data |
| `.websec-ignore` | Per-target suppressions for the findings ledger (glob paths or `category:<x>`) |
| `dynamic-config.example.json` | Template for the dynamic phase's TEST target + role credentials (copy to a gitignored `dynamic-config.json`) |
| `.docguard.json` / `.docguardignore` | DocGuard (CDD) config: which docs are canonical and which paths to exclude from doc validation (e.g. `tests/fixtures/`, the probe templates) |
| `Dockerfile` / `.dockerignore` | Core/bundled non-root images with allowlisted context (native amd64 + arm64 contracts) |

## Infrastructure (IaC)

Not applicable. `websec-validator` ships no cloud infrastructure of its own — it is a local CLI and a
Claude Code plugin. (It *detects and reasons about* AWS CDK / AppSync / VTL in the **target** repos it
scans, but uses none itself.)

## Output Artifacts (`websec-out/`)

Every attempt reserves a unique directory (`websec-out/runs/<timestamp>-<unique>/`). Only after
all artifacts of a completed execution are written does an atomic symlink replacement publish
`latest`. Partial attempts retain their artifacts and preserve the prior completed pointer.

| Artifact | What it is |
|----------|------------|
| `AGENT-BRIEFING.md` | **The product.** Marching orders for the AI agent. |
| `FACTS.json` | Structured recon and coverage (schema 2.0). |
| `coverage.json` | Extractor/scanner outcomes, file read/cap losses, selected scope, analyzed-input and detector digests. |
| `repair-plans.json` | Original finding/build/scope binding and proposed positive/negative verification requirements. |
| `findings.json` | Static scanner results, de-duplicated across tools (with `--scan`). |
| `findings-ledger.json` / `REPORT.md` | The traceable ledger: evidence chain, CWE/ASVS/OWASP-API citation, remediation, calibrated `P(real)`. |
| `CONSTITUTION.md` | Security invariants as checkable Given/When/Then. |
| `probes/` | The probe scripts selected + staged for *this* app. |
| `manifest.json` | Machine-readable index of the run. |

## Diagrams

```mermaid
graph LR
    R[your repo] --> A[1. Recon<br/>22 extractors]
    A --> B[2. Static scanners<br/>de-duplicated]
    B --> C[3. Findings ledger<br/>evidence + standards + calibrated P-real]
    A --> D[3. Stage tailored probes]
    C --> E[4. AGENT-BRIEFING.md + REPORT.md]
    D --> E
    E --> F[🤖 agent + 🧑 human]
    F -. optional, live TEST target .-> G[5. Dynamic phase<br/>observations + scoped evidence]
    G -. evidence-backed labels only .-> H[calibration overlay<br/>unknowns excluded]
```

---

## Revision History

| Version | Date | Author | Changes |
|---------|------|--------|---------|
| 0.4.1 | 2026-06-10 | @raccioly | Canonical architecture documented from the shipped v0.4.1 tree |
| 0.7.0 | 2026-06-22 | @raccioly | Re-synced after the self-improvement wave: router-mount-auth modeling + the FP-killer pass; **2 new extractors** (`llm_security` — OWASP LLM Top 10; `crypto_usage`) → 18 |
| 0.8.0 | 2026-06-22 | @raccioly | Deferred-backlog detectors: **1 new extractor** (`authz_dataflow` — unsigned-cookie / claim-keyed / transaction-local-RLS authz correctness) → 19; plus CORS/SRI/host-redirect/SSRF-redirect classes in existing extractors |

## Execution, Identity and Read Contracts

`RepoContext` owns contained, excluded, bounded regular-file reads and a pruned inventory. It records
inputs only after successful reads; OpenAPI uses that same context and implicit graph reads honor
target exclusions. Explicit external graph input gets a distinct origin namespace in the digest.
Auto-detected graph enrichment is optional: failed bounded reads are non-execution gaps, not
required source-read losses. Explicit `--graph` input remains required execution.
Extractor errors remain isolated, but they make requested execution incomplete. Scanner report
read/parse failures and explicitly requested unavailable adapters have the same effect. Optional
unselected tools are scope limitations. `execution_complete` never means full vulnerability coverage.

Facts, ledger and envelope use schema 2.0; SARIF remains 2.1.0 and uses its standard lifecycle enum.
The detector revision hashes shipped implementation/rule data, including dirty source content, and
is separate from the installed package version. External scanner versions are recorded when their
reports supply them; absent version metadata remains unverified.

Fingerprint V2 describes semantic finding identity; display titles/line shifts do not define it.
Disappearance does not establish repair. Repair verification binds original and fixed contexts plus
unchanged scope, policy and detector revision, then validates operator-supplied reports without
executing them. Calibration admits only evidence-backed labels; unknowns and legacy unproven data
are kept out of measured success counts.

## External Analysis and Bounded Source Intake

`sarif_ingest.py` accepts explicit SARIF 2.1.0 reports as data. It validates protocol references and
outcomes, normalizes native identities and ordered traces, and supplies per-report coverage metadata.
The CLI preserves `sarif-imports.json`, merges active imported leads into the complete ledger and
exports native rule descriptions separately from generic recon classes. Analyzer success, import
success and current-source freshness are distinct facts; report hashes never replace source hashes.
This integrates specialist analyzers without building or executing the target project.

`RepoContext` bounds retained raw source cache payloads per context and records read-policy limits
alongside actual source byte counts. Aliases reuse content while contributing separate analyzed path
identities. File inventories cache relative-path computation only; authorization, resolved targets
and current file state are still checked at access time. External artifact readers have separate caps.

SCA identities include manifest, ecosystem, package and installed version. Updating a still-affected
version can therefore produce a new occurrence; the old one is only no longer observed, never marked
verified fixed. Native advisory aliases remain separate from fingerprint migration aliases.
Checkov errors and contradictory counts retain usable findings while preventing complete execution.
Bandit is optional and preserves confidence independently of severity and CWE classification.

## Framework and agent adoption boundaries

Stack inventory uses validated manifest metadata and service roots, including Rust workspaces.
Declared frameworks do not establish deployment; React/native JSX alone is not a browser renderer.
The bounded Django URL parser follows supported local bindings without importing target modules.
Unknown roots/mounts remain attributed candidates and explicit gaps.

The multi-host installer owns dedicated skills only with known generated headers, and shared files
only within one complete managed region. Foreign or ambiguous content is refused before mutation.
Generated guidance and the shipped skill share a current-attempt selector: JSON envelope generated
id, contained non-symlink run directory, visible completion/provenance and no stale latest fallback.


The shipped research suite catalog is data-only. Explicit suite evaluation runs every proposal,
retains individual and aggregate verdicts, and rejects empty, failed or revision-inconsistent runs.
Local adoption is configuration around existing entrypoints: pre-commit invokes the installed CLI,
native hooks retain their existing advisory/gate roles, and hosted examples reuse the composite
Action. None of these documentation artifacts activates a scheduler or hook automatically.


Assigned Python query analysis is a bounded syntax pass under the surface extractor. It carries
request and assignment-line evidence into distinct sink occurrences, keeps bound parameters
separate from raw query text, and reports parser/work losses. It does not execute Python or resolve
a cross-function call graph. Loops receive one may-flow pass and explicit later-iteration gaps.
