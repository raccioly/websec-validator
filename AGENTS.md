# Agent Instructions

<!-- docguard:version 0.9.1 -->
<!-- docguard:status approved -->
<!-- docguard:last-reviewed 2026-12-15 -->
<!-- docguard:owner @raccioly -->

> This project follows **Canonical-Driven Development (CDD)**.  
> Read canonical docs before making changes. Log drift when deviating.

---

## Project Overview

`websec-validator` is a local-first security-recon CLI that briefs an AI coding agent. It maps a repo's
attack surface, de-duplicates the static scanners it finds, stages a tailored probe library, and emits
an `AGENT-BRIEFING.md` — **code in, artifacts out; no LLM, no server, no running app** for the core
pass. Pure-Python, **stdlib only, zero runtime dependencies**; it shells out to external scanners
(Trivy, Gitleaks, Semgrep/OpenGrep, Checkov, Bandit, gosec, Brakeman, OSV-Scanner; TruffleHog only with `--verify-secrets`; Prowler is detected but not executed) and OWASP Noir when present. The package lives in
`src/websec_validator/`; the architecture is in [`docs-canonical/ARCHITECTURE.md`](docs-canonical/ARCHITECTURE.md).

## Project Documentation (CDD)

- **Canonical docs** (design intent, review-gated): `docs-canonical/` — `ARCHITECTURE.md`, `SECURITY.md`, `TEST-SPEC.md`, `ENVIRONMENT.md`
- **User documentation** (install, guides, reference — start at the hub): `docs/README.md`. The
  reference pages are bound to the code by `tests/test_docs_reference.py`: a new subcommand, flag,
  language profile or doc page fails CI until `docs/reference/cli.md`, `docs/reference/languages.md`
  and the hub are updated. Guides show `<reviewed-commit-sha>` placeholders, never release pins.
- **Long-form methodology** (the why behind every check): `docs/METHODOLOGY.md`
- **Proof protocol**: `corpus/PROOF-PROTOCOL.md`
- **Drift tracking**: `DRIFT-LOG.md` · **Change tracking**: `CHANGELOG.md`
- **Specs**: `specs/` (Spec Kit). A new feature starts with `/speckit-specify`, then `/speckit-plan`
  and `/speckit-tasks`, before code. `.specify/` holds the Spec Kit templates and scripts.
  `.specify/memory/constitution.md` holds the development rules that every plan is checked against.
  It is not the `CONSTITUTION.md` that `websec run` writes for a scanned target.

## Build & Dev Commands

| Command | Purpose |
|---------|---------|
| `pipx install --editable .` | Install the CLI from source (or `pip install -e .` in a 3.11+ venv) |
| `python3 -m unittest discover -s tests` | Run the suite (stdlib only, no public network; one opt-in lifecycle skipped) |
| `python3 scripts/build-brief.py --check` | Verify the committed HTML/PDF/renderer binding offline; rebuild and review all eight pages after source edits |
| `websec run ./target` | Full pipeline → `FACTS.json` + `AGENT-BRIEFING.md` + `probes/` |
| `websec doctor ./target` | Show which optional scanners are installed |
| `websec gate` | Fast scoped pass/fail on the files you just changed (agent-loop check) |
| `websec attest` | Project a run into an audit-evidence table (gaps first; no verdict) |
| `websec proof` | Score recon coverage vs the vuln-app corpus (needs network on first clone) |
| `docguard guard` | Validate documentation against the code (CDD) |

## DocGuard — Documentation Enforcement

This project uses **DocGuard** (it is the maintainer's own tool — `npm i -g docguard-cli`) for CDD
compliance:

```bash
docguard guard                 # validate compliance (errors + warnings); ~16s here
docguard score                 # CDD maturity score (0-100)
docguard diff                  # gaps between docs and code
docguard diagnose              # guard → emit AI fix prompts
docguard verify --evidence     # declared doc claims vs committed artifacts (deterministic)
docguard verify --instructions # duplicate / contradictory / stale rules in AGENTS.md + CLAUDE.md
docguard specs --check         # spec lifecycle registry is present and consistent
docguard reconcile --since <ref>  # classify changed facts before editing intent (use a narrow ref)
docguard retire --plan         # read-only inventory of docs eligible to leave active context
```

### Committed DocGuard state

| File | Purpose |
|---|---|
| `.docguard.json` | Validator configuration. **All validators are pinned explicitly** (re-checked against the DocGuard 0.53.0 config schema; pin any validator a later release adds) — DocGuard's validators are opt-out, so new releases widen the gate on their own: the 0.33.1 → 0.40.5 upgrade historically moved this repo from 182 to 203 checks with no config change. This repo therefore does not inherit defaults. That 182 → 203 pair is a historical record of that upgrade, not a current count — do not cite a live check count here, it moves every release. |
| `.docguardignore` | Paths excluded from documentation scanning. |
| `.docguard-specs.json` | Spec lifecycle registry: immutable spec IDs, reviewed approval/delivery state, and observed artifact digests. Refresh observed fields with `docguard specs --write`; never hand-edit the `observed` block. |
| `.docguard-evidence.json` | Declared-evidence manifest binding exact statements in `docs/security-review/validation.md` to JSON pointers in the committed `public-proof-*.json` artifacts. A doc number that drifts from its artifact is caught deterministically. |

Local Git hooks (not tracked; `.git/hooks/`) run the sub-second gates
(`specs --check`, `verify --evidence`) on **pre-commit**, and the full `guard` on
**pre-push**. Both fail open when DocGuard is absent, matching the name-guard convention, and both carry
`# BEGIN/END DOCGUARD MANAGED` markers so a future `docguard init --with hooks` splices its
content instead of overwriting the name-guard.

### AI Agent Workflow

1. **Before any work**: read `docs-canonical/` and run `docguard guard` to see the compliance state.
2. **After changing code or docs**: re-run `docguard guard`. If your change itself alters one of the
   DocGuard-tracked figures (22 extractors, 17 sink classes, 11 scanner entries, dated 10/10 proof
   (not vulnerability recall)), update every doc that states it **in the same PR**. Never open a PR
   whose only purpose is to sync a number: those are closed as noise, and a figure that drifted is
   fixed by whoever changes it. DocGuard's metrics-consistency validator checks only configured
   matching statements; historical snapshots stay dated. A `no-matches` result is not evidence
   these numbers were checked.
3. **Update `CHANGELOG.md`** for any user-visible change.
4. **Document drift**: if code must deviate from a canonical doc, add a `// DRIFT: reason` (or
   `# DRIFT: reason`) comment and a matching `DRIFT-LOG.md` entry.

The technical brief has separate publication checks. DocGuard's `generatedStaleness` covers marked
Markdown sections, not rendered PDFs. Update HTML and landing-page snapshot versions together,
rebuild with `scripts/build-brief.py`, review all eight rendered pages, and commit the generated PDF
and hash manifest with the source. Selected fact tests and matching hashes do not prove every sentence.

## Code Conventions

- Python 3.11+, stdlib only — **do not add runtime dependencies**. Integrate external tools by shelling
  out (see `src/websec_validator/scanners.py`), never by importing.
- Add a recon dimension by dropping a module in `src/websec_validator/extractors/` and appending it to
  `REGISTRY` in `src/websec_validator/extractors/__init__.py`. One extractor must never crash the whole run (wrap in the
  registry driver's try/except, as existing extractors do).
- Keep recon **read-only and offline**; keep dynamic write probes **localhost-only**. These are
  security invariants, not preferences — see `docs-canonical/SECURITY.md`.
- Derive `__version__` from package metadata (already wired in `__init__.py`); the single source of
  truth for the version is `pyproject.toml`.

## File Change Rules

- Changes to >3 files warrant a short plan first.
- New extractors/probes need a matching test (`tests/test_recon.py` or `tests/test_pentest_regressions.py`).
- New shelled-out tools must degrade gracefully when absent (detected, reported, never hard-fail).
- Never add a runtime dependency without explicit justification.
- Documentation changes must pass `docguard guard` before commit.
- Never commit without explicit approval.

**Scheduled agents.** The plan-first and approval rules above are for interactive sessions with a
maintainer present. A scheduled agent (Jules) has nobody to ask, so `.jules/RULES.md` replaces them:
one preflight-assigned target per run, at most one pull request (the pull request *is* the approval
request), and never a question — decide pessimistically or stop and summarize.

## Automated agents (Jules, Dependabot, and any other bot opening PRs)

This repo receives agent-authored PRs continuously. Follow these rules or the PR will be closed
automatically by `.github/workflows/bot-triage.yml`. For Jules the policy is
`.github/scripts/jules_policy.py` and the routines it runs are in `.jules/` (start at
`.jules/RULES.md`).

**Before opening a PR, search open AND closed PRs for the same change.** One failing test produced
79 open PRs here across two months, ~27 of them the same one-line edit worded differently each time.
Duplicates are detected by routine tag (`[jules:<routine>] <target>`) or by the identifying set of
changed files, not by title, so rewording does not help. Work closed unmerged in the last 60 days is
not re-proposed, and at most five Jules PRs wait for review at once.

**Only open a PR for a genuinely new finding, backed by evidence:**
- a defect → a failing test that demonstrates it
- a false positive → the input that triggers it, plus the expected output
- a performance claim → a measurement on a real workload

**If the test suite fails for you but CI is green, the difference is your environment, not the code.**
Say so in an issue rather than opening a PR. This was the exact cause of the 27-PR cluster: the suite
was not hermetic against a global `core.hooksPath`, which agent sandboxes set and GitHub runners do
not — so CI could never reproduce or confirm the fix. That defect is fixed (bug-217) and CI now has a
`hermeticity` job that manufactures the hostile config, so a real regression fails there.

**What merges without a human** (`.github/scripts/triage.py` is the authority):
- user docs: `README.md` and `docs/**/*.md`, except `docs/security-review/` (design intent in
  `docs-canonical/`, the contracts in `specs/` and evidence records always get a human)
- test changes that are **purely additive** — a diff that deletes or rewrites an existing assertion
  is a change to the detection contract and always gets a human
- dependabot patch/minor bumps confined to its own ecosystems' paths

**What never merges automatically:** anything under `src/`, `.github/`, `.jules/`, packaging files,
instruction files (`AGENTS.md`, `CLAUDE.md`), binaries, or any major version bump.

**Automation never mentions an agent by handle.** With Jules' Reactive Mode on, a mention is an
instruction; a closed PR is not one to act on.

**Do not record the test count in documentation.** The suite size is not a documented fact: it
changes with every test-adding PR, so a count in a doc makes every such PR edit the same line and
conflict with every other one. Here that produced three open PRs that did nothing but re-sync it.
CI derives the floor itself (below).

**Never make a PR pass by removing coverage.** A deleted or gutted test makes this suite greener
*and* faster, so nothing else catches it. The floor is derived at CI time by counting the base
commit's suite — there is no `MIN_TESTS` to edit, and none should be reintroduced: a stored
counter is a shared number every branch adding tests must bump, and two branches that each add
the same count bump it identically and merge cleanly while being jointly wrong. If a removal is
genuinely correct, put a `Test-Removal: <reason>` trailer on the commit so the drop is recorded
in the history rather than hidden.
