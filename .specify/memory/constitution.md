# websec-validator Constitution

This file holds the development rules for this repository. Spec Kit reads it at every
`/speckit-plan` Constitution Check. It is not the `CONSTITUTION.md` that `websec run` writes for a
scanned target: that file lists the security invariants of the target app.

Every rule here is already stated in a committed source. The source is named under each principle.
When a rule changes, change the source and this file in the same pull request.

## Core Principles

### I. Read-only and offline by default

Recon reads the target and never executes target code. The core pass runs with no LLM, no server and
no running application. External scanners are shelled out, never imported, and run only with
`--scan`. Network use and dynamic write probes are opt-in. Write probes stay localhost-only and run
only against a test instance that the operator owns. These are security invariants, not preferences.

Source: `docs-canonical/SECURITY.md`, AGENTS.md "Code Conventions".

### II. Standard library only

The package uses Python 3.11+ and the standard library only. It has zero runtime dependencies.
A new runtime dependency needs explicit justification and maintainer approval.
`tests/test_runtime_dependencies.py` enforces this rule.

Source: AGENTS.md "Code Conventions" and "File Change Rules", spec 002 FR-014.

### III. Degrade, never crash

One extractor must never crash the whole run. A shelled-out tool that is absent is detected and
reported, and never causes a hard failure. A check that did not complete is a coverage gap, not a
pass: `websec run` and `websec gate` exit `3` for it, and keep `0`, `1` and `2` for clean, findings
and usage errors.

Source: AGENTS.md "Code Conventions" and "File Change Rules", `docs/reference/cli.md` "Exit codes".

### IV. Evidence before claims

A new extractor or probe ships with a matching test. A pull request from an agent shows evidence:
a failing test for a defect, the triggering input and expected output for a false positive, or a
measurement on a real workload for a performance claim. A fix counts as verified only with evidence
bound to the build that it fixed.

Source: AGENTS.md "File Change Rules" and "Automated agents", spec 001 FR-004.

### V. Coverage never goes down

Never make a pull request pass by removing coverage. CI derives the test floor from the base commit;
no stored test count exists, and none is added back. A test removal that is correct carries a
`Test-Removal: <reason>` commit trailer. Documentation does not record the test count.

Source: AGENTS.md "Automated agents", spec 001 FR-006 and SC-001.

## Documentation and Drift

This project follows Canonical-Driven Development. `docs-canonical/` holds the design intent.
Code that must deviate from a canonical doc carries a `# DRIFT: reason` comment and a matching
`DRIFT-LOG.md` entry. A user-visible change updates `CHANGELOG.md`. Documentation changes pass
`docguard guard` before commit. A change that alters a tracked figure updates every doc that states
it in the same pull request.

Source: AGENTS.md "AI Agent Workflow" and "File Change Rules".

## Development Workflow

- A feature starts as a spec under `specs/###-feature/` (`spec.md`, then `plan.md` and `tasks.md`)
  before implementation.
- A change to more than three files gets a short plan first.
- Every change lands through a pull request. Interactive sessions commit only with maintainer
  approval. Scheduled agents follow `.jules/RULES.md`, where the pull request is the approval request.
- `.github/scripts/triage.py` decides what merges without a human. Changes under `src/`, `.github/`,
  `.jules/`, packaging files and instruction files always get a human review.
- The version has one source of truth: `pyproject.toml`. Releases go through the release workflows,
  not by hand.

Source: AGENTS.md "File Change Rules", "Scheduled agents" and "Automated agents".

## Governance

This constitution sits under AGENTS.md: when the two disagree, AGENTS.md wins and this file is fixed
in the same pull request. An amendment is a pull request that changes both this file and the named
source, and it gets a human review because both are instruction files. The version below follows
semantic versioning: MAJOR removes or redefines a principle, MINOR adds one, PATCH clarifies wording.

**Version**: 1.0.0 | **Ratified**: 2026-12-15 | **Last Amended**: 2026-12-15
