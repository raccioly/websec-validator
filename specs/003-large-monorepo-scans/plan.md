# Implementation Plan: Large monorepo scans

**Branch**: `perf/large-monorepo-scan` | **Spec**: [spec.md](spec.md)

## Summary

First make the same scan faster with no change in results. Then change what a scoped scan reads and reports, and correct the Spring Security and agent-shell checks.

## Technical Context

Python 3.11 or later, standard library only. The scan is a list of extractors over one `RepoContext`.

## Design decisions

| Decision | Choice | Rejected alternative |
|---|---|---|
| Repeated path checks | Keep the full check for the first read. For a repeated read, one `lstat` must show the same regular file (device and inode) under the same exclusions. A symlink always gets the full check. | No check for cached text. It is safe because it does no input or output, but an existing test requires that a retargeted alias stops being readable. |
| Source budget | One fixed ceiling of 512 MiB. The budget is a limit, not an allocation, so small repositories do not use more memory. | A value computed for each repository. It would change the scope digest whenever the repository grows. |
| Regular expressions | Test for the literals that a pattern needs before the search. The literals come from the compiled pattern, so a detector and its filter cannot differ. A pattern without such literals is not filtered. | Worker processes. Each worker would need the shared read limits and records, and CI runners have few cores. The literal test saves more time, and one core is enough. |
| Undecided routes | One ledger finding for each service, with the routes and files as members. | The existing `clusters` view. It does not lower the number of findings. |
| Changed files | A flag, `--only-changed`, that uses the `--diff` ref. | A shell loop in the documentation. It fails on spaces, deleted files and an empty change. |

## Constitution Check

- No runtime dependency, no network use, read-only: kept.
- No finding lost without an explanation: `SC-002` and `SC-003`.
- Existing assertions stay as they are.

## Project Structure

Source: `src/websec_validator/extractors/base.py`, `syntax.py`, `prefilter.py` (new), `hygiene*.py`, `authz.py`, `routes.py`, `spring_security.py`, `jvm.py`, and `cli.py`, `findings.py`, `baseline.py`, `coverage.py`, `openapi.py`. Tests: `tests/test_large_monorepo_*.py`. Benchmark: `scripts/generate-large-repo.py`.
