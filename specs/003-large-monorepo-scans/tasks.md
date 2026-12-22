# Tasks: Large monorepo scans

## Phase 1 - Same results, less time (US4)

- [x] T001 Generate a repeatable large repository in `scripts/generate-large-repo.py`
- [x] T002 Check repeated reads with one `lstat` in `src/websec_validator/extractors/base.py` (FR-006)
- [x] T003 Index file patterns and reuse derived text in `base.py`, `syntax.py` and `jvm.py`
- [x] T004 Skip searches that cannot match in `extractors/prefilter.py` (FR-007)
- [x] T005 Prove an identical ledger against 0.28.0 (SC-003)

## Phase 2 - Complete scan or a clear warning (US2)

- [x] T006 Raise the ceiling and compute the recommended value (FR-004)
- [x] T007 Report read failures instead of parse errors in `openapi.py` and `extractors/profiles.py` (FR-005)

## Phase 3 - Scoped scan (US1)

- [x] T008 Limit routes and configuration findings to the selection (FR-001)
- [x] T009 Read authentication evidence from the whole service (FR-002)
- [x] T010 Add `--only-changed` and the Action inputs (FR-003)
- [x] T011 Separate "not evaluated" from "no longer observed" in `baseline.py` (FR-011)

## Phase 4 - Fewer wrong leads (US3)

- [x] T012 Resolve module dependencies, parent POMs, chain conditions, chain order and constant matchers in `jvm_build.py`, `jvm_conditions.py` and `spring_security.py` (FR-008)
- [x] T013 Group undecided routes for each service (FR-009)
- [x] T014 Ignore numeric parameters in the agent-shell check (FR-010)

## Phase 5 - Documentation and proof

- [x] T015 Document the large repository setup in the README, the guides and `action.yml` (FR-012)
- [x] T016 Compare old and new results on the reference repositories (SC-002)
- [x] T017 Measure the generated repository before and after (SC-001)
