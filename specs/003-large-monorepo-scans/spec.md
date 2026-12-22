# Feature Specification: Large monorepo scans

**Spec ID**: `websec.large-monorepo-scans`
**Feature Branch**: `perf/large-monorepo-scan`
**Created**: 2026-12-22
**Status**: Draft. The scope comes from the maintainer's request of 2026-12-22; the maintainer has not reviewed this text yet.
**Input**: A field report from a monorepo of about 15,600 files (mostly Java, about 20 Spring Boot services that share one security library). A pull request that changes 26 files takes about 20 minutes in CI.

## Verified findings

Each point was reproduced on version 0.28.0 before any code changed, on trees from `scripts/generate-large-repo.py` and on small fixtures.

| # | Point | Reproduced | Cause |
|---|---|---|---|
| V1 | `--only` reads and reports most of the repository | Yes | Routes come from the whole tree, but authentication evidence comes from the selected files only. The source-hygiene pass reads the whole tree. |
| V2 | The 64 MiB source budget weakens a large scan without a clear warning | Yes | The limit is fixed. A file over the budget reads as empty text. |
| V3 | The scan is slow | Yes | About 550 patterns search every position of every file. The comment-free text cache holds 1,024 files, so a larger tree gets no reuse. Each cached read resolves the path again. |
| V4 | False `missing-auth` with a shared Spring Security library | Partly | A direct dependency on the library already worked. A dependency through another module or a parent POM did not. |
| V5 | False finding on a numeric process-group argument | Yes | Any parameter name in the command counted as model input, whatever its type. |
| V6 | Mobile manifests fail to parse | Yes, and still present in 0.28.0 | Same cause as V2: the parser received empty text. The manifests are valid. |
| V7 | `--diff` is easy to misunderstand | Yes | The documentation has no setup for a large repository. A baseline marks every finding outside `--only` as no longer observed. |
| V8 | Found during the review: a service with its own `permitAll()` chain is reported as guarded when it also depends on the shared library | Yes | Chains were applied in file order, so the chain of the library came first. |

## User Scenarios & Testing

### User Story 1 - Fast and correct pull request scan (Priority: P1)

A developer opens a pull request that changes about 30 files. CI reports only findings that belong to those files, and it reads the authentication code it needs before it says that a route has none.

**Independent Test**: Scan the changed files of a generated repository with `--only`. Compare the result with a full scan.

1. **Given** a service whose authentication is in a file outside the selection, **When** the selected file is scanned, **Then** the result has no `missing-auth` finding that the full scan does not have.
2. **Given** a selection of files, **When** the scan ends, **Then** each finding with a file belongs to the selection, and the number of findings left out is in the output.
3. **Given** a change that touches no existing file, **When** `--only-changed` runs, **Then** the scan analyzes nothing, says so and does not become a full scan.

### User Story 2 - Complete scan or a clear warning (Priority: P1)

**Independent Test**: Scan a tree that is larger than the budget.

1. **Given** a repository below the ceiling, **When** it is scanned with default options, **Then** every file is read.
2. **Given** a repository above the ceiling, **When** it is scanned, **Then** the first lines of the output give the number of unread files and the exact flag and value to use.
3. **Given** a file that was not read, **When** a check needs it, **Then** the check reports the read failure and not a parse error.

### User Story 3 - Fewer wrong leads on Spring services (Priority: P2)

**Independent Test**: A multi-module fixture with direct, transitive, parent POM, open and unprotected services.

1. **Given** an auto-configured `anyRequest().authenticated()` chain that reaches a service through another module, **Then** its routes are guarded.
2. **Given** a service with `permitAll()`, **Then** its routes are reported, also when it depends on the shared library.
3. **Given** a service whose effective chain cannot be decided, **Then** the ledger has one finding for the service, with every route and handler file in it.

### User Story 4 - Faster full scan (Priority: P2)

**Independent Test**: The performance changes give the same facts as version 0.28.0 on the same tree.

### Edge Cases

- A symlink that changes its target after the first read must be checked again.
- A file replaced during the scan must not open outside the repository.
- A baseline from a full scan must stay usable with a scoped scan.
- A baseline written from a scoped scan would mark all other findings as new later.

## Requirements

### Functional Requirements

- **FR-001**: With `--only`, the report MUST contain only findings that belong to the selection, and MUST disclose how many it left out.
- **FR-002**: Authentication evidence MUST come from the whole service, whatever the selection.
- **FR-003**: `--only-changed` MUST narrow the analysis to the files that changed against the `--diff` ref. An unusable ref MUST be an error, and an empty change MUST NOT become a full scan.
- **FR-004**: The default source budget MUST cover repositories up to 512 MiB of source. Above it, the output MUST start with the flag and value that complete the scan.
- **FR-005**: A check that did not get its input MUST give the read failure as the cause.
- **FR-006**: A repeated read MUST detect a changed symlink, a replaced file and a new exclusion without resolving the full path again.
- **FR-007**: A search MUST be skipped only when the text cannot contain a match.
- **FR-008**: Spring Security chains MUST resolve through module dependencies and parent POMs. A chain in the service itself MUST take precedence over a library chain. A chain that `@Profile` or `@ConditionalOnProperty` switches off in the base configuration of the service MUST NOT decide a route. A chain whose path scope cannot be computed MUST NOT decide a route outside that scope.
- **FR-009**: Undecided routes MUST be grouped into one finding for each service. The group MUST keep every handler file, so that `--diff`, `--only`, acknowledgements and baselines still apply to each route.
- **FR-010**: A shell command built only from numeric parameters MUST NOT be reported as a command chosen by the model.
- **FR-011**: With `--only`, a baseline entry outside the selection MUST be reported as not evaluated. `baseline write` MUST refuse a scoped ledger.
- **FR-012**: The README and the GitHub Action MUST document one setup for pull requests and one for the daily full scan.
- **FR-013**: A baseline MUST accept as many findings of one identity as it holds. One more, or one that is more severe, MUST count for the gate.

## Success Criteria

- **SC-001**: On the generated repository (more than 11,000 files), a 30-file pull request scan ends in less than 2 minutes on one core.
- **SC-002**: Every finding of 0.28.0 on the reference repositories is still present, or its removal is explained by a requirement above.
- **SC-003**: The performance changes alone give an identical ledger.

## Assumptions

- The tool stays offline and read-only, with no runtime dependencies.
- A chain that is active only through configuration outside the repository stays undecided.
