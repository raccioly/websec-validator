# Using websec-validator in a monorepo

This guide is for repositories that hold several services or packages: npm/pnpm/Yarn workspaces,
Turborepo or Nx layouts, a Python backend next to a Next.js frontend, or a set of Rust crates. It
covers how websec draws service boundaries, what changes when you run websec on a subdirectory
instead of the root, and how to split CI per service without losing coverage.

**Short version:** run from the repository root, scope non-product packages with `.websec-ignore`
or `--exclude`, and keep a root run even if you also gate per service.

## How websec sees a monorepo

### Service boundaries come from the nearest manifest

During the stack pass, every product manifest in the tree defines a service rooted at its
directory. The recognized manifests are:

`package.json`, `pyproject.toml`, `requirements*.txt`, `setup.py`, `Pipfile`, `pom.xml`,
`build.gradle`, `build.gradle.kts`, `go.mod`, `Gemfile`, `composer.json`, `Cargo.toml`,
`Package.swift`, `CMakeLists.txt`, `sfdx-project.json` (Salesforce DX), `mule-artifact.json`
(MuleSoft) and `*.csproj`.

A file belongs to the **deepest** service root that contains it. The repository root (`.`) is
always a service, so files outside any nested manifest fall back to it. websec leaves manifests
under test, example or fixture paths out of the inventory. Two cases are exceptions: you pass
`--include-fixtures`, or the repository has no product manifest at all.

websec writes the inventory to `FACTS.json` → `stack.service_inventory` and `coverage.json` →
`service_inventory`. Example from a small synthetic workspace:

```json
[
  {"id": ".",               "manifests": ["package.json"],                     "frameworks": []},
  {"id": "apps/web",        "manifests": ["apps/web/package.json"],            "frameworks": ["next", "react"]},
  {"id": "services/api",    "manifests": ["services/api/package.json"],        "frameworks": ["express"], "datastores": ["dynamodb"]},
  {"id": "services/worker", "manifests": ["services/worker/requirements.txt"], "frameworks": ["flask"]}
]
```

`FACTS.json` → `stack.monorepo` is `true` when there is more than one service, or when the root has
a `pnpm-workspace.yaml`, `lerna.json`, `nx.json` or `turbo.json`.

websec attributes route, access-control, sink and cookie evidence to a service through these
boundaries. This keeps each service's route and datastore evidence separate. The stack extractor
records its own caveat: boundaries are **approximate**, and a declared dependency does not prove
installation or deployment.

> [!NOTE]
> A language whose build file is not on that list does not form a service. In a workspace with an
> Elixir app (`mix.exs`), those files fall under the nearest enclosing service and websec does not
> analyze them. They appear in `coverage.json` → `files.unanalyzed_languages`. See
> [language support](../reference/languages.md).

### Repository-wide signals

Some browser-hardening checks treat a control found **anywhere** in the repository as present.
Examples are a clickjacking guard (`X-Frame-Options`, CSP `frame-ancestors`, helmet frameguard) and
CSRF token plumbing. So in a monorepo, a guard in one app can hide its absence in another. Verify
those controls per deployed app, ideally against the live response headers.

### Workspace package names

websec collects the `name` of every `package.json` and `pyproject.toml` in the repository. These
names feed the opt-in dependency-existence check. With `--network`, websec **suppresses offline,
before any request**, the names your repository publishes itself. So websec never sends an internal
workspace package to a public registry. websec does not treat `workspace:`, `file:`, `link:`,
`portal:`, `catalog:` and `npm:` specs as public registry declarations. The names come from
manifests. They are not a resolved workspace dependency graph. Preview exactly what websec would
send:

```bash
websec run . --network-dry-run
```

### Rust workspaces

Each `Cargo.toml` is a manifest boundary, so each crate directory in a Cargo workspace becomes its
own service in the inventory. websec does not read the `[workspace]` members table. Rust code gets
the named-check profile only (explicit `reqwest` invalid-certificate acceptance). Run
`websec capabilities` to see its limits.

## Next.js header gap

websec reads every `next.config.js`, `next.config.mjs` and `next.config.ts` in the tree, not only
the root one. So `packages/web/next.config.ts` is not invisible. For each one:

| Config | Finding |
|---|---|
| no `headers()` block | MEDIUM `nextjs-no-security-headers` (attack class `missing-csp`) |
| `headers()` present but missing CSP or `X-Frame-Options`/`frame-ancestors` | LOW `nextjs-partial-security-headers` |

A static read cannot see your CDN or edge. If headers are set upstream, confirm that against the
live response. Then record a dated `fingerprint:` acknowledgement whose reason names where the
headers are configured. See [triage and suppression](triage-and-suppression.md).

## Root run vs subdirectory run

If you point websec at a subdirectory, that directory is the only thing the run sees:

| | `websec run .` (root) | `websec run services/api` (subdirectory) |
|---|---|---|
| Service inventory | every service | only manifests under `services/api/` |
| Finding locations | relative to the repository root | relative to `services/api/` |
| `.websec-ignore` read | `./.websec-ignore` | `services/api/.websec-ignore` only. The root file is **not** applied. |
| Shared code in sibling packages | read | not read. Evidence in `packages/shared/` is invisible. |
| `--diff <ref>` | works | works; changes outside `services/api/` are ignored |
| `websec gate` (working-tree default) | works | works; only changes under `services/api/` are analyzed |

Since 0.22.0, `--diff` and the working-tree default of `websec gate` translate Git's
repository-relative paths into paths relative to the target. They ignore changes outside the target,
because no finding of that run can be there. `diff-scope.json` records the target's position in the
repository as `repo_prefix` (`services/api/` here, empty at the root). Earlier releases compared the
two paths unconverted. So a subdirectory `--diff` gate classed every finding as untouched.

### Narrowing analysis with `--only`

`--only` narrows what websec reports, and which files most detectors read. The walk still covers the
full tree, so stack detection, ignore policy and fixture classification stay the same. Checks that
need the rest of the repository still read it: route maps, authorization guards, and claims such as
"no CSP" or "this masker has no caller" (since 0.29.0). It takes file or directory paths relative to
the target:

```bash
websec run . --only services/api/src/routes.js --only services/api/src/auth.js
websec run . --only services/api
```

A directory selects every analyzable file below it, on whole path components: `services/api`
does not select `services/api2/`. Suppose a requested path selected no analyzable file (absent,
excluded, empty, or an unsupported language). Then websec lists it under `FACTS.json` →
`analysis_scope.missed` and reports a `scope_missed` coverage gap. If no entry selected
anything, the banner reads **REQUESTED SCOPE NOT ANALYZED**.

A narrowed run reports only findings that belong to the selected files. It counts the other findings
and routes in `findings-ledger.json` → `outside_scope` and in a `scope_narrowed` coverage gap.

### Excluding packages

To leave packages out of a root run:

```bash
websec run . --exclude 'packages/legacy-admin/**' --exclude 'tools/**'
```

`--exclude` keeps a path out of recon and the static scanners. For committed, reviewable scoping,
put the same directories in the root `.websec-ignore` instead (websec drops and counts the
findings). `websec init` searches four directory levels deep. So it proposes nested harnesses such
as `backend/capacity-test/` or `services/api/tests/` with their file counts.

## CI for a large repository

Use one job for each pull request and one job for each day. Both need the full history, so that Git
can compare with the base branch.

| Job | Command | What it answers |
|---|---|---|
| Pull request | `websec run . --diff "origin/$BASE_BRANCH" --only-changed --fail-on high --require-complete --out websec-out` | Do the changed files have a problem? |
| Daily, default branch | `websec run . --baseline websec.baseline.json --fail-on high --require-complete --out websec-out` | Is there anything new in the whole repository? |

Make the baseline from a full run, review it, and commit it:

```bash
websec run . --require-complete --out websec-out
websec baseline write --from websec-out/latest/findings-ledger.json --out websec.baseline.json
```

When the baseline is in the repository, add `--baseline websec.baseline.json` to the pull request job
too. Then only new, changed and reopened findings in the changed files fail the job. Without a baseline, an
accepted finding in a changed file also fails it.

### How the options work together

| Options | Files analyzed | Findings reported | Time |
|---|---|---|---|
| `--diff REF` | all | all; findings in changed files have a tag, and only those count for `--fail-on` | full scan |
| `--diff REF --only-changed` | changed files, plus the guards and routes of the repository | only those of the changed files | short |
| `--only PATH` | selected paths, plus the guards and routes of the repository | only those of the selected paths | short |
| `--baseline FILE` | all | all; only new, changed and reopened findings count for `--fail-on` | full scan |
| `--baseline FILE` with `--only` or `--only-changed` | as above | as above. A baseline finding outside the selection is **not evaluated**. It is never "no longer observed" | short |

- `--only-changed` needs `--diff`. If Git cannot list the changes, websec stops with exit `2`. It
  does not start a full scan. If no file changed, websec analyzes nothing and says so.
- `websec baseline write` refuses a ledger from a narrowed run, because the findings of the other
  files are not in it.
- Do not upload the SARIF of a narrowed run to Code Scanning under the category of the full run. Code
  Scanning would close the alerts of the files that were not analyzed.

### What the pull request job does not find

- A change in a security configuration that leaves a route in an **unchanged** file open.
- Findings about the whole repository, for example "no HSTS header".

The daily job finds both. For a pull request that changes a shared security library, run the full scan.

### If the scan is partial

The output starts with `PARTIAL SCAN` when websec did not read all files. The message gives the exact
option and value, for example `--max-source-bytes 704M`. Until you run it again, findings are missing,
and routes whose guard was not read are undecided. The default limit is 512 MiB (64 MiB before 0.29.0).

A file over 2 MB is not read, whatever the limit is. The message names it. With `--require-complete`,
such a file fails each run, also a narrowed one. If the file is generated, exclude it: `--exclude report/graph.html`.

If OWASP Noir is installed, it scans the whole tree in every run, also with `--only`. It is optional. Use
Noir 1.1.0 or later for a large repository. The websec Docker image has Noir 1.0.0, which is much slower.

### Measured times

GitHub `ubuntu-latest` runner with 4 cores, repository from `scripts/generate-large-repo.py` (more than
11,000 files, 90 MB of source), pull request of 30 files:

| Scan | 0.28.0 | 0.29.0 | 0.29.0 with Noir 1.1.0 | 0.29.0 with Noir 1.0.0 |
|---|---|---|---|---|
| Pull request | 399 s, partial (`--diff`) | 35 s | 41 s | 166 s |
| Full | 807 s | 180 s | 185 s | not measured on 4 cores |

With 2 cores, the pull request scan takes 44 s, or 75 s with Noir 1.1.0. The scan used about 600 MB of memory.

### Many services that share one security library

websec follows Maven and Gradle dependencies between the modules of the repository, also through a
parent POM or another library. A `SecurityFilterChain` in the shared library covers each service that
has the library on its classpath. These rules apply:

- The chain of the service comes before the chain of a library.
- websec reads `@Profile` and `@ConditionalOnProperty` against `application.yml` or
  `application.properties` of the service. An open chain for local development does not make the
  production routes public.
- A route that a chain opens with `permitAll()` is still reported.
- When websec cannot decide, it reports one LOW-confidence finding for the service. The finding lists
  the routes in `members`. A service with three undecided routes or fewer keeps one finding for each route.

## CI: one gate or one job per service

**One root job** is the simplest correct setup. It sees cross-service evidence and applies one
`.websec-ignore`:

```bash
websec run . --diff origin/main --fail-on high --require-complete
```

**A job per service** gives each team its own report and threshold. Give each job its own output
directory and `.websec-ignore`. Gate it on a stored per-service baseline or, in PR mode, with
`--diff`:

```bash
for svc in services/api services/worker apps/web; do
  name=$(basename "$svc")
  websec run "$svc" --out "websec-out/$name" --require-complete \
    --fail-on high --baseline "baselines/$name/findings-ledger.json"
done
```

This loop runs every service, but its exit status is only the last service's. In a real job,
collect each exit code and fail at the end. In a CI matrix, the same command runs once per matrix
entry. Subdirectory jobs do not see code in sibling packages, so keep a periodic root run as well.
See
[GitHub Actions](ci/github-actions.md) and [other CI](ci/other-ci.md) for workflow syntax.

## See also

- [Adopting websec in an existing project](existing-projects.md)
- [Triage and suppression](triage-and-suppression.md)
- [CLI reference](../reference/cli.md)
- [Methodology](../METHODOLOGY.md)
