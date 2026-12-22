# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

Large repositories. Migration: a full scan now reads up to 512 MiB of source (64 MiB before), so a repository that had an incomplete scan can show more findings the first time. Write the baseline again after the update.

### Added

- **`websec run --only-changed`.** Narrows the analysis to the files that changed versus the `--diff` ref. This is the pull-request mode for a large repository. If Git cannot list the changes, websec exits `2`; it never starts a full scan instead. The GitHub Action gains `only-changed`, `only`, `exclude` and `max-source-bytes`.
- **"Use in CI for a large repository"** in the README, with one setup for pull requests and one for the daily full scan. The monorepo guide explains how `--only`, `--diff` and `--baseline` work together.

### Changed

- **A large scan takes about one quarter of the time**, with the same results (807 s before and 180 s now on a GitHub runner, for a generated repository of 11,000 files; a pull request of 30 files takes 35 s with `--only-changed`): a repeated read is checked with one `lstat`, a search is skipped when the text cannot contain a match, and Noir runs at the same time as the other checks.
- **The default source limit is 512 MiB** (64 MiB before) and the file limit is 50,000 (12,000 before). When a scan is still partial, the output starts with `PARTIAL SCAN` and the exact option and value that complete it, or with the name of each file that is over the size limit for one file.
- **`--only` reports only findings of the selected files**, and counts the others in `outside_scope`. Guards, routes and "nowhere in the repository" checks still read the whole tree, so a narrowed run no longer reports a missing guard that is in an unselected file. `--baseline` with `--only` reports a finding outside the selection as not evaluated, and `websec baseline write` refuses the ledger of a narrowed run.
- **Undecided Spring routes are one finding for each service** (`central-auth-unresolved`, LOW confidence, four routes or more). `members` lists each route. A route that is really open keeps its own finding. A baseline that already has all routes of a group keeps the group unchanged. A route that leaves a known group (`--only`, or because other routes were fixed) is also known.
- **Spec Kit adopted in full.** `.specify/` (templates, scripts and workflow for Claude Code and Codex) is now committed, with a project constitution in `.specify/memory/constitution.md`. Each of its rules names the committed source that already states it. New features start with `/speckit-specify`, `/speckit-plan` and `/speckit-tasks`. This changes how the repository is developed, not the CLI.
- **Spec traceability.** Tests that verify a spec requirement now say so with `@req`, and the code that implements spec 001 carries `@implements`, so DocGuard can follow each requirement to its evidence. A new test checks that the package declares no runtime dependencies and that runtime code imports only the standard library.

### Fixed

- **An unchanged repository no longer fails its own baseline.** Two findings in one file can have the same identity. The baseline kept one of them, so the other was "new" in each run. The baseline now stores how many it accepts (`occurrences`). Write the baseline again to use this.
- **False `missing-auth` for services that share a Spring Security library.** websec now follows transitive Maven and Gradle dependencies, parent POMs and shared Gradle blocks. It evaluates `@Profile` and `@ConditionalOnProperty`, so an open chain for local development no longer makes production routes public. It resolves `securityMatcher(CONSTANT + "**")`, so an open internal chain no longer covers the whole service. It tries chains in the order that Spring uses, so an open chain in a service is no longer hidden by the library.
- **False CRITICAL `agent-shell-inherits-environment`** when only a number reaches the shell command, for example `"kill -9 -" + pgid` with `long pgid`.
- **`AndroidManifest.xml`, `Info.plist` and `package.json` that were not read** no longer show a parse error. The coverage report gives the real cause. An `openapi` extractor error also gives its cause.

## [0.28.0] — 2026-12-15

Migration: only if a script calls `websec init --claimspec`. It now exits `2` and writes nothing; keep acknowledgements in `.websec-ignore`. Nothing else changes.

### Removed

- **BREAKING: `websec init --claimspec` (claimspec `ignore` export).** TestGuard 0.19.0 removed the `fingerprint` kind from the claimspec v1 `ignore` schema, and the spec now says that an ignore entry never excuses a known finding. Every document websec wrote has been rejected since then. The claimspec `baseline` kind has no reason or expiry, so nothing can hold a reviewed acknowledgement without loss. The flag now exits `2` with an explanation. `findings.to_claimspec_ignore()` and its round-trip tests are removed. Acknowledgements stay in `.websec-ignore`. The claimspec `calibration` export (`websec calibrate --claimspec`) is unchanged.

### Changed

- **American English in user-facing text.** Help text, finding details, remediation text and the docs now use American spelling (`analyzed`, `behavior`, `defense`, `canceled` …). Finding identity is unchanged: fingerprints exclude titles and details, and baseline states do not compare text. One quoted regulation (EU DORA, "finalised") and the MCP `notifications/cancelled` method name keep their original spelling.
- **Python 3.14 is listed in the package classifiers.** CI and the Docker image already ran on it.
- **DocGuard 0.53.0.** `.docguard.json` uses config schema 0.6 and pins the nine validators that newer DocGuard releases added, so the repository again inherits no defaults.

### Fixed

- **Docs that no longer matched the code.** The MCP HTTP server has no default root: without `--allow-root` it refuses to start. `WEBSEC_HOOK_SCAN` defaults to a dependency scan on pre-push. There are 12 named profiles (not 9), 85 attack classes (not 73) and 23 probe scripts. Scanner lists now name all 11 registry entries. `--baseline` accepts the compact `websec.baseline.json` everywhere it is documented. The 0.14.0 migration page warns that its exit codes predate 0.17.0. The upgrade guide lists 0.23.0 to 0.28.0, and the translations are updated to match.
- **CI test floor on pull requests.** A `Test-Removal:` trailer was read only from the commit under test, which on a pull request is GitHub's merge commit, so a declared removal could never pass. The check now reads the pull request's own commits.

## [0.27.1] — 2026-12-15

### Fixed

- **Semgrep `--config auto` compatibility (`scanners.py`)**: removed `--metrics=off` so Semgrep 1.186+ runs `--config auto` without exiting `2` (`Cannot create auto config when metrics are off`).
- **`weak-password-hash` false positives on random & submitted reset tokens (`crypto_usage.py`)**: resolved single-assignment `randomBytes(...)` locals in `_nonce_argument` and exempted token/nonce/otp/digest-named arguments (including verify-side `formData.get("token")` lookups) via `_token_digest_argument` while keeping password-named compounds and renamed password variables flagged.
- **SSTI word boundary, separator-anchored ReDoS literals, and sink span cap (`surface.py`)**: added `\b` before the `ssti` callee alternation so `getTemplate()` / `upsertTemplate()` no longer fire; exempted separator-anchored static regex literals (`/^[a-z]{2}(?:-[a-z]+)+-\d+$/`, `/^\{...(?:\.[a-z0-9][a-z0-9-]*)+...\}$/`) and labeled genuine static nested-quantifier literals accurately rather than `"dynamic expression"`; raised sink scan caps from 400 to 4000 chars so multi-line SQL/exec calls are not dropped.
- **`upload-matrix.sh` stored-URL extraction**: printed the validated same-origin URL before exiting `0` so stored-upload checks run instead of failing with an empty URL.
- **Per-route resilience and skip reporting in `dynamic.py`**: validated base target URLs up front, caught malformed/policy-skipped routes inside each probe loop instead of aborting the whole run, and recorded explicit `skipped` entries + `not-tested` reasons when `write_auth_enforcement` / `forged_token_bypass` skip non-localhost write targets.
- **Private pip direct URLs (`dependencies.py`)**: skipped PEP 508 `name @ url` lines before queuing PyPI existence lookups.
- **Python TLS `verify=False` AST detection (`transport_security.py`)**: replaced the 300-char regex window with Python AST callee/attribute matching tracking bound `Session`/`Client`/`ClientSession`/`PoolManager` instances, `.verify = False`, and chained constructors (`requests.Session().get(...)`), plus a same-line fallback for syntax-error files, while excluding `jwt.decode` / `gpg.verify_file` / unrelated `parse(..., verify=False)`.
- **Proxy, install, probe transport, config-filter, Action summary, and file mode polish**: restored system proxy handling in `registry.py`; allowed symlinked parent directories (e.g. dotfile-managed `~/.claude`) in `install --user` while still refusing leaf symlinks; restored `0644` permissions on new `install` and `baseline write` files; blocked `-w @file` and non-temp `-o`/`-D` paths alongside non-temp `-F @file` uploads in `probes/_lib.py`; restored `*.config.*` non-runtime config filtering while preserving suffixed runtime configs (`auth.config.ts`, `firebase-admin.config.ts`, etc.); added strict `schemas/baseline.schema.json`, docs links, and fault-isolated `$GITHUB_STEP_SUMMARY` writing in `scripts/run-action.py`.

## [0.27.0] — 2026-12-14

### Added

- **Committable compact baseline (`websec baseline write`)**: projects a `findings-ledger.json` into a deterministic, sorted, evidence-free `websec.baseline.json` stamped with tool version, ruleset digest, and known rules/classes; `--baseline` accepts both full ledgers and compact baselines, and reports ruleset mismatches plus newly added-rule findings (#279).
- **GitHub Action parity and step summary**: added `diff`, `sbom`, and `sarif-import` inputs to `action.yml` / `scripts/run-action.py`, added `websec-summary.md` (`summary-markdown` output) for `$GITHUB_STEP_SUMMARY`, exposed `gate`/`baseline` summary fields on the JSON envelope, and documented no-Docker/no-`git` commit tarball installation (#280).
- Additive detections across existing extractors (keeping extractor count at 22 and sink class count at 17):
  - Disabled TLS certificate verification (`tls-verification`) in `transport_security.py` (`NODE_TLS_REJECT_UNAUTHORIZED=0`, Node `rejectUnauthorized: false`, Go `InsecureSkipVerify: true`, Python `requests`/`httpx`/`aiohttp` `verify=False` and `ssl._create_unverified_context`, scoping away `jwt.decode(..., verify=False)`).
  - Prisma `$queryRawUnsafe`/`$executeRawUnsafe` and Drizzle `sql.raw` with non-static arguments under `sql-injection` in `surface.py`.
  - Next.js `'use server'` exported async Server Actions (`POST` `/_actions/...`) in `routes.py` fallback discovery, honoring test/script/exclude/skip filters.

### Security

- Hardened git, scanner, output, probe, hook, and MCP path/process boundaries: fixed git flag/config injection and `-z` NUL path parsing; enforced symlink/`O_NOFOLLOW`/containment checks on outputs, hook installers, `init-scope`, and offline intelligence caches; restricted dynamic targets and redirects to validated HTTP/HTTPS localhost/explicit-flag URLs with bounded response reads; blocked `curl` `-g` and `@file` reads in probe templates; bound `.local` hostnames in MCP HTTP transport and sanitized SARIF/testplan outputs.
- Hardened `registry.py` and `.github/` automation scripts against proxy-env leakage, unbounded reads/pagination, negative diff-ref injection, truncated PR file comparisons, and missing timeouts.

### Fixed

- Resolved all four circular import cycles (`ARC002`) via leaf modules (`extractors/_catalog.py`, `_ignore_match.py`, `_hooks_store.py`, `fixprompt._data`) and broke linear/quadratic recursion and ReDoS risks across `llm_security.py`, `sql_flow.py`, `django_urls.py`, `surface.py`, `syntax.py`, `assigned_flow.py`, `jvm.py`, and `apex.py`.
- Fixed scanner normalization, gate/agent-hook aggregation, SARIF URI/level compliance, Checkov skip-path regexes, OpenGrep fallback invocation, dependency/authz/IAC/routes/transport/PII extractor edge cases, and half-wired integrations across `probes.py`, `dast_predict.py`, `dast_ingest.py`, `testplan.py`, `attest.py`, `feedback.py`, and `mcp_server.py`.
- Cleaned up leaked temporary directories across test modules and resolved `SPK014` spec cross-reference lint warning.

## [0.26.0] — 2026-12-01

### Added

Seven more source-policy detectors from the field reports. Like the first eight, they run inside the
surface extractor (the extractor count stays 22) and each honors the negative named here.

- **Gateway path check on a client-influenced path** (`forwarded-header-trust`). A gateway or web filter
  that decides on `pathWithinApplication()` while `server.forward-headers-strategy` is `native` or
  `framework` (or a forwarded-header bean without `removeOnly`) and nothing strips `X-Forwarded-*`.
  Kubernetes manifests alone make it a MEDIUM, low-confidence lead (the platform default). (#270)
- **Wildcard authorization exemptions** (`authz-allowlist-wildcard`). An interceptor or filter that passes
  `/v1/me/**`-style patterns (collections, `startsWith` prefixes, `excludePathPatterns`) before its
  authorization decision, cross-checked against the registered routes: HIGH when a mutating route or a
  tenant-key parameter falls under the skip, MEDIUM for read-only routes. Public and static paths are
  ignored. (#271)
- **Tenant header read before the verified claim** (`tenant-header-trust`). `X-Tenant-*`, `X-Org-*`,
  `X-Client-*`, `X-Account-*` read first, with a token claim for the same concept in the same method and no
  comparison between them. Java, Kotlin, JS/TS and Python. (#272)
- **Agent shell tool with the server environment** (`agent-shell-environment`). A model-chosen command run
  through a shell in an agent tool with no explicit environment; names a first-word allowlist and a `$(`-only
  blocklist. CRITICAL when cloud or database credential variables appear in the repo's configuration.
  Argument lists without a shell are not reported. (#273)
- **Regex check before parse** (`canonicalization-mismatch`), low confidence. A security-named method that
  runs a regex over serialized text which the same method or its caller parses afterwards. HIGH when the
  pattern looks like a credential reference. (#274)
- **Local-only deactivation** (`incomplete-deactivation`). Deactivate/disable/suspend/offboard handlers that
  set a flag on an account-like entity with no identity-provider call in the method or one hop away. HIGH
  without a per-request check of the flag, MEDIUM with one. (#275)
- **Kubernetes network segmentation** (`network-segmentation`). Namespace-wide allow-all ingress policies,
  sandbox/executor workloads with no selecting Egress policy (HIGH; generic `runner`/`agent` names are LOW),
  and `0.0.0.0/0` egress whose `except` list omits `169.254.0.0/16`. Text-level, Helm templates included. (#276)

Eight source-hygiene detectors from the field reports. They run inside the surface extractor (the
extractor count stays 22), report a file and line, and each honors the negative named below.

- **Shared HTTP client builder mutated in place** (`shared-client-state`). `defaultHeader`,
  `baseUrl`, `defaultRequest` or a request interceptor called on an injected `RestClient.Builder` /
  `WebClient.Builder` when a singleton builder bean exists. HIGH for a credential-looking header,
  MEDIUM for `baseUrl`. Silent for `clone()`/`mutate()`, `@Scope("prototype")`, local builders and
  modules with no singleton bean (Spring Boot's auto-configured builder is prototype-scoped; the bean must be in the same Maven/Gradle module or one it depends on).
  `RestTemplateBuilder` is immutable and is not reported. (#261)
- **Stored (second-order) SSRF** (`ssrf`). A URL read from a repository entity and fetched
  server-side, with the stored credential escalating it to HIGH. Needs a route that writes the same
  entity from a request body; an allowlist/validation call in the fetch path clears it. (#262)
- **Allowlist checked on a different string** (`ssrf`). A host read from one URI, an outbound request
  built by `resolve`, `urljoin`, `new URL(base, path)` or concatenation. Java, Kotlin, JS/TS, Python.
  Clean when the resolved host is checked again or `//` paths are rejected. (#263)
- **Optional tenant filter** (`bola`). `if (clientId != null) { ... AND client_id = ? }` with no `else`
  and no earlier null guard, in Java, Kotlin, JS/TS and Python. A key that only narrows inside an
  unconditional tenant predicate, a URL query builder and an `else` branch (even after a comment) are clean. CRITICAL when the key arrives as an
  optional request parameter. (#264)
- **Unaudited mutations** (`missing-audit-log`), configuration-driven. An `audit` block in
  `.websec.json` names the sinks and entities; Spring handlers that mutate an entity and reach no sink
  within two calls are reported. Hard deletes get delete-specific handling: never below MEDIUM, one
  level up when the entity cascades (`CascadeType.REMOVE`/`ALL`, `orphanRemoval`, `ON DELETE CASCADE`),
  a soft-delete note, and `audit.destructive: "any"` to cover entities not listed. Without the block the rule is silent and `coverage.json`
  `optional_rules.audit` says "audit rule not configured". Java and Kotlin only. (#265)
- **Credential in the URL sent to analytics** (`analytics-url-leak`). A GA4/GTM tag plus a route or
  URL read carrying `token`, `access_token`, `id_token` or an OAuth `code`. Clean when
  `send_page_view` is false or `page_location` is rewritten; the route must belong to the same web
  app (nearest `package.json`) as the tag. (#266)
- **Fail-open service token filter** (`fail-open-auth`). A filter or interceptor that passes the
  request when the configured expected token is null or blank, while another branch compares a
  request header to it. Clean when it returns 401/500 or a startup assertion exists. (#267)
- **Secret placeholder with a non-empty default** (`insecure-secret-default`). `${NAME:default}` for a
  secret-named property in Java/Kotlin, `application*.yml` and `*.properties`. HIGH for a signing or
  auth secret, MEDIUM otherwise, LOW in `-local`/`-dev`/`-test` profiles, INFO in example files.
  Empty defaults are not reported here; secret *names* (`image-pull-secret`) and placeholders inside a longer string are skipped. (#268)

### Changed

- The technical brief states 91 distinct CWEs (was 77); the ten new classes cite CWE-201/668/598/778
  and the CWEs listed above. PDF and manifest rebuilt.

## [0.25.0] — 2026-11-27

### Added

- `mule` profile for MuleSoft flows and DataWeave: listener routes (fed into the route inventory),
  `<db:sql>` built by concatenation, `<http:request>` URLs built from request data, insecure trust
  stores and deprecated TLS protocols, literal connector credentials (also in `src/main/resources`
  YAML/properties), listeners without TLS, and `readUrl(`/`java!` in DataWeave. A missing in-code
  guard on a Mule listener is a low-confidence lead, because API Manager policies are outside the
  repository. A `mule-application` POM or `mule-artifact.json` makes the service `mule`, not `java`.
  (#250, #249)
- `salesforce-metadata` profile: Flows in system mode, screen input used in a record operation,
  hard-coded record IDs and secret-named literals; Visualforce `escape="false"` and unencoded merge
  fields in `<script>`; `<aura:unescapedHtml>` and LWC manual DOM with `innerHTML`; and every
  `@salesforce/apex/Class.method` import, linked to the Apex entry point it calls. (#251)

### Changed

- Integration and low-code files are classified by compound suffix, path or content, not by
  `Path.suffix` alone. Mule flow XML, DataWeave, Salesforce Flow, Visualforce and Aura markup are
  read by their profiles and counted in `coverage.json` `files.dialects`. AMPscript/SSJS in an
  `.html` file is no longer counted as analyzed HTML: it is listed as `ampscript` under
  `language_without_analyzer`, so `--require-analyzed` fails when it is the only source. When
  scanners ran, the gap names them. (#249)

### Fixed

- `path-traversal` no longer treats every `X.open(...)` as a file API. `open` is a sink as a bare
  call or on a file module (`fs`, `fs.promises`, `os`, `io`, `File`, ...), never with an options
  object first, so `LightningConfirm.open({...})` and dialog APIs are not reported. (#252)
- osv-scanner on Maven: a `failed resolution` (a dependency outside Maven Central) reruns with
  `--no-resolve`, checks the direct dependencies, and records a `dependency_resolution` gap naming
  the unresolved packages; exit 128 "No package sources found" is no applicable input, not an
  error. A scanner that writes no report keeps the end of its stderr in `report_details.errors`.
  (#253)
- The gitleaks directory pass reported absolute paths, so a secret found by both passes was listed
  twice. Paths are now root-relative and the two passes merge. (#250, #255)
- Run artifacts no longer contain the scanning machine's absolute paths or raw secret values.
  Paths under the target are root-relative, paths under the run directory are relative to it, and
  the target is named by its directory plus `target_id`, a SHA-256 of the resolved root. The
  default `application_id` is that digest. The stored gitleaks/trufflehog reports keep a short
  digest instead of each matched value, and checkov's root-anchored paths (`/src/...`) are
  repo-relative. `websec init` and `websec dynamic` match runs by `target_id`. (#255)

## [0.24.0] — 2026-11-27

### Added

- Spring Security is route-guard evidence. A route is guarded when the first `SecurityFilterChain`
  rule that matches it is `authenticated()`, `hasRole(...)`, `hasAuthority(...)`, `access(...)` or
  `denyAll()`. It is also guarded when `@PreAuthorize`, `@PostAuthorize`, `@Secured` or
  `@RolesAllowed` is on the handler or its class, and method security enables that annotation
  family. A chain applies to its own Maven/Gradle module and to modules that depend on it. A route
  under a `permitAll()` matcher stays a lead, and its evidence names the matcher. When Spring
  Security is a dependency but no chain rule was resolved, the lead is MEDIUM/LOW-confidence and says
  so. (#241)
- `salesforce-apex` profile. Apex (`.cls`, `.trigger`, `.apex`) is read in a Salesforce DX project
  (`sfdx-project.json`, `force-app/` or a `-meta.xml` sibling). It is not read elsewhere, because
  `.cls` is also a LaTeX class. Checks: dynamic SOQL/SOSL built by concatenation (HIGH when an
  exposed method's parameter is concatenated in), `without sharing` on a class with exposed methods,
  and exposed SOQL/DML with no CRUD/FLS enforcement. Exposed methods are listed in
  `stack.profiles.apex_entrypoints`, and `stack.frameworks` reports `salesforce`. (#246)
- `--max-source-bytes`, `--max-data-bytes` and `--max-sql-files` (and `WEBSEC_MAX_*`) raise the
  read limits, and `coverage.json` `files.read_policy` records the active values. A partial run is
  published as `websec-out/partial`, and `--format json` prints the run's directory in the
  envelope's `run` field. (#245)
- Routes excluded as test, example or fixture code are a `fixture_excluded_routes` coverage gap,
  not only a console line. (#244)

### Changed

- Dependency lockfiles and `.sql` files have their own read budget (512 MiB, 32 MiB per file), so
  lockfiles no longer fill the 64 MiB source cache. The schema checks read up to 5000 `.sql` files
  instead of 60. Repositories with many migrations or several large lockfiles can now complete.
  (#245)
- Java SQL text is analysed as text. String literals, `UPPER_SNAKE` and `static final` constants,
  numbers and numeric- or UUID-typed parameters are not input. `update`, `batchUpdate`, `queryFor*`,
  `executeQuery`/`executeUpdate`, `prepareStatement` and `createQuery` are sinks, and a one-hop SQL
  variable is followed. A `@RequestParam`, `@PathVariable` or `@RequestBody` parameter concatenated
  into SQL is HIGH. (#243)
- Angular, Vue and Svelte code is classified as browser code by content (an `@angular/*` import with
  no server import, or a `.vue`/`.svelte` file), so it gets no server-only rules (`proxy-escape`,
  `xxe`, `mass-assignment`, SSRF, path traversal) in any folder. (#248)

### Fixed

- `timing-unsafe-compare` no longer reports presence checks (`x == null` in Java, Kotlin, C# and
  PHP; `x == nil` in Swift and Ruby), enum constants (`Result.DEAD_TOKEN`), status constants
  (`AUTH_TOKEN_INVALID_ERROR`), `size()`/`length()` checks, char comparisons, or comparisons in
  browser code. The finding now has its line. A comparison with an environment or configuration
  secret is still reported. (#242)
- Directory-name rules (example, build output, script) no longer apply to Java/Kotlin package
  directories below `src/main/java/` and similar source roots. A `com.example`, `build`, `tool`,
  `ops` or `migration` package is analysed like any other. A real `svc/build/` directory is still
  skipped, and Semgrep is not told to exclude those package names. (#244)
- `webhook-forgery` recognises Java HMAC verification: `Mac.getInstance("Hmac...")`, `HmacUtils`
  or Guava `Hashing.hmacSha256`, a comparison such as `MessageDigest.isEqual`, the signature
  header passed in, and a rejecting branch. One hop into an injected verifier class is followed.
  (#247)

## [0.23.3] — 2026-11-27

### Fixed

- `dev-token-backdoor` now needs request credential material compared against a literal or prefix
  (`token.startsWith("dev-")`, `token === "dev-token"`, `"dev-token".equals(token)`, or a literal list
  checked with `.includes(token)`). A `dev-user` literal passed as an argument, such as
  `requireNonNullElse(jwt.getSubject(), "dev-user")`, is not a comparison. No caller can send it, so it
  is no longer reported as a CRITICAL backdoor. (#238)

### Added

- `anonymous-fallback-principal` (LOW): a shared `dev-` identity is used when no principal exists
  (`?? 'dev-user'`, `requireNonNullElse(..., "dev-user")`, `.orElse("dev-user")`). The finding gives
  the line and asks you to confirm that the authentication layer refuses the request first. A file
  with a real backdoor reports only the backdoor. (#238)

## [0.23.2] — 2026-11-26

### Fixed

- `timing-unsafe-compare` no longer reports template placeholder dispatch. In a `.replace` or
  `.replaceAll` callback, a parameter that holds a capture group of an alternation regex
  (`/\{(name|stage)\}/`) can only be one of those public words. Comparing it to one of them is not a
  secret comparison. A real secret comparison in the same file, a rebound parameter, a capture with
  no alternation and a literal outside the alternation are still reported. (#219)
- A raw HTTP server's routes now come only from path literals that are compared against the
  request. A comparison of another URL (`new URL(event.src).pathname === '/x'`) and a comparison
  inside `assert(…)` or `expect(…)` are no longer routes. A negated method check
  (`req.method !== 'GET'`) now names the method that the server handles. (#225)
- `no-csrf-protection` is no longer reported when the only routes are raw HTTP listeners whose
  method checks name only read-only methods. A framework `GET` handler can still change state, so
  it still counts. The finding now
  names the routes (`write_routes`) and the files behind the auth scheme (`auth_basis`). (#225)
- The auth scheme lists the files behind each signal in `auth.scheme_evidence`, and
  `auth.scheme_basis` names them. Test files are no longer evidence for the auth scheme. (#225)
- The copies of the web build that Capacitor's `cap sync` writes (`ios/App/App/public/`,
  `android/app/src/main/assets/public/`) are skipped when a `capacitor.config.*` file is at the
  target root. The skip reason is `generated_copy`, and the `skipped_directory_code` gap counts the
  copies. Before, a bundle in a copy could exhaust the source-flow budget and make the run
  incomplete. (#227)
- The WebExtension `manifest.json` probe no longer stops at 40 matches. A repository with many web
  app manifests no longer gets a `glob_limit` gap, and the probe cannot miss the extension manifest.
  (#227)
- A `source_flow_limit` gap now names the `.websec-ignore` line that already hides a stopped file,
  and suggests `--exclude`. The gap stays an execution gap, because the analysis of that file did
  not finish. (#227)

## [0.23.1] — 2026-11-24

### Fixed

- Path traversal now also covers the synchronous and remove file APIs: `readFileSync`,
  `writeFileSync`, `unlinkSync`, `readdirSync`, `rm`/`rmSync` and `rmdir`/`rmdirSync`. For `fs.*`,
  `sendFile` and `open`, the user input must be in the path argument, so content built by string
  concatenation (`fs.writeFileSync(outPath, '\uFEFF' + lines)`) is no longer flagged. Path builders
  (`path.join`, `path.resolve`) still match user input in any argument. (#214)
- An agent config whose base URL points at a loopback host (`localhost`, `127.x.x.x`, `0.0.0.0`,
  `::1`) is no longer reported as an exfiltration vector. A host that only looks local, such as
  `localhost.example.com`, still is. (#213)

## [0.23.0] — 2026-11-24

### Added

- Compiled Go binaries in the scan scope are now checked for vulnerable embedded modules. With
  osv-scanner 2.2.3 or later, the osv adapter adds the `go/binary` plugin. Before that version the
  plugin flag replaced the lockfile plugins, so the flag is version-gated. All advisories in one
  binary group into one cluster, because they have one fix: upgrade, rebuild or remove that tool.
- Deprecated (end-of-life) package versions are now reported. With osv-scanner 2.3.1 or later, the
  osv adapter adds `--experimental-flag-deprecated-packages`. Each version that its registry marks
  deprecated becomes a LOW `deprecated-dependency` finding (CWE-1104) with HIGH confidence. A
  deprecated version gets no more fixes, so its next advisory will have no upgrade path. The
  remediation names the parent package to upgrade, taken from the lockfile.
- A `compiled_binary_sca` coverage gap names the in-scope executables when no scanner looked
  inside them. A tree whose only vulnerable code is a committed or downloaded CLI no longer reads
  as a clean dependency scan.
- Each dependency finding now has a specific fix. `fix_target` is the lowest fix on the installed
  release line, and `fix_major_bump` is true when only a major upgrade fixes it. `dependency_path`
  is `direct`, `transitive` or `bundled`, and `introduced_by` names the parent package (from
  `package-lock.json` / `npm-shrinkwrap.json`). `fix_all_target` is the version that clears every
  advisory on that package version. The remediation text and repair plans use these fields. The
  generic "upgrade to the fixed version" text is no longer used for scanner findings.

### Changed

- **The pre-push gate now scans dependencies by default.** When `WEBSEC_HOOK_SCAN` is unset, the
  pre-push gate requires osv-scanner (or trivy if osv-scanner is missing). A known-vulnerable
  dependency at or above `WEBSEC_HOOK_FAIL_ON` (default `high`) blocks the push. The policy changed,
  so the first push after you upgrade checks all current findings again. If no dependency scanner is
  installed, the hook prints a warning and runs recon only. `WEBSEC_HOOK_SCAN=0` turns the scan off.
  The post-commit hook is unchanged.
- Semgrep rules for hard-coded credentials (CWE-798, CWE-259, CWE-321) now report at least HIGH.
  `hardcoded-jwt-secret` is WARNING in the registry and showed MEDIUM, while pipeline scanners rate
  the same match HIGH and fail their policy on it. In a test file the confidence stays LOW, but the
  severity does not drop.

### Fixed

- osv-scanner findings had no fixed version (`fixed: ""`). The fix versions now come from each
  advisory's `affected[].ranges[].events[].fixed`.
- When two scanners report the same advisory, their fixed-version lists are merged by version.
  Before, the same two fixes from two tools showed four times.
- Two advisories on the same package version showed the same title. Titles now name the advisory
  and the target version, for example `pkg 4.2.1 — CVE-… → 5.6.0 (major upgrade)`.
- With osv-scanner 2.6.0 or later, osv skips the same directories as the rest of the run.

## [0.22.3] — 2026-10-11

## [0.22.2] — 2026-10-11

### Fixed

- Every child process websec spawns (route engine, scanner and version probes, git) now gets
  `stdin=DEVNULL`. A child that inherited a console's or a never-closing stdin could block a run
  until its timeout (300 s for the route engine) — the likely cause of the Jules VM killing the
  suite mid-run. A test enforces it for every spawn in the package.
- `python -m websec_validator …` runs the CLI, so an interpreter can always reach the package it
  installed even when the `websec` console script is not on `PATH`.
- Jules setup: the first snapshot failed on `websec --version` because, in the Jules VM, `python3`
  and `python` are different interpreters and the console script landed outside `PATH`.
  `.jules/setup.sh`, `RULES.md` and the routines now use one interpreter (`python`, or `$PYTHON`)
  and `python -m websec_validator` throughout; a test rejects a bare `websec` or `python3`
  invocation under `.jules/`.


## [0.22.1] — 2026-10-11

### Automation

- **Jules policy ported from TestGuard** (`.github/scripts/jules_policy.py`, unit-tested). Jules
  PRs are closed when they are noise (count syncs, personas, no-ops, empty, `.jules/`-only), the
  same work as an open PR (routine tag or identifying file set — shared files such as `AGENTS.md`
  no longer make a real fix a "duplicate" of a count sync), work declined in the last 60 days, or
  over a review queue of five. Close comments never mention the agent by handle.
- The merge gate's docs allowlist is narrowed to `README.md` and `docs/**/*.md` outside
  `docs/security-review/`; `docs-canonical/`, `specs/` and evidence records always get a human.
  `.jules/` is a protected path.
- `.jules/`: a fail-closed `setup.sh`, `RULES.md` (including "never ask a question: decide
  pessimistically or stop"), a preflight that assigns one target per run from the repository or
  answers STOP, and three weekly routines — `fp-hunt`, `fn-hunt`, `docs-drift` — replacing nine
  prompts that forced a PR every run.
- `AGENTS.md`: no sync-only PRs for tracked figures; a scheduled-agent carve-out for the
  interactive plan-first and approval rules.
- CI's hostile-git-config job also sets `gpg.program=false`.

### Fixed — Jules #201 and #202, hardened

- GraphQL: a server that disables introspection but still returns "Did you mean …?" field
  suggestions is reported (LOW), since the schema can be rebuilt by brute force (#201, hardened).
  Only real controls silence it — graphql-armor, `blockFieldSuggestions`, an explicit
  `…field_suggestions=True` — not `max_errors` or a `=False` flag; and it is not reported when
  introspection is on, where the schema is already public.
- client_integrity: a cookie read near the word "Windows" no longer reads as a cookie-authenticated
  WebSocket (#202, hardened). `socketUrl`-style names still count, and "100% secure" claims about a
  client-side control remain an over-claimed control — #202 removed that true positive.


## [0.22.0] — 2026-10-10

### Changed — exit codes follow the documented contract everywhere ([migration notes](docs/MIGRATING-0.22.0.md))

- Every usage/configuration error exits `2` with the message on stderr. A target that is not a
  directory, and `dynamic`/`calibrate` argument errors, used to exit `1` — the "findings" code.
  Malformed JSON given to `--ingest`, `--ingest-dast`, `--ledger`, `dynamic --config` or `FACTS.json`
  is a `2` with a message instead of a traceback. `dynamic` validates its inputs before reserving a
  run directory, so a usage error leaves no empty attempt behind.
- `dynamic` gates on dynamic evidence only: a confirmed CRITICAL leak exits `1` even when other rows
  are inconclusive (stderr note, `gate.failure_kind = findings+incomplete`), and static findings
  carried in `FACTS.json` no longer set its exit code (`gate.static_findings_not_gated`).
- `calibrate` that measured nothing (corpus unavailable) exits `3`, not `1`.
- `attest` projects `<out>/latest`; with only unpublished attempts it exits `3` instead of silently
  projecting the lexically last, possibly partial, attempt.
- `gate` outside a Git repository without `--only` exits `3` ("no VCS to derive changed files from")
  instead of passing having checked nothing.

### Fixed — reported success that had not been earned

- **Field reports #193–#197** (completeness that was over-stated, and one over-confident claim):
  - `--exclude` now reaches Checkov through root-anchored `--skip-path` patterns, and parse errors
    under excluded or skip-listed paths no longer fail the run (#193). An in-scope parse error in a
    framework that otherwise evaluated is a per-file limitation (`scanner_file_limits`, non-execution);
    a framework that evaluated nothing is still an error that names the files. Checkov's
    `terraform_plan` framework, which parses every `*.json`, is skipped only when no in-scope JSON
    looks like a Terraform plan (content sniff; undecidable keeps it).
  - Semgrep per-file parse errors on valid code (`PartialParsing`, syntax and lexical errors at
    level `warn`) are per-file limitations, not a failed scanner (#196). Fatal, config and rule
    errors still fail.
  - The JS source-flow lane no longer abandons ordinary modules: regex literals containing quotes,
    long right-hand sides and modules with more than 128 scopes now complete (#194). Budgets scale
    with file size under hard caps; a file that still hits one produces a `source_flow_limit` gap
    naming the file, and — like an oversized file — the run stays incomplete. Measured on 39,914
    local JS/TS files: no detection lost, lane errors 290 → 39 files.
  - Auth inference requires real JWT evidence; a name-only mention (a comment naming a library, an
    error code such as `TOKEN_REQUIRED`, the word "Jose" in data) is no longer stated as
    `jwt (bearer)`, and a bare `Authorization: Bearer` header is not treated as JWT evidence (#195). Weak mentions stay as `jwt? (weak
    evidence: …)`; FACTS gains `auth.scheme_confidence` and `auth.scheme_basis`. `websec
    emit-context` marks the route count as a floor and the auth scheme as an inference when route
    discovery is likely incomplete.
  - `websec init` warns on every directory glob that it also hides future real secrets, and — from a
    prior run's ledger (`--ledger`, or `websec-out/latest`) — proposes expiring `fingerprint:`
    acknowledgements for test-fixture secrets instead of the glob (#197).

- **`run <subdir> --diff <base>` and `gate <subdir>` passed every finding.** Git reported
  repository-root paths, findings were target-relative, so every finding read as untouched. Both now
  scope from any subdirectory (`git diff --relative`; `rev-parse --show-prefix` for status). A rename
  in porcelain `-z` output no longer produces a phantom path.
- **`security/` directories were never scanned** while the run reported complete. Only websec's own
  output directories are skipped now, recognised by content (skip reason `websec_output`). Source
  inside still-skipped build-output directories (`build`, `dist`, `out`, `target`, `vendor`,
  `coverage`) is counted and reported as a `skipped_directory_code` gap.
- **`--only <directory>` matched nothing.** Directories select every analysable file below them on
  component boundaries; an entry that selects nothing is a `scope_missed` gap, and a run that analysed
  nothing in its requested scope says **REQUESTED SCOPE NOT ANALYZED**. `gate --only <dir>` blocks on
  findings under that directory.
- **An explicit `--graph` that does not exist was ignored.** It is now an execution gap. Graphs have
  their own 64 MiB read cap instead of the 2 MB source cap, so multi-megabyte graphify graphs enrich
  findings; unavailability reasons are specific (oversized, unreadable, excluded, invalid).
- **`.websec-ignore` path patterns matched as substrings.** Path patterns now match whole path
  components with `:line` suffixes stripped (`*.js` matches `src/file.js:13`; `/build/` anchors at
  the root); `category:` matches exactly. For this release suppression is the union with the old rule,
  so nothing becomes unsuppressed; findings hidden only by the legacy substring rule are counted
  (`suppressed_legacy_substring`), listed (`suppressed_legacy[]`, `suppression_warnings[]`) and
  warned about on stderr with the exact replacement line.
- **A failing OWASP Noir looked absent.** The run reports `OWASP Noir failed: <reason>`, records
  `routes.noir` and a `route_engine` gap; `websec doctor` gains a route-engine section.
- **Brakeman ran on non-Rails Ruby** and recorded an error. It is selected only when the scan root has
  an `app/` directory; `doctor` lists it as not applicable otherwise.
- `websec feedback --file-extension .ex` (or `ex`) recorded an empty extension; it now records `.ex`
  and refuses values with no derivable extension.
- Recon findings in `gate` text output showed "(no file)"; they show their location.
- The GitHub Action exposes the `exit-code` output that `run-action.py` already wrote.
- Help text: `websec --help` lists `emit-context`, `gate` and `attest`; `mcp --allow-root` states that
  a root is required with `--http`; `--ingest-dast` states ZAP JSON only and that only `checks[]`
  rows refute; `hooks install --agent` reports the effective threshold; the dynamic login message
  names the real config fields.
- Client identifiers removed from shipped code and from one user-visible finding note.
- The agent instructions (`websec install`, the security-pass skill) list every `gate.failure_kind`
  value, including `no-analyzable-source`.

### Documentation

- A full user documentation tree under `docs/`, starting at the [docs hub](docs/README.md):
  quickstart, installation (pipx, pip, uv, Docker, source, offline; optional scanners per OS),
  upgrading, troubleshooting, FAQ and glossary; guides for adopting websec in an **existing
  project**, new projects, monorepos, triage and suppression, AI agents (Claude Code, Codex, Cursor,
  Gemini CLI, Aider, MCP clients), GitHub Actions, other CI, pre-commit/Git hooks and dynamic
  testing; reference pages for the CLI, language and framework support tiers, configuration,
  outputs and the MCP server; and a conceptual overview.
- README and quickstart translations in Portuguese (Brazil), Spanish and Simplified Chinese under
  `docs/i18n/`. Each states the release it was translated from; English is authoritative.
- The README is now a front page that links into the docs, with absolute links so it renders on PyPI.
  The maintainer release process moved to CONTRIBUTING.md, which also gains documentation rules.
- `tests/test_docs_reference.py` binds the docs to the code. It fails when a subcommand or long
  option is missing from the CLI reference, when a documented `websec …` command does not parse,
  when a language or profile id is missing from the support matrix, when a link or anchor breaks,
  when a docs page is unreachable from the hub, when a guide pins a release, or when a translation
  lacks its source banner.
- Corrected: Prowler is detected and reported but never executed (it has no invocation). The
  README's "Version 0.18.0" status line, its stale `websec-out/AGENT-BRIEFING.md` path, and the
  run's `.websec-ignore` hint pointing at a moved README section are fixed.
- AGENTS.md no longer records the test count. Every test-adding PR edited that line, so bot PRs
  conflicted with each other.
- Issue templates: a documentation form, and blank issues are routed to the docs hub and Discussions.

### Fixed — seven Jules detector PRs, hardened so no true positive is lost

- Tenant-key candidates no longer count `organizationIdentifier` / `projectIdentity` /
  `tenant_identifier` as `organizationId` / `projectId` / `tenant_id` (#191, hardened). Substring
  counting is kept, so snake/camel composites (`current_tenant_id`, `user_org_id`) and plurals
  (`groupIds`) still count; only an `Identifier`/`Identity` continuation is excluded.
- Weak-password-hash treats complete metadata suffixes (`_url`, `_id`, `_reset_code`/`_link`,
  `_secret_arn`/`_id`/`_name`, `_file_name`/`_id`, `_updated_date`, `passwordless_token`,
  `_prompt_msg`) as non-credentials (#189, hardened). A bare `password_secret`/`passwordSecret` and
  `passwordFile` stay flagged.
- Inside a password-named helper, a digest whose whole argument is `Math.random()`, `uuid.v4()`,
  `uuidv4()`, `randomUUID()` or `crypto.randomBytes(n)` is a nonce, not a password hash (#182,
  hardened). `JSON.stringify(x)` is exempt only for an outer-scope, non-credential `x`. Renamed
  passwords wrapped in `.toString()`, `String()`, `JSON.stringify(param)` or concatenated with a
  random value still report.
- Clerk `auth().protect()` (v5) and `await auth.protect()` (v6) credit as guards, and Supabase
  `.auth.getUser()` credits when paired with a 401/403 rejection (#188, hardened). Record lookups
  such as `db.getUser(id)` are not authentication, and `protectOther()` / `session.auth.protect()` do
  not credit.
- Entitlement-revocation detection ignores inbound request/form validation flags (`req.body.valid`,
  `request.query.valid`, `form.valid`, `schema.valid`, `input.valid`) (#186, hardened). Provider
  replies (`data.valid`, `res.valid`, `response.valid`, `payload.success`, `body.valid`, Keygen
  `meta.valid`) still fire. The per-license usage-cap lead keeps firing without a truthy-grant tell.
  Redundant-secret-fetch ignores explicit local paths (`./`, `../`, `~/`, `file:`), but not file
  extensions: AWS, SSM and Vault names legally contain `.json`/`.pem`.
- The ReDoS sink now also reports static nested-quantifier regex literals in JS/TS/Vue/Svelte/Ruby
  server files (`/([0-9]+)+#/`, `/(a*)*b/`) (#184, hardened). A literal must start where a regex
  literal can start, so arithmetic division, URL strings and comments do not match. Escaped parens and
  character classes are not quantifiers, and the scan is linear on adversarial lines.
- GraphQL detection reads Python kwargs (`graphiql=True`, `introspection=False`) (#181, hardened).
  `disable_introspection=…` does not flip the state. DVGA's mode-conditional
  `IntrospectionMiddleware` / `DepthProtectionMiddleware` / `CostProtectionMiddleware` are not
  controls (no-ops unless the server is hardened), so DVGA's reviewed truth is preserved.
- Twenty-five additive tests pair each PR's false-positive regression with the true positives
  the PR as written would have lost.

## [0.21.1] — 2026-10-01

### Performance

- Reuse identical comment-masked text within each recon scan. Bound retained strings to 32 MiB
  and 1,024 entries, clear them on success or failure, and isolate concurrent/nested scans.
  Admission failures and eviction recompute the same analysis; source read checks, evidence,
  coverage losses and detector behavior remain unchanged. Standalone helper calls retain no cache.
- Skip comment-mask lexing only when the required comment markers are absent, and search ordinary
  non-Python spans with a compiled stdlib pattern while preserving existing quote/comment handling,
  displayed-source masking and original character/newline offsets.

### Migration

- No migration required from 0.21.0. CLI options, exit codes, artifact schemas, detection scope
  and offline/consent boundaries remain unchanged; no runtime dependencies were added.

### Development integration evidence

- Extend the controlled separate-engine Action matrix to a real second owned Git checkout at an
  exact commit, with hostile template/hooks/fsmonitor and inert target install/import controls.
  This development workflow change does not alter the already published 0.21.0 analysis engine,
  activate consumer workflows or establish arbitrary public-fork deployment safety.
- Record the actual second-checkout hosted matrix, verified published wheel and live brief hashes.
  Classify four dependency alerts as inert deliberately vulnerable demo manifests without silently
  upgrading the sample, dismissing alerts or claiming a full environment supply-chain audit.

## [0.21.0] — 2026-10-01

### Fixed — operation-bound retained precision

- Resolve supported literal registered YAML Connexion contracts without Noir, using a bounded
  stdlib data subset. Keep informational partial parsing separate; unsupported composition,
  aliases, references and malformed contracts never manufacture probe targets. Exact dotted
  operation identifiers select source handlers; slash normalization and contract security text
  cannot confer guard evidence. Preserve literal Flask configuration without treating it as a
  replaced registration primitive. No target module is imported or executed.

- Associate supported Django literal templates and header assignments with the actual returned
  response. A strict CSP shape on one view cannot clear an unverified sibling. Record bounded
  source observations separately from loader, middleware, nonce-generation and deployment proof.

- Follow supported local client-filename assignments into actual storage path/key arguments,
  rather than interpreting a variable named `filename` as storage. Preserve overwrite, branch,
  scope and object-body distinctions; disclose expression/source/work budgets as execution gaps.
  Source receiver evidence is not proof of executable storage or exploitation.
- Require literal PII projection keys and the entire supported pick/omit assignment expression.
  Unknown keys, spreads, visible helper replacement and raw-entity fallbacks cannot receive credit.
- Distinguish static Python f-strings from interpolated regular-expression arguments, and keep
  nested guard calls associated with their own catches instead of an unrelated outer allow catch.
  Complex rethrow/finally flow remains unverified rather than certified safe.

### Integration validation

- Execute an opt-in disposable pre-commit lifecycle: real staged commit rejection, clean-index
  handling with unsafe unstaged content restored, manual/pre-push framework gates, no baseline
  acceptance and foreign-hook restoration. Add separate-engine Action jobs for clean, unsafe and
  oversized hostile inert targets; no consumer hook or recurring schedule is activated.
- Record successful native core/bundled container execution on amd64 and arm64, including nonroot
  offline source-only fixtures and bundled executable versions. This does not certify every
  scanner adapter/database or fully reproducible transitive builds.

### Added

- Add an offline captured-report comparison harness for WebSec, Semgrep and Bandit, with explicit
  byte/scope bindings, reviewed exact-label matching, unknown outcomes and unscored partial/missing
  captures. Keep per-tool counts separate and publish sanitized rows; no competitor measurement
  or agent-benefit result is claimed.
- Replay the recovered Elixir source and newly authored Swift control through actual CLI artifacts.
  Disclose unsupported/thin-language coverage; original Swift application evidence remains missing.

- Offer a core-only container target and native amd64/arm64 image contract checks. Explicit
  one-shot `HEALTHCHECK NONE` performs no recurring scan; optional MCP liveness is distinct from
  scan results and authenticated dispatch.

### Fixed

- Bind the container base and Noir/Gitleaks/Trivy archives to reviewed digests, verify all bytes
  before installation, reject unsupported architectures/version overrides, and replace the remote
  Trivy installer. Pin top-level Python scanners, allowlist build context and prune private trees;
  apt/transitive dependency variability remains explicit rather than claiming reproducibility.

- Map supported same-file tRPC procedures only through a visible import-bound Express adapter
  mount. Unmounted/conditional/unused composition remains candidates, not invented HTTP targets.
  Authorization hints belong to each middleware chain; unknown/short-circuiting prefixes, no-op
  rejection, caught checks and mutated primitives cannot borrow a later guard. Context identity
  and deployed enforcement remain unverified; parser/result budgets enter completeness reporting.

- Follow supported import-bound FastAPI `UploadFile` filename/content-type values through local
  assignments into actual writes and decisions. Metadata logs/returns, generated names and unused
  closures are distinct. Byte-type rejection credit is handler-local and tied to the stored bytes;
  caught/no-op checks, branches, partial/transformed/different bytes and shadowed primitives cannot
  borrow it. Parser/binding/aggregate limits disclose incomplete analysis; target code never runs.

- Inventory supported import-bound top-level Flask-SQLAlchemy `db.Model` declarations and actual
  column fields without importing the target. Prose, unused nested models, mutated receivers,
  late imports and overwritten fields do not contribute sensitive-field evidence. Imported
  extension objects/app factories remain unresolved; byte/node budgets disclose execution gaps.

- Bind predictable-principal leads to supported digest-result assignments and actual local principal
  uses, not an avatar hash beside unrelated identity keywords. Inert strings/closures, boolean
  comparisons, direct literal inputs and visible straight-line overwrites do not count as digests.
  Recognize exact password-update metadata fields and one narrow SHA-1 HIBP prefix-lookup purpose;
  unknown/shadowed primitives, extra uses, unsafe siblings and non-five-character/other-host flows
  retain weak-hash leads. Expose source/node/scope/event budget failures as incomplete analysis.

- Require visible import-bound Connexion source registration before a local JSON OpenAPI contract
  supplies route targets; unregistered Noir spec documents stay informational. Preserve registration
  and specification provenance and resolve authorization only against the exact operation body,
  never the registering file or a `security` declaration. Disclose YAML/dynamic/escaping/malformed
  contracts as uncertainty and bounded-parser exhaustion as an execution gap.

- Preserve the bounded MCP HTTP overload 503 response when normal clients send headers and body
  separately. Half-close first, then discard at most 8 KiB within 50 ms; keep the four-worker,
  authentication and root-selection boundaries unchanged. Slow/over-cap requests remain best-effort.

- Preserve request provenance through supported local JavaScript SQL/shell assignments and Python
  stdlib command assignments, including may-flow branches. Bound values, inert examples and
  unrelated scopes do not taint query text. Dynamic executables/interpreters and unknown shell
  options stay leads; only narrowly supported inert argv controls receive credit. Keep repeated
  sink identities distinct and disclose byte/node/event/binding limits as execution gaps.
- Add stable import-bound Needle HTTP methods without matching unrelated `.get` operations;
  receiver shadowing/reassignment/computed mutation invalidates that binding evidence.

- Replace the manually executed race draft's httpx requirement with a stdlib thread pool (default
  eight, maximum sixteen requests per endpoint), 16 KiB payload cap and socket-I/O timeout. Actual
  transports enforce localhost mutations, disable proxies/redirects and retain status/error kinds
  only. Status counts remain observations, not proof of state changes or race exploitation.

- A calibration class qualifies only when every declared truth row is explicitly reviewed and
  boolean-labelled. Persist/report Brier scores for measurable corpus, authored-pair and local
  evidence tables without merging their provenance; unknown labels remain excluded. Clarify that
  the shipped September 22 table is a dated snapshot, not a measurement of later detector changes.

- Bind supported FastAPI dependency evidence to each endpoint, never to the presence of
  `Depends` or a guarded sibling. No-op/imported/mutated/wildcard-bound helpers, disabled JWT
  verification and fixed credentials remain unverified. Analysis is bounded and cached per file.
- Inspect JWT algorithm options per invocation; nested, unknown, spread, duplicate, empty and
  `none` options cannot suppress an unsafe neighbor. Ignore inert filename-key and regex/error
  examples; retain executable upload acceptance and actual security-check fail-open branches.
- Require removal of every known PII field using literal keys before crediting supported rest/omit
  projections; partial and computed removal retain review leads. Primitive boolean projections
  are not raw entity responses. Preserve the original partial-omit unsafe input as a regression.

### Documentation

- Review canonical and agent contracts against the shipped v0.20.0 source; correct broad confidence,
  dynamic-status and DocGuard-coverage claims while preserving dated measurements. Reconcile the
  retained backlog against independent source reproductions; Spec Kit planning/task artifacts now
  distinguish shipped controls from uncovered cases rather than equating closed PRs with delivery.

- Refresh the eight-page technical brief, PDF and landing page for the reviewed v0.20.0 snapshot,
  including consent-driven release checks, hardened probe transports and incomplete-gate behavior.
  Preserve dated proof results rather than presenting them as a new benchmark run.
- Correct status-only BOLA oracles, unqualified determinism/coverage claims, scanner requirements
  and the canonical probe-script inventory. Add a stdlib maintenance renderer and offline
  HTML/PDF/renderer hash check to CI's test suite: DocGuard's marked-Markdown staleness validator
  and the previous HTML-only tests did not detect an unreconstructed PDF. Prose/layout review
  remains required; matching hashes are not an accuracy guarantee.

## [0.20.0] — 2026-09-30

### Fixed — precise timing-comparison metadata handling

- Resolve the metadata false positives raised in #174 with exact snake/camel identifier boundaries
  and simple-operand checks. Compound expressions, credential suffix lookalikes and unsafe sibling
  comparisons remain review leads. Existing length/type exemptions now stay local to simple values.

### Added — consent-driven release advice

- `websec update-check` reads cached release metadata offline; `--online` explicitly checks
  PyPI for stable, non-yanked WebSec releases without downloading or installing packages.
- Doctor, generated briefings and the new `websec_check_updates` MCP tool tell the AI to ask
  permission to check, respect a decline, and obtain separate approval for any upgrade.
  Advice never changes findings, completeness or gate exits. Source/preview versions are not
  compared as stable releases, and cached observations are dated rather than claimed current.
- Installed agent guidance and the shipped security-pass skill offer a check before review;
  refresh existing managed guidance explicitly with `websec install <host>` after upgrading.
- A bounded per-user `release.json` stores only the release version and check timestamp.
  Failed checks preserve previous metadata; invalid caches and alias destinations degrade to
  advisory notices. `WEBSEC_UPDATE_HOME` selects an explicit cache base.

## [0.19.2] — 2026-09-30

### Fixed — security boundaries in local tooling and staged probes

- Refuse parent/leaf aliases for implicit agent settings and standalone output destinations;
  preserve deliberate custom settings and explicit output-base aliases. Atomic replacement avoids
  truncating hard-link peers; feedback refuses shared hard-link destinations.
- Enforce localhost write verbs at Python, shell curl, async race and dynamic HTTP transports.
  Disable ambient curl configuration and proxy routing; missing shell guards fail closed.
  Explicit remote authentication remains available, but mutating drafts (including GraphQL POST)
  require a local TEST target. Previously staged drafts must be regenerated to receive the guards.
- Persist structured login failures instead of reflected redirects/exception text, and omit response
  body previews from staged findings while retaining status and decision metadata.
- Reserve and clean an owned private temporary directory for manual S3 assessment.
- Bind bot checks, immutable diff classification and the merge request to the checked head SHA.
  Hold rename/removal origins and privileged dependency edits without complete reference-only
  action-pin evidence; balanced line counts alone no longer authorize a merge.
- Keep pip index credentials and URL components out of facts/output; exact public-host parsing
  and conservative unknown/private-index suppression prevent package-name disclosure.
- Isolate Git metadata from inherited selectors and checkout fsmonitor, signature and filter
  programs; diffs disable textconv/external helpers. Signatures remain explicitly unchecked rather
  than invoking target-configured verifiers.
- Validate entire synthetic manifests, contained filenames and registered extractors before any
  fixture is materialized. Preserve nested relative data-only calibration pairs.
- Carry read, extractor and scope-selection losses through gate CLI and agent-hook outcomes.
  Inventory matches are separate from files actually read; incomplete execution is not a pass.
  Combined findings/incomplete outcomes retain the findings exit priority. Hook crashes still fail
  open loudly, separately from completed-but-incomplete checks.
- Own both the repository and outside sentinel in the escaping-path regression's temporary root.

## [0.19.1] — 2026-09-29

Migration: no configuration change is required. Re-run `websec hooks install --pre-push`
or `websec hooks install` to put an existing Husky guardrail in its durable user script.
No reader limits, runtime dependencies or source-execution boundaries have changed.

### Fixed — optional graphs, durable Husky hooks, and bounded detector precision

- An auto-detected `graphify-out/graph.json` that is unreadable or exceeds the bounded
  reader is disclosed as a non-execution coverage gap, rather than turning a successful
  core pass into exit 3 (#172). Explicit `--graph` inputs remain required execution:
  read/parse failures still fail completeness and prevent publication of `latest`.
  Source read losses remain execution failures in both cases.
- With Husky's `core.hooksPath=.husky/_`, install, status and uninstall use the durable
  `.husky/<hook>` user script, not the generated dispatcher (#170). Shebangless Husky
  shell scripts and foreign commands are preserved; explicit non-shell hooks are refused.
- Weak-password-hash detection distinguishes exact password reset-token/URL, attempt-count,
  file-path and salt names from password bytes (#161). Credential hashes and generic tokens
  remain review leads; metadata elsewhere never clears a real weak password hash.
- Upload filename template logging no longer counts as a storage key, and direct inert
  MIME logging no longer counts as a validation/storage decision (#163). Filename-derived
  assignments, nested MIME decisions and sibling unsafe operations still report.
  Literal file paths and `root` options do not prove safe response headers and are not exempted.
- The gate text distinguishes unattributed findings from findings caused by changed files
  (#171). Unattributed findings still gate; uncertainty is not evidence of an unrelated file.
- Seventeen additive regression tests exercise the failures and their unsafe neighbours.

### Fixed — `websec gate` answers the same policy question `run` does, about the files it was given

Field report: in a Cloudflare Worker repository every agent edit drew a blocking `PostToolUse`
error about `wrangler.jsonc` — a file the agent never touched, carrying a finding already reviewed
and acknowledged in `.websec-ignore`. `run` acknowledged it; `gate` blocked on it. A hook that
blocks on noise trains the agent to ignore the hook, which costs the one finding that is real.

- **`.websec-ignore` now applies in the gate and the agent hook.** Both built the ledger with no
  ignore policy, so `fingerprint:` acknowledgements and path/`category:` suppressions that `run`
  honours were silently dropped — independently, in two places. Both now call one shared
  `gate.evaluate()`, which loads the policy exactly as `run` does, so the two entry points cannot
  drift apart again. Expiry semantics are `run`'s own: an active acknowledgement moves the finding
  to `acknowledged` (reported, not gating); an expired, malformed or reasonless one excuses nothing
  and the finding gates with its `reopened_reason`, which the retry text now shows. A scoped pass
  computes the same fingerprint as the unscoped run, so an acknowledgement written from `run`
  output matches in the loop — pinned by test.
- **Findings outside `--only` no longer gate the scope.** Some extractors read config manifests
  directly whatever `--only` names — the CI-workflow checks always, and with the optional OWASP Noir
  engine a `wrangler.jsonc` route table (the field report) — so a scoped check about one file
  blocked on a finding attributed to another. A finding now gates only when it names a
  requested path. It is reported under `outside_scope` — never dropped silently — when it names a
  *different file that exists in the repository*; anything less (a route-only location, a path
  that does not exist or escapes the root) cannot be shown to be outside the scope and keeps
  gating, the safe direction. `run` still reports and gates every one of them.
- **`--only` matches paths under dot-directories and dotfiles.** The scope was normalized with
  `.lstrip("./")`, which strips characters rather than a prefix: `.github/scripts/triage.py` became
  `github/scripts/triage.py`, matched nothing, and was reported *missed* — so the gate never
  analysed `.github/**`, `.husky/**`, `.storybook/**` or `.eslintrc.js`. It also rewrote
  `../app.py` into `app.py`, analysing a root file nobody requested. `Path()` already removes a
  leading `./`; the strip is gone.
- The gate verdict gains `acknowledged`/`acknowledged_count`, `outside_scope`/
  `outside_scope_count`, and a per-finding `fingerprint`, `scope` and (when an acknowledgement
  lapsed) `reopened_reason`. All additive. A pass that set findings aside now says so
  (`not gating: 1 acknowledged in .websec-ignore`), so it never reads as "nothing was there".

## [0.19.0] — 2026-09-22

Migration: **none required.** The one new surface is an opt-in flag, and nothing existing changes
shape. The change a CI author should expect is **fewer findings**: four false-positive sources are
fixed here, so a `--fail-on` gate or a baseline diff that previously tripped on a
`timing-unsafe-compare` against a length, a `weak-password-hash` over an identifier, a
browser-extension handler whose sender check sat behind an alias, or a PII projection that actually
removed the field will now come back clean. That is a precision gain, not a coverage loss — each fix
ships with the paired true-positive control proving the real case still fires.

**Precision work, with the controls attached.** The theme of this release is that a detector fix is
only accepted alongside a test proving it did not go quiet. Every false-positive fix below names the
near misses that must still report, and one piece of #143 is deliberately left out because it never
fired end-to-end and carried no control. The claimspec `ignore` writer applies the same standard to
an export format: entries whose reason cannot be established honestly are omitted **and counted**,
so a partial policy can never read as a whole one.


### Added — the claimspec `ignore` writer

- **`websec init --claimspec PATH|-`** exports the reviewed `fingerprint:` acknowledgements in
  `.websec-ignore` as a claimspec v1 `ignore` document — the Guard-family shared format, alongside
  the `calibration` writer shipped in 0.16.0. The mapping is deliberately partial. `.websec-ignore`
  holds two suppression mechanisms and only one of them can be said honestly: a `fingerprint:`
  acknowledgement keeps its reason, expiry and lifecycle state, while a bare gitignore-style pattern
  has its trailing `#` comment discarded during parsing, so no reason survives anywhere. claimspec
  requires a reason on every entry because the document is what an auditor reads, and synthesising
  one would make an unreviewed suppression read exactly like a reviewed one. Those entries are
  omitted and **counted**, and the count is reported so the export cannot be mistaken for the whole
  policy. Refused for the same reason: a missing reason, a reason below the schema's floor, and a
  malformed expiry — exporting that one without an expiry would silently promote a suppression the
  operator meant to time-limit into one that never expires. An **expired** acknowledgement is
  exported rather than dropped, because the schema carries that field so a consumer can warn.
  Expiry translation is end-of-day: websec keeps an acknowledgement alive through the whole of its
  stored date, so `2026-12-31` exports as `2027-01-01T00:00:00Z` rather than midnight of the 31st,
  which would retire it a day before websec's own gate does.

### Changed
- **README links the rendered brief, not the repository blob.** GitHub serves an `.html` blob as
  source rather than as a page, so the previous in-repo link showed markup to anyone who clicked it.
  GitHub Pages now serves `docs/` at https://raccioly.github.io/websec-validator/ and the README
  points there.

### Added
- **Technical brief** (`docs/websec-explained.html`, printed to `docs/websec-explained.pdf`). An
  eight-page, self-contained explainer — the idea, what the tool refuses to say, the anatomy of a
  run, the 22 extractors and 17 sinks, the public-repository evidence, how the suite guards itself,
  prior art, and the integration surfaces. No scripts, no external requests. Every number on it is
  re-derived from the tree by `tests/test_explained_brief.py` (extractor/sink counts, corpus pins,
  proof results, field-review totals, required checks, Docker pins), so the page cannot drift
  silently; the stated test count is checked as a floor, never an equality, so release PRs are
  not blocked by it.

### Changed
- README "Status / roadmap" refreshed, and `AGENTS.md`'s pinned test count updated — both are
  metrics-consistency anchors the brief is checked against.

### Fixed — the substance of #142 and #143, with the near-miss controls

- **A sender check behind an inert alias now counts** (`_sender_control`). `const { origin } = sender;`
  before the guard is the common modern shape, and it was uncredited: `guarded_body` requires the
  body to START with `if (`, so any binding in front of the check made the whole handler read as
  unvalidated. That first-statement rule is right — a guard running after something already acted on
  untrusted input is too late — but a binding acts on nothing. An inert prologue of sender aliases is
  now rewritten back to direct `sender.<prop>` reads. Three things keep it from becoming a false
  negative: only `const/let/var x = sender.<id|origin|url>` and `{ id, origin, url }` destructuring
  count; anything else in the prologue (a call, an await) abandons the rewrite; and an alias **rebound**
  anywhere in the body disqualifies the handler, because the value checked is not the value used.
- **PII projections that demonstrably remove the field are no longer raw-entity exposures.**
  Destructuring rest, `omit`/`_.omit` of PII fields, `pick`/`_.pick` of only non-PII fields, and the
  `.map` forms of each. The near misses still report: a `pick` that KEEPS a PII field, an `omit` that
  removes only non-PII, a rest-destructure that drops nothing sensitive, and a projection bound to a
  different name while the raw entity is the one sent. The interpolated binding name is now
  `re.escape`d — it originates in scanned third-party source.


### Fixed — two detector false-positive sources, with the controls

Lands the verified parts of #128 and #143 against current `main`, each with the paired
true-positive control the original PRs omitted.

- **`timing-unsafe-compare`** no longer fires on `password.length === 0`, `api_key.type === 'test'`
  or a `0`/`"0"` sentinel — a length is not a credential and a zero comparison is a presence check.
  A real `password === req.body.password` or `apiKey === suppliedKey` still fires, including when a
  length guard sits beside it.
- **`weak-password-hash`** no longer fires on `md5(req.body.id)` inside a password-ish function: an
  identifier is not a credential, and hashing one to mint a token is a different bug class rather
  than an absence of one. The exemption belongs to its own argument and never to the function — a
  real `md5(password)` beside an exempt hash still fires in either order.
- **`_sender_control`** (browser extensions) recognises four more shapes of the same check:
  optional chaining, `!`-negation, loose `==`/`!=`, and Yoda conditions. A handler with no sender
  check, a wildcard origin, a check on the *message* rather than the sender, and a reassigned
  `sender` are all still reported.

Alias resolution from #143 is deliberately **not** included: it never fired end-to-end and the PR
carried no test for it. Crediting a local alias would need a control proving a reassigned alias is
still reported, since an alias can be rebound between the binding and the check.

### Fixed — the calibration table's prose contradicted its own counts

- **The calibration table's `limitation` contradicted its own counts.** It stated "per-class cells
  are all below min_n=5, so the runtime falls back to the per-label tier", while
  `missing-auth|MEDIUM` carries n=7 and is therefore served from the class tier. Caught while
  binding the technical brief to the artifact. The text now names the one cell that reaches the
  threshold, and a test fails if a usable cell is ever absent from that sentence — prose about
  evidence is held to the same bar as the evidence.

## [0.18.0] — 2026-09-22

Migration: **none required.** Every ledger and coverage field added here is additive, existing
fingerprints and baselines keep matching, and SARIF gains a location on results that previously had
none rather than changing any it already emitted. Two new flags are opt-in and default-off. The one
behavioural change a CI author might notice is that `websec run` no longer version-probes scanners
when `--scan` is absent — `doctor` and `--scan` are unaffected.

**P(real) now carries measured numbers.** Findings previously shipped an uncalibrated prior with a
`[0, 1]` interval; the corpus was relabelled finding-by-finding against source, so `LOW` is
0.545 [0.28, 0.787] and `MEDIUM` is 0.70 [0.397, 0.892] (Brier 0.2244 against a constant-0.5
reference of 0.25). Those rates were fitted **after** the four false-positive fixes below, so they
describe the current detector; 35 of 56 corpus findings remain deliberately unknown and are
excluded from every count rather than recorded as false.

### Added

- **A scan that analyzed nothing can no longer read as clean.** `SOURCE_EXT` was defined as
  `CODE_EXT | {…}` whose members `CODE_EXT` had since absorbed entirely except `.scala`, so the
  walker's "unsupported source" arm was reachable for exactly one language. A deliberately
  vulnerable Elixir application (raw SQL interpolation, `System.cmd` injection, a hardcoded
  credential, no auth plug) therefore produced `unsupported: []`, `gaps: []` and the headline
  *"REQUESTED CHECKS COMPLETED — 0 files read"*. The unanalyzed-source list is now written out
  independently of `CODE_EXT` and covers 43 suffixes across 30 languages. New coverage evidence:
  `files.unanalyzed_languages` (language → file count), `files.no_analyzable_source`, and the
  `language_without_analyzer` gap. The banner now leads with **NO ANALYZABLE SOURCE**, and an empty
  route table names the missing analyzer instead of blaming route discovery.
- **`thin_language_coverage` gap** for languages whose files *are* read but have no injection,
  secret or authorization rule (Swift, Kotlin, Rust, C/C++ — only the named configuration checks in
  `profiles`). Derived from the published `capabilities()` catalog, so adding a real ruleset removes
  the warning automatically.
- **`websec run --require-analyzed`** (exit 3) and **`websec gate --fail-on-missed`** (exit 1) —
  both opt-in. Default exit codes and the gate's recorded `passed` verdict are unchanged; only the
  text a model reads gains the disclosure. `--require-complete` deliberately stays silent for this
  case: nothing failed to execute, there was nothing executable. `--require-analyzed` shares exit
  code 3 with it, because covering no code is a coverage outcome rather than a usage error or a
  finding — it is never reported as a vulnerability.
- **Fitting objective recorded as a design constraint.** Any quantity fitted from labels is chosen
  by a strictly proper scoring rule (Brier or log score), never accuracy/precision/recall/F1, which
  are maximized by confident wrongness. Stated in `METHODOLOGY.md` § Layer 3b, `BENCHMARKS.md` § 2
  and `calibration.SCORING_RULE`; `websec calibrate` now prints the table's Brier score. Reported,
  never optimized — no runtime behavior depends on it.

- **The feedback loop is closed, without lowering the evidence bar.** `feedback.jsonl` was
  write-only: a false-positive report had no effect on any future confidence. Now a
  `--verdict false-positive` report also queues a **calibration candidate** — visible in
  `websec calibrate --review`, counted nowhere. Promotion requires an explicit
  `websec calibrate --accept <id> --reason "..."`, and is refused when the candidate was reported
  against a different `detector_revision`, because the rule that produced it may no longer exist.
  Acceptance flows through the same `record_samples` evidence bar as a dynamic-confirmed sample.
  `severity-wrong` and `false-negative` queue nothing: neither is a label about whether a reported
  finding was real. `feedback.jsonl` keeps schema 1.0, and feedback still never suppresses.
- **`websec calibrate --synthetic`** scores the repository's authored paired fixtures into a
  SEPARATE `calibration-synthetic.json`. `apply()` never reads it and it is never summed into
  `by_class_label`: pairs measure regression precision on cases the detector was written to handle,
  not the rate in real code. `websec explain <class>` prints it on its own line with its own
  caveat. A detector that fails to fire on a vulnerable variant is reported as a recall gap rather
  than silently dropped — a harness that scored nothing would otherwise publish a perfect table.
- **A class earns a published cell only from reviewed labels.** `websec calibrate` previously
  treated any class appearing in `corpus.json` as researched, including the historical class-level
  wildcards (`location_contains: "*"`, `is_real: null`) that cannot separate a real vulnerability
  from a false positive within the same class. `calibration.reviewed_classes` now requires
  `review_status: "reviewed"` plus an explicit boolean `is_real`; everything else falls back to the
  wider label tier, and `calibrate` names the classes it excluded. Every shipped truth entry
  carries a `promotion_requires` block stating what a reviewer must supply.

- **Disposition — a third axis, advisory and separate from severity and confidence.** Each finding
  gains a `triage` block saying whether an agent can act alone. `agent-fixable` requires BOTH a
  local code/config remediation AND a mechanical verification in the fix prompt; everything else,
  including unknown classes, is `human-required` with a per-class reason. 9 classes of 73 qualify.
  Derived from a static policy published by `websec capabilities` alongside the verification that
  justifies each entry, so the rule can be argued with rather than inferred. Nothing gates on it:
  `gate.verdict`, `--fail-on`, `fpfilter` and the baseline ignore it and it is absent from SARIF, so
  a HIGH-severity agent-fixable finding blocks a gate exactly as before. `agent-fixable` means an
  agent may PROPOSE the patch; repair-plan prerequisites are unchanged and a human reviews every
  diff. New briefing section §4d shows the three axes, sorted by severity → P(real) → disposition.
- **Four missing mechanical verifications added to the fix prompts** (`incomplete-hsts`,
  `content-sniffing`, `subresource-integrity`, `timing-unsafe-compare`), which previously fell back
  to the generic "write a regression test". These were real gaps in the fix prompts independently of
  the triage work, and they are what make the agent-fixable invariant true rather than aspirational.

### Fixed — the dynamic probe imposed its own login shape

`mint()` sent `{"email": ..., "password": ...}` unconditionally, so any API that authenticates with
`username` — VAmPI, and a large share of real ones — could never mint a token. The BOLA matrix was
then skipped with "could not mint both agent tokens", which reads like a credential or network
problem rather than a shape websec imposed on the target. The role object is now sent as written,
so it carries whatever the app expects; `email` + `password` is simply one such shape and keeps
working unchanged, `_`-prefixed keys stay comments, and the login-redirect refusal (bug-208) is
unaffected. When the login response carries no user object, the identity falls back to the
credential that was sent, so two agents remain distinguishable in the report.

### Fixed — SARIF results without `locations` no longer reject the whole upload (#147)

GitHub Code Scanning rejects the **entire** SARIF file when any result carries no `locations`, so
one unanchorable finding discarded every valid result with it — turning a green security posture
into a red CI job for a reason unrelated to the repository. Two causes, both fixed:

- `Dockerfile` (and `Makefile`, `Jenkinsfile`, `Gemfile`, …) failed the path test, which required
  an extension or a `/`, so an IaC finding naming one exactly lost its location. Extensionless
  build files are now recognised as the real artifacts they are.
- A genuinely project-level finding — deployed response headers, a policy spanning several routes —
  has no file at all. It is now anchored at the repository root and marked `projectLevel`, with the
  conceptual location preserved verbatim in `locationHint` and in the location's own properties. A
  route path is still never emitted as a file URI, which was the original reason these results were
  left unanchored.

### Added — the report says how to dispute a finding (#141)

The offline-verdict path was undiscoverable from the report itself: findings were listed and
nothing beside them said how to say one was wrong, so the calibration loop had no way to receive
the data it most needs. The findings ledger section now names the exact command, states that the
record is local and metadata-only, that nothing is sent anywhere, that it does **not** suppress
(`.websec-ignore` is for that), and that a false-positive verdict queues a calibration candidate
which changes no number until a human accepts it.

### Added — the calibration table carries measured numbers again

The corpus was relabelled finding by finding against source at the pinned revisions, replacing the
class-level wildcards (`location_contains: "*"`, `is_real: null`) that could not separate a real
vulnerability from a false positive inside the same class and were therefore quarantined. 14
reviewed entries across 9 attack classes, each carrying the reviewer's reasoning and the revision
it was read at.

Measured after the false-positive fixes below, so the rates describe the current detector:
**LOW 6/11 = 0.545 [0.28, 0.787] · MEDIUM 7/10 = 0.70 [0.397, 0.892]**, Brier **0.2244** against a
constant-0.5 reference of 0.25. Every finding now reports a measured `p` with its `n` and `basis`
instead of the uncalibrated prior — on NodeGoat, 3 findings resolve from a class-specific cell and
17 from the label tier, none from the prior.

35 of the 56 corpus findings remain **unknown** and are excluded from every count rather than
recorded as false. That is deliberate: an unverified label is what got the previous table
quarantined, and `websec calibrate` now prints which classes it excluded.

- **A class earns a published cell only from reviewed labels**, and the shipped corpus now has
  nine. `--claimspec` exports them with `evidenceStatus: verified`; a table still marked
  `historical-unverified` is quarantined exactly as before, proven against a synthetic historical
  table so the rule survives the relabel.
- **Tutorial and documentation code samples are no longer reported as findings.** A sink inside
  `<pre>` or `<code>` in a markup file is displayed source, not executed source: NodeGoat's
  tutorial pages documented `eval(req.body.preTax)` under the caption "Insecure use of eval() to
  parse inputs", and websec reported the lesson. 7 of 27 NodeGoat findings. Masked only for markup
  suffixes, never for `.js`/`.ts` where the same characters are code, and newlines are preserved so
  reported line numbers stay true.
- **Personalization is no longer claimed when nothing was folded in.** Queuing a pending feedback
  candidate creates the local overlay, which made the caveat read "+0 evidence-backed local
  sample(s) folded in (personalized to your apps)" — a false statement about the number.

### Fixed — `websec run` no longer version-probes scanners it will not run

Scanner version-checking (0.17.0) spawns `<binary> --version` for every scanner on PATH. Measured on
a machine with the full toolchain, that was **3.4s of a 3.5s run** — on the default path, where
`--scan` was not given and none of those scanners execute. The version answers "is this build
compatible with the adapter's argv", which only matters when the scanner is about to run, so it is
now probed only with `--scan`. `doctor`, whose entire job is reporting whether the toolchain is
usable, still probes every time, and `--scan` records `reported_version`/`version_verified` exactly
as before. `websec run` on a small repo: **3.53s -> 0.14s**.

### Fixed — three systematic false-positive sources (corpus 184 -> 63 findings, -66%)

Found by labelling the pinned corpus (VAmPI, NodeGoat, DVGA) finding by finding against source.
Each fix ships with the control that must keep firing: the dangerous direction for a security tool
is the false negative, so a guard credited too generously is worse than one missed.

- **Vendored third-party assets are no longer scanned as your source.** `vendor/`, `dist/` and
  `node_modules/` were skipped by name, but a library dropped in `static/jquery/jquery.js` is none
  of those: on DVGA that produced **100 of 128 findings** (72 ReDoS + 28 XSS), all inside jQuery and
  Bootstrap. jQuery's internal regex is not your ReDoS and you cannot fix it. Detected by CONTENT —
  a `/*!` banner with a version or copyright, or a long line that is also DENSE — so an unknown
  library is caught and an app file named `jquery.js` is not. Density matters: a real source file
  padded with 25,000 spaces is an oversized scope that must still be analysed, not a bundle.
  Skips are counted and disclosed as a `walker_policy` gap. DVGA: 128 -> 25 findings, 5.4x faster.
- **A spec is no longer read as a handler.** A spec-first app has its OpenAPI document promoted to
  the route list (without that, the whole API reads as zero routes) — but authz then searched that
  YAML for `requireAuth`/`@login_required`, which a spec never contains, so every route came back
  unguarded. VAmPI reported 12 missing-auth findings, 6 of them on handlers that DO validate a
  token. `operationId` now resolves the operation to the file that implements it, falling back to
  the contract's own `security:` declaration, and leaving the route UNANALYSED when neither is
  available — a file never read cannot be said to lack a guard. The guard decision is scoped to the
  named function, because nine operations can share a file and disagree: crediting the file would
  have cleared `/users/v1/_debug`, an unauthenticated user dump. VAmPI: 17 -> 11, missing-auth 12 -> 6.
- **Express per-route middleware is credited.** `app.get("/dashboard", isLoggedIn, handler)` is the
  dominant Express guard form and was invisible: `alias_call` requires a CALL, and here the
  middleware is an argument REFERENCE. All 20 NodeGoat routes reported unguarded when 12 are
  protected. Now resolved per registration, through local bindings
  (`const isLoggedIn = sessionHandler.isLoggedInMiddleware`), and only for names that read as
  AUTHENTICATION — a role-only name or a `rateLimit` is not proof identity was established, and
  every registration of a path must be guarded so one protected copy cannot vouch for an
  unprotected twin. NodeGoat: 39 -> 27, missing-auth 15 -> 3.

Also: target source is parsed with warnings suppressed, so a deprecation or invalid-escape warning
in the code under analysis (VAmPI raises one) no longer surfaces as output from this tool.

### Changed — README

Corrected five inaccuracies and shortened the trailing review notes: the stale "first PyPI release"
install caveat (0.16.0 is published), "four ways" over a five-row table, the opening and flow
diagram implying the static scanners run without `--scan`, and the Docker section claiming the image
bundles every scanner when it carries Noir + Trivy + Gitleaks + Semgrep + Checkov. Added
reader-visible links to DocGuard and TestGuard near the introduction.

All additive: no finding, severity, confidence, fingerprint or SARIF output changes on any existing
fixture, and no probability moves without an explicit human acceptance. New coverage gaps are scope limitations (`execution: false`), so `execution_complete` and
`--require-complete` semantics are untouched. Specification:
`specs/002-calibration-honesty-and-structural-coverage/spec.md`.
## [0.17.1] — 2026-09-22

### Fixed
- **The 0.17.0 CLI's own `--help` contradicted the binary.** `--require-complete` read "exit 2 when
  requested checks cannot complete" while the command actually exits 3; `--fail-on` and `--scanners`
  carried the same stale claim, as did two sentences in `docs-canonical/ENVIRONMENT.md` and one in
  `docs-canonical/SECURITY.md`. The 0.17.0 exit-code split updated README, METHODOLOGY, the agent
  instruction block and the shipped skill, but not the argparse help — the text a user is most
  likely to read. Documentation that contradicts behaviour is worse than none, because a CI author
  will believe it. A test now scans argparse help and the canonical docs for the stale claim.
- **A timing-dependent test in `test_intel`.** `gzip.compress()` stamps the current epoch second
  into the gzip header, and the feed fixture was built once per refresh, so two builds that straddled
  a second boundary produced different source bytes — and `snapshot_id`, which hashes them, was right
  to differ. Pinned with `mtime=0`, plus a test asserting the fixture is byte-stable across calls.

### Unchanged
- No behaviour change. Exit codes, the ledger schema, SARIF and baselines are all identical to
  0.17.0; this release only corrects what the tool SAYS about itself.

## [0.17.0] — 2026-09-22

### Changed — BREAKING
- **Exit codes split so CI can tell a vulnerability from a broken toolchain.** `0` clean · `1`
  findings at or above `--fail-on` · `2` usage/configuration error · `3` requested checks did not
  complete. Exit `2` previously meant *incomplete*; a CI job that tested for `2` to detect an
  incomplete run must now test for `3` (or read `coverage.execution_complete`, unchanged).
  A run that is both gate-failing and incomplete exits `1` and warns that the count is a floor;
  `gate.failure_kind` records `findings` / `incomplete` / `findings+incomplete`.

### Fixed
- **osv-scanner produced nothing on most repos.** The adapter omitted `--recursive`, so v2 only
  extracted from the top-level directory: any repo with lockfiles in subdirectories aborted with
  "No package sources found", wrote no output, and was recorded as `osv-scanner: error`. Dependency
  CVEs are the highest-frequency true-positive class, so this disabled the most productive scanner
  in the set. (bug-308)
- **A placeholder in `.env.example` was reported as a HIGH key.** The scanner and recon pipelines had
  drifted apart on secret tiering, and semgrep's secret rules (category `sast`) bypassed both. The
  doc/example/placeholder predicates now live in `extractors/base.py` and are applied as a post-pass
  to every secret-like finding. A provider-identified key (`sk_live_`, `AKIA`, …) is never demoted on
  value shape. (bug-312)
- **`X || 'dev-default'` guarded by a startup assertion no longer reports HIGH.** Both the semgrep
  post-pass and the recon detector now sweep the repo for an assertion on that env var
  (`if (!process.env.X) throw`, `assertEnv`, zod/joi/envalid schemas, Python `raise`/`os.environ[]`).
  Demoted and explained, never dropped; an unguarded fallback keeps its severity. (bug-316)
- **Unclassifiable scanner diagnostics fail loud** instead of reading as a clean scan. (bug-314)

### Added
- **`websec init`** scaffolds a `.websec-ignore` from what is actually in the repo — proposing only
  directories that exist and hold files, each annotated with its file count and reason. Prints every
  proposal before writing; `--dry-run`; refuses to overwrite an existing policy file without
  `--force`. (bug-315)
- **`websec doctor` version-checks.** Presence on PATH is not compatibility: a scanner whose CLI does
  not match our invocation runs and fails silently. Registry entries carry `min_version`; `doctor`
  reports each version and exits `2` when a selected scanner is incompatible. (bug-308)
- **Clustered view.** `clusters[]` + `cluster_summary` in the ledger and a §1a section in REPORT.md
  group findings by rule, and history-only secrets by the commit that removed them — 163 findings
  read as 13 distinct issues on the verification fixture. Presentation only: `total`, `--fail-on`
  counts, per-site fingerprints, SARIF results and baselines are untouched. (bug-311)
- **Secret provenance.** Every gitleaks finding carries `in_tree`; a finding whose file is gone is
  labelled `in-tree: false` with `commit`/`commit_date` (from gitleaks' own record) and the
  rotate-not-delete remediation. (bug-310)
- **Confidence on every finding**, with a `confidence_basis` explaining it, plus `instance_id` — a
  portable per-occurrence id (`rule_id` names the detector, not the site). Emitted alongside
  `fingerprint`, so existing baselines keep matching. (bug-313)
- **Rule-level coverage gaps.** A scanner that ran but whose rules timed out is `outcome: partial`
  with the rule IDs named in a `scanner_rules` gap, instead of a bare `semgrep: error`. (bug-314)


## [0.16.0] — 2026-09-18

Migration: **none required — the release is a single additive export; no existing artifact, schema or
command changes.**

### Added

- `websec calibrate --claimspec PATH` exports the calibration the runtime uses (shipped table plus
  local overlay, merged) as a claimspec v1 `calibration` document, the Guard-family shared format
  (testguard `spec/`, calibration kind from testguard#94/#95). The translation is field for field:
  corpus, caveat, limitation, evidence status, the `minN` floor, the per-confidence backoff tier
  and the labelled uncalibrated prior all carry over, and every cell keeps raw `n`/`positives` so
  `p` and the Wilson interval are recomputable and two tables merge by summing counts. `-` writes
  to stdout. The writer refuses a cell whose stored `p`/`ci` do not reproduce from its counts.
  Additive only: the internal `calibration.json` shape, the local overlay's `schema_version: 2`,
  the ledger's `calibrated` block and the runtime fallback cascade are unchanged.
- A round-trip test hands every emitted shape (shipped, quarantined runtime, overlay-only, merged)
  to the spec's own Node validator, which recomputes each `p` and interval. It runs when `node`
  and a testguard checkout with the calibration format are present (`WEBSEC_CLAIMSPEC_SPEC_DIR`,
  or the sibling `../testguard/spec`) and is skipped with a stated reason otherwise, never
  silently passed. No new runtime or test dependency.

## [0.15.3] — 2026-09-18

Migration: **none required — every change is additive or a test-only fix.**

### Added

- `websec demo` scans a bundled sample app and summarises what it finds, so the output
  can be seen before pointing the tool at anything you care about. It is a real run
  through the same recon and ledger code as `websec run`, not a recorded transcript, and
  it writes only inside a temporary directory that it removes afterwards.

  The sample ships as `.txt` so nothing imports, lints or executes it, and it deliberately
  carries no credential-shaped strings — a planted fake credential inside an installed
  package gets flagged by other people's scanners pointed at site-packages. It plants
  injection and missing-auth classes instead. An empty result is reported as a detector
  bug and exits 1; it must never read as a clean bill of health.


### Added

- `websec explain <attack-class|CWE-id>` answers offline what a finding class means, what
  would confirm or refute it in your code, the remediation pattern, and whether a
  calibrated cell actually exists for it. A ledger entry names a class and cites a CWE but
  carries none of that, so an agent either trusts every lead or none. Resolves all 73
  shipped classes and by CWE id, refuses an ambiguous CWE rather than guessing, and
  suggests near matches for a typo. `--list` enumerates the classes. Built from the
  shipped STANDARDS/REMEDIATION/calibration data, so there is no second source of truth.
- `websec feedback --verdict false-negative --attack-class <class>` reports something the
  tool missed. It takes no fingerprint and reads no ledger — the report is that nothing was
  produced, so requiring the findings artifact would gate it on the very thing that is
  absent. Metadata-only by construction; a supplied filename contributes only its suffix.


### Fixed

- The test suite is now hermetic against a developer's global gitignore. Seven fixtures
  pinned `user.email`, `commit.gpgsign`, `core.autocrlf` and `core.hooksPath` but not
  `core.excludesFile`, so a global ignore listing `__pycache__/` hid untracked paths from
  `git status --porcelain` inside the fixture repo — one test passed locally and failed on
  CI for exactly that reason. The `hermeticity (hostile git config)` job now also
  manufactures a global gitignore, so the whole class is detectable rather than relying on
  a developer happening to have one.


### Added

- `websec doctor` now reports where the running engine came from, not just its version.
  A stale wheel installed from `/tmp`, an editable checkout, a source tree and a clean
  index install all print the same `__version__`, so a review can cite a version that
  never matched the code that produced it. Classification uses PEP 610 `direct_url.json`
  plus the metadata directory and makes no network call, so it works in the offline core
  pass. Anything that did not come from an index is flagged, and importing code from
  outside the installed distribution is called out separately.

  This exists because a `pipx` install pinned to `file:///tmp/websec_validator-0.14.0-py3-none-any.whl`
  stayed two releases behind while `pipx upgrade` reported "already at latest" — upgrade
  re-resolved the same file rather than the index, and nothing in the tool's own output
  disclosed that the engine was not from PyPI.


## [0.15.2] — 2026-09-18

Migration: **none required.** Two commands that exited 0 without doing their work now exit 2.

### Fixed

- A mistyped or unavailable subcommand no longer exits 0. `websec <word>` falls back to
  `run <word>` for point-and-go, but the fallback was unconditional, so any unknown word
  became a scan target: `websec gate --help` on a build without `gate` printed `run`'s help
  and exited 0, making a missing command indistinguishable from a present one. The fallback
  now requires the argument to be an existing path, and otherwise exits 2 with a near-match
  suggestion. `websec <existing-path>` is unchanged.
- `websec gate` no longer reports a pass when it could not determine what to analyse. If
  `git status` failed — timeout, `index.lock` contention, non-zero exit — the changed-file
  set came back empty and labelled `working-tree`, which is exactly what a genuinely clean
  tree returns, so the gate passed having analysed nothing. That state is now
  `working-tree-unavailable` and exits 2. A genuinely clean tree still passes.


## [0.15.1] — 2026-09-18

Migration: **none required.** No schema, contract or CLI surface changes.

### Changed

- The CI test floor is now derived from the base commit instead of stored as `MIN_TESTS`.
  A stored floor was a shared counter that every branch adding tests had to edit, so two
  branches adding the same number of tests bumped it identically and merged cleanly while
  being jointly wrong — which happened, leaving the floor two below the real suite with no
  conflict and no error. `.github/scripts/test_floor.py` counts the base commit's suite in a
  throwaway worktree and compares, so there is no number for two branches to disagree about.
  A deliberate removal is still allowed via a `Test-Removal: <reason>` commit trailer, which
  keeps the reason in the history. Discovery errors are a hard failure rather than a count,
  because an unimportable module collapses to a single `_FailedTest` and would otherwise
  understate a whole file.


### Fixed

- Calibration no longer claims corpus provenance it does not have. When no shipped
  `calibration.json` is available and the table is built only from the operator's own confirmed
  local samples, the caveat attached to every finding previously read "calibrated on a
  deliberately-vulnerable app corpus; skews optimistic on clean production code" — a provenance
  and a bias direction that describe the shipped corpus, not local data. That path now carries its
  own label plus `corpus: []` and `shipped_table: false`. Tables built from a shipped corpus are
  unchanged, including the personalization suffix when local samples are folded in.

- The Docker image builds again. `ARG TRIVY_VERSION` pinned 0.58.1, whose GitHub Release and
  assets have since been deleted upstream; the installer downloads release assets, so the build
  failed at that step. Pinned to 0.74.0, the current release. The git tag for 0.58.1 still
  resolves, which is why this looks fine until the asset fetch runs.


## [0.15.0] — 2026-09-16

Migration: **none required — every change is additive.** The ledger gains optional `attribution`
and `gate` objects, findings gain an optional `scan_mode`, facts gain an optional `analysis_scope`,
and `manifest.json` gains `artifact_digests`. No field was removed or made required and the envelope
stays at schema 2.0, so an existing consumer keeps working unchanged.

Security note: `--network` adds a new, opt-in, third-party egress path. It is off by default, sends
bare package names only, and suppresses names this repository publishes before any request. See
[SECURITY.md](docs-canonical/SECURITY.md#dependency-existence---network).

Not re-run for this release: the vuln-app corpus proof. The historical 10/10 result belongs to an
earlier detector revision and is not renewed by this version.

### Added

- `websec feedback` records an operator verdict that a detector is wrong — `false-positive` or
  `severity-wrong` — against a finding's fingerprint, appends it to `websec-out/feedback.jsonl`
  and prints a prefilled issue link. It is offline: the link is text, nothing is sent or opened.
  Records are **metadata-only** by default (stable identity, classification, calibration
  provenance, standards citations, file extension); titles, routes, paths and evidence prose are
  withheld because a finding can point at a secret. `--include-snippet` opts in, marks the record
  `with-context`, shows it before writing, and refuses without `--yes` outside a terminal.
  Feedback never suppresses — `.websec-ignore` remains the way to silence a finding locally.

### Added

- **`websec attest` projects an existing run into a per-control audit-evidence table.** It computes
  nothing: it reads the artifacts a run already wrote and reports which audit-relevant facts websec
  holds and which it does not. **Gaps are listed before evidence** in both the data and the
  rendering, because a table that leads with coverage invites absence to read as satisfaction; on a
  typical run 5 of 12 rows have no websec evidence at all, and the output says so plainly. Formats:
  human-readable, JSON, and an **unsigned in-toto Statement** — unsigned by design, because a
  websec-signed attestation would attest only that websec ran, whereas one signed with the
  organisation's own key and identity is verifiable.
  It renders no verdict, score, percentage or badge, and the word "compliant" appears in no output
  format; a test enforces that. Compliance is an attribute of an assessed entity determined by a
  qualified assessor, not a property a tool can confer. Approver independence, rollback and PCI
  6.4.2 runtime protection are declared non-goals **in the artifact**, and the output states that
  the local gate is bypassable and its bypass record is not exhaustive.
  Citations are exact and tested, because the obvious ones are wrong: EU DORA change management is
  Commission Delegated Regulation (EU) 2024/1774 Art. 17 (the RTS under DORA Art. 9(4)(e)), not
  DORA Art. 17, which is incident management; there is no SOX article for ITGC, whose domains come
  from SEC Release 33-8810 §II.A.2.d; and PCI DSS 6.2.3 permits automated review while 6.2.3.1 is
  conditional on choosing manual review, so websec is deliberately not offered against it.
- **`websec run --network` verifies that declared dependencies actually EXIST** — the AI
  slopsquat / hallucinated-dependency class, which no offline check can reach. Opt-in, like
  `--verify-secrets`: it sends bare package **names** — never versions, paths or repository
  identity — to `registry.npmjs.org` and `pypi.org` via HEAD requests that transfer zero body
  bytes, under the same host allowlist, redirect re-validation and bounded-read rules as the
  threat-feed refresh. 52 real dependencies resolve in ~2.8s at 8 workers and 20 requests/second.
  `--network-dry-run` prints the exact list and sends nothing.
  **Suppression happens offline, before any request**, because a private name that reaches a public
  registry cannot be un-sent — and a 404 on an internal name tells an attacker exactly which name
  to squat, so the check could otherwise create the dependency-confusion opportunity it exists to
  find. Names this repository publishes (resolved through the real workspace graph, not a
  spec-prefix guess), scopes bound to a private registry by `.npmrc`/`.yarnrc.yml`, and pip
  `index-url` overrides are all subtracted first. Verified on the monorepo where the naive version
  had a **100% false-positive rate**: the private `@repo/cdk-lib` — declared `"*"`, not
  `workspace:*`, so the existing prefix filter could not catch it — is now suppressed offline, and
  52 of 52 remaining names resolve with **0 false positives**.
  A 404 is split using offline lockfile evidence: a `resolved` URL plus an `integrity` hash proves
  the name once published, so it is reported as `dependency-unpublished-or-removed` — packages
  pulled for malware look exactly like this — rather than `dependency-nonexistent`. Different
  cause, different remediation.
  Findings are ledger-bound at MEDIUM severity and LOW confidence and are **not `--fail-on`
  eligible** unless `--fail-on-network` is given as a second, explicit decision: the UNKNOWN rate is
  non-deterministic and outside operator control (measured 0%, 0%, 0% and 4.5% across four
  identical runs), so gating would make registry availability a dependency of shipping. UNKNOWN is
  neither clean nor missing — it records a coverage gap and makes execution incomplete. Every
  result states that **a 200 is not evidence of safety**: a squatter who has already registered a
  hallucinated name also returns 200, which is the successful attack rather than the clean case.
- **`websec hooks install --agent` puts the gate inside the agent loop.** A `PostToolUse` hook on
  `Write|Edit|MultiEdit` runs `websec gate` on the file just written and exits 2 on a blocking
  finding, which stops the loop and shows the finding and its remediation to the model as a retry
  signal. Measured at 0.30s to block, 0.15s for an edit no detector reads. It is `PostToolUse` and
  not `PreToolUse` because at `PreToolUse` the file does not exist yet, so there is nothing to scan.
  The hook runs the gate **in-process**: as a subprocess, an exit code of 1 for "module not found"
  was indistinguishable from the gate's exit 1 for "blocking findings", so a broken check read as a
  finding. It **fails open, loudly** — a check that blocks every edit when broken gets uninstalled —
  and it deliberately does **not** honour `WEBSEC_SKIP_HOOK`, because the agent can set an
  environment variable. Installation is a structural merge into `.claude/settings.json` that
  preserves your own settings and hooks, is idempotent, and refuses to overwrite a settings file it
  cannot parse. The plugin ships `hooks/hooks.json` and a `websec-agent-hook` console script,
  verified from an isolated built wheel in a clean virtualenv. **This is developer ergonomics, not
  a compliance control**: settings files are editable, so only managed policy settings are
  unbypassable, and the install output says so.
- **`websec gate` — a fast scoped pass/fail for inside the agent loop.** Measured at **0.3s** on a
  one-file change. It analyses the files you just changed and exits 0 (pass) or 1 (blocking
  findings), with 2 reserved for a usage or target error so a harness can tell a failed check from
  a broken one. The default scope is the **working tree** — tracked modifications plus untracked
  files — because agent edits are uncommitted by definition and `diffscope`'s three-dot
  `base...HEAD` sees only committed work, returning nothing for the exact case this exists to catch.
  It writes nothing, publishes no run directory and never advances an accepted baseline: a fast
  scoped check is not a review, and the verdict says so inline. The default threshold is **medium,
  not high**, because command injection and SSRF on agent-written code are frequently rated MEDIUM
  and a HIGH default would look like it worked while missing the main case; `--min-confidence` is
  available for teams that measure the low-confidence leads as too noisy, and no confidence floor
  is applied by default because in the loop a false block costs one turn while a miss ships.
  Requested paths that were never analysed are reported as `missed`, never as a clean result.
- **`websec run --only PATH` narrows ANALYSIS, not just the report** — the basis of an in-loop
  security gate. `--diff` scopes what is *reported*: measured at 42.2s versus 43.0s for a full run
  on a 320-file repo, because 99% of the cost is extractors running over the whole tree. `--only`
  changes what is read and matched, measured at **4.3s versus 43s (about 13x)** for a one-file
  scope. It is two-tier by design: the tree is still walked in full, so stack detection, ignore
  policy, fixture classification and glob discovery are unchanged — a scoped run of one Python file
  in a Deno repo still detects Deno. Files are analyzed **in place**; copying them into a temporary
  tree was measured to manufacture 3 CRITICAL and 1 HIGH findings purely from losing path context
  and the ignore policy. A requested path the walker never selected is reported as `missed` in
  `analysis_scope`, never as a clean result. Verified on this repository: scoping to the 17 files
  carrying findings produced **0 new findings and 0 lost**, and a parity test now enforces that
  scoped findings are a subset of full-tree findings with unchanged severities.
- **Runs now record WHICH CHANGE they describe, graded by how much the evidence is worth.** A new
  `attribution` object carries the commit SHA, whether the tree was clean, branch, author/committer
  email, commit-signature status and key fingerprint; CI-minted context (provider, repository, run
  id, workflow ref, triggering actor) when a GitHub Actions or GitLab CI runner injected it; and a
  `corroborate_at` link telling an assessor where to check the claim against a system websec does
  not control. `assurance` is **computed** — `ci-minted` > `vcs-observed` > `self-asserted` > `none`
  — and is never accepted as input. `--actor` / `$WEBSEC_ACTOR` and agent model/harness/session are
  recorded under `declared` with an inline warning that they are unverified: a value the runner can
  set to any string is a label, not audit evidence. The object also states, in the artifact rather
  than only in the docs, that approver independence is **not** evidenced — that lives in a forge
  approval record, not a scan. `attribution` is a **sibling** of `verification_context`, never
  merged into it, because repairs compares that object by strict dict equality and an added key
  would invalidate every previously emitted repair plan.
- **The CI gate's verdict is now recorded as evidence, not only as an exit code.** `--fail-on` was
  evaluated *after* the artifacts were written and *after* the run was published, so nothing in the
  run directory said which gate ran, at what threshold, against which baseline, or whether it
  passed. The verdict is now computed before anything is written and stored on the ledger as
  `gate` — threshold, `new_only`, baseline identity, diff scoping, count at or above threshold,
  verdict (`pass` / `fail` / `incomplete` / `not-evaluated`) and exit code — so the artifact and
  the process exit code cannot disagree. The record states inline that a client-side gate is
  advisory unless run as a required status check: it cannot evidence that it ran for every change.
- `manifest.json` now records a sha256 of every artifact the run emitted. The input side was
  already content-addressed but the output side was not, so a finding could be deleted from a
  written ledger in a text editor with nothing to contradict it. This is integrity, not
  tamper-proofing — anyone who can edit an artifact can recompute the manifest — and the note
  beside the digests says exactly that.
- `websec repair-verify --out RESULT.json` persists the verification result. The bound
  original/target repair evidence is the strongest artifact websec produces and it previously
  existed only on stdout and as an exit code. The write refuses to overwrite an existing file, so a
  result can never clobber an input or prior evidence.
- **An honoured `WEBSEC_SKIP_HOOK` bypass now leaves a durable record.** The test was the first
  statement in the generated hook, before the interpreter was resolved and before any Python ran,
  so a skipped gate produced no run directory, no `hook.log` and no stderr line at all. The hook now
  appends a JSONL record (hook kind, HEAD, timestamp, `scanned: false`) to
  `$GIT_DIR/websec-guardrail/bypass.jsonl` and says so on stderr before exiting 0. The escape hatch
  still works — this records it, it does not block it. Every record and the `read_bypasses` reader
  carry the limitation inline: websec cannot observe `git push --no-verify`, an uninstalled hook or
  a deleted one, so **an empty bypass log is not evidence that no bypass occurred**.
- Agent-config detection now covers hosts beyond Claude Code: Cursor, VS Code, Gemini, Codex,
  Continue, OpenCode, Zed, Windsurf, Cline, Roo, Aider, Qwen and Warp. Committed literal
  credentials in an MCP `env`/`headers` block, unpinned MCP servers, non-vendor LLM base URLs and
  the hidden-unicode rules-file backdoor are found in those hosts' config and instruction files.
  This deliberately extends the named ALLOW-LIST, not the walker: a broad sweep over agent
  directories was measured against 1,515 agent files in 33 repositories and produced 0 true
  positives and 1 false positive, because those directories hold worktree copies and cached
  scanner output. The widened list finds 0 findings across 10 real repositories.
- The non-vendor base-URL check now runs over every allow-listed file rather than only the ones
  that parse as JSON. It is a text regex, and `.codex/config.toml`, `.windsurfrules` and the
  `*.md` instruction files are exactly where a committed third-party LLM endpoint hides.

### Fixed

- **Gitleaks now scans the working tree as well as git history, closing a false-clean.** The
  adapter only ever ran `gitleaks detect --source`, which reads the **commit graph only**, so a
  secret written but not yet committed was invisible to gitleaks on every target. Verified: an
  uncommitted `.env` holding a live-shape GitHub PAT yields 0 findings before the fix and 1 after.
  Trivy `fs` was the only working-tree secret path, so a run selecting `--scanners gitleaks`
  reported a clean tree that was not clean. Gitleaks now runs **two disjoint passes** — history
  (`gitleaks git`) and working tree (`gitleaks dir`) — because neither surface subsumes the other;
  history mode remains load-bearing for the HISTORY-ONLY "rotate, don't just delete" annotation.
  Each finding records `scan_mode` (`git`, `dir` or `git+dir`) through to the ledger, and a secret
  seen by both passes collapses to one finding, so recall rises without inflating counts.
  `--scanners gitleaks` selects both passes. On pre-8.19 gitleaks, which has no `git`/`dir`
  subcommands, a cached capability probe falls back to the legacy `detect` spellings; a failed
  probe assumes legacy rather than skipping the scan.
- Recon no longer enumerates `.codex/` as target application source. It was the one member of the
  agent-tooling family missing from the traversal skip set, so a repository using Codex could have
  findings raised against its own agent hooks configuration.


## [0.14.0] — 2026-09-14

Migration: [0.14.0 migration guide](docs/MIGRATING-0.14.0.md). Facts, ledger and envelope move to
schema 2.0; complete execution is distinct from complete protection.

### Security
- Reject nested output `runs` symlinks and non-directories before analysis or dynamic probes;
  preserve explicit operator-selected output-base aliases while retaining stable-tree assumptions.
- Refuse foreign agent skill files and ambiguous managed blocks before install/uninstall writes;
  preserve surrounding text, historical generated CRLF headers and existing user policy.
- Select agent-review artifacts from this invocation's JSON envelope, rejecting symlink aliases and
  stale `latest` fallback. Guidance preserves partial execution, provenance and evidence uncertainty
  and no longer silently installs or upgrades the engine.
- Evaluate credential equality at the comparison, including reversed operands; unrelated
  constant-time helpers cannot hide a raw comparison. Distinguish literal presence/type checks
  from nonempty hardcoded credentials, keeping timing behavior an unverified LOW advisory.
- Isolate hook imports from target source, preserve foreign shell hooks, and keep accepted gate
  baselines separate from advisory/failed attempts. Changed severity/scanner policy triggers a full gate.
- Pass Action inputs through environment/argv, install its trusted source checkout and upload only
  the current attempt's SARIF; incomplete execution cannot select an older `latest` artifact.
- Bound retained source payloads to 64 MiB per context, preserve hashes for every analyzed symlink
  alias, and keep `.local` private regardless of case. Byte-budget losses make execution incomplete;
  the payload budget is not a process-memory limit.
- Validate imported SARIF rule/component references, invocation outcomes, kind/level pairs and
  lexical paths; cap expanded traces and metadata as well as input bytes. Never load referenced
  source, remote properties, fixes or commands. Ambiguous producer fingerprints stay report-bound.
- Keep cookie flags attached to each setter and PII controls attached to the returned value;
  comments, sibling handlers, ambiguous spreads and unused helpers cannot establish protection.
- Scope unsafe decoder decisions to executable authentication code and nosniff checks to browser
  responses; ZIP error text and non-response file streams no longer create those leads. GitHub
  expression checks exempt only exact documented numeric identifiers, retaining text/unknown inputs.
- Reject contradictory repair/proof completion evidence, serialize intelligence publication and
  compare each feed's publication date before accepting an update or reassessment.
- Bind sanitizer, redirect, token-cap and approval evidence to individual expressions and values;
  comments, unrelated calls, hoisted no-op helpers and inverted/reassigned approvals no longer hide
  unsafe sinks. Add Vue/Svelte/HTML template and module-variant intake with distinct sink occurrences.
- Keep service-specific guard evidence, routes and inventory joins scoped to the matching service;
  same-path sibling endpoints and ambiguous dynamic observations cannot inherit another service's result.
- Constrain repository reads to the selected root, apply exclusions consistently, prune private
  `.local` and skipped trees, reject special files, and disclose read/cap losses. Safe in-root file
  symlinks remain supported; directory symlinks are not traversed. POSIX descriptor-relative reads
  and pinned root identity narrow replacement races; stable checkout assumptions still apply.
- Require bearer authentication for loopback-only MCP HTTP, validate Host/Origin and request framing,
  cap request bodies/workers, enforce an absolute receive deadline, and recheck approved root identity.
- Preserve uncertainty in dynamic/DAST/calibration evidence. Status-only candidates and scanner silence
  cannot become confirmed findings or false-positive labels; quarantine legacy unproven samples.

### Added
- Bounded Python request-to-query assignment analysis with aliases, branch joins, matched tuple
  unpacking and separate SQLAlchemy bound-value evidence. Parse/work limits and later-loop-iteration
  gaps stay visible; no target execution, cross-function or fixed-point coverage is claimed.
- Opt-in pre-commit manifest and local/PR/weekly CI examples around existing entrypoints, with
  isolated trusted engine execution, separate target checkout, read-only permissions and current
  attempt artifacts. No hooks or schedules are activated by the examples.
- `research catalog` and `research evaluate --suite control-scope` expose all three shipped
  proposals/24 authored cases, aggregate and individual metrics, consistent detector revision and
  explicit human-review-only eligibility; empty/failed/inconsistent suites cannot pass.
- Bounded, data-only Django URL parsing for supported local mounts and view references; unresolved
  dynamic mounts remain attributed candidates with explicit gaps, never executed Python settings.
  Converter parameters use the existing path-parameter contract through CLI targeting and inventory.
- Manifest-aware framework/package-manager inventory across service roots, including Rust workspaces;
  dependency metadata is a stack hint, not deployment proof. React/native JSX alone does not imply
  a browser renderer; mixed browser services retain header-review coverage.
- Offline SARIF 2.1.0 import through repeatable `--sarif REPORT`: native tool/rule namespaces,
  fingerprints, ordered traces, suppressions, status and report SHA provenance survive into artifacts.
  Source freshness remains unverified; imported absence cannot prove a repair.
- Optional Bandit execution with built-in configuration, target configuration discovery disabled,
  inline `nosec` ignored, and native confidence/CWE/location preserved independently of severity.
- Nine named language/configuration profiles with manifest service boundaries, explicit completed/
  unknown/manual checks and an offline `capabilities` catalog. Synthetic paired controls describe
  narrow supported syntax; native memory-safety remains manual.
- Validated, dated FIRST EPSS/CISA KEV snapshots through explicit `intel refresh`, offline status and
  known-CVE reassessment with stable IDs and reopening events. Core scans never refresh implicitly.
- Data-only research proposal evaluation with development/holdout metrics and human-review promotion;
  corpus commit pins and revision mismatch diagnostics improve reproducibility without renewing old scores.
- Execution and scope manifests in `coverage.json`, facts, ledger, envelope, SARIF, and reports;
  `--require-complete` and severity gates return exit 2 for incomplete requested execution.
- Unique run directories with atomic publication of only completed executions to `latest`.
- Versioned semantic finding identities, legacy aliases, acknowledgement expiry, lifecycle events,
  and build-bound repair plans with offline `repair-verify` evidence validation.

### Changed
- Preserve CVE occurrences by manifest, package ecosystem and installed version, including advisory
  aliases and explicit false KEV values. Checkov resource IDs distinguish same-line findings, and
  native error/summary contradictions remain incomplete even when a usable partial report exists.
- Facts/ledger/envelope schema version is 2.0. Baseline disappearance is “no longer observed”,
  with deprecated `fixed_count` remaining zero. New, reopened, and changed findings gate baselines.
- Ignore policy defaults to the target only. Explicit invalid baselines/graphs and invalid or oversized
  scanner output are visible incomplete checks. Full scanner rule namespaces and native occurrence IDs
  survive normalization and de-duplication.

## [0.13.0] — 2026-09-11

### Fixed
- **`command-injection` missed `os.popen`, and `shell=False` could hide always-shell sinks
  (issue #101).** Two false negatives in the same sink, both silent:
  - `os.popen` was absent from the sink alternation while `os.system` was present.
    `subprocess.Popen` does not cover it — that alternative requires the literal `subprocess.`
    prefix. Added, along with `subprocess.getoutput`/`getstatusoutput`.
  - the `shell=False` precision guard is **file-level**, so a single safe
    `subprocess.run(argv, shell=False)` anywhere in a module suppressed the whole file's
    command-injection finding — including a tainted `os.popen`/`os.system`, which take a command
    string, have no argv form, and cannot be made safe by any keyword argument. The guard now
    stands down when an always-shell sink is present, and is otherwise unchanged.

  Verified end-to-end: on a Flask route doing `os.popen("ping -c1 " + request.args["host"])`
  alongside one safe argv call, 0.12.0 reports no sinks at all; this reports `command-injection`.
  Coverage-only — no finding that was reported before is suppressed now.

## [0.12.0] — 2026-09-11

### Fixed (post-tag hardening, included in this release)
- **Test suite was not hermetic against ambient git config (bug-217).** `tests/test_hooks.py`
  resolved the hooks dir through `hooks._hooks_dir()`, which deliberately honours
  `core.hooksPath` so the guardrail lands in Husky's dir on projects that use one. With a
  **global** `core.hooksPath` set — as agent sandboxes and Husky users have — every install in
  that class wrote to the shared hooks dir instead of the temp repo, and
  `test_uninstall_removes_pure_websec_hook` **deleted the real hook there while still reporting
  `OK`**. `tests/test_diffscope.py` had the same class of defect via `commit.gpgsign=true`
  (commits failed outright) and `core.autocrlf` (line-ending rewrites under exact hunk-range
  assertions). Both now pin the git settings they depend on locally, `test_hooks` additionally
  neutralises `GIT_CONFIG_GLOBAL`/`GIT_CONFIG_SYSTEM` for the git processes it spawns, and a new
  `test_hooks_dir_never_escapes_the_temp_repo` asserts the containment invariant directly so the
  silent-escape mode fails loudly instead of passing green.
- **Repo automation.** Branch protection on `main` requiring five checks; a `hermeticity` CI leg
  that runs the suite under a hostile global git config and verifies it writes nothing outside its
  temp repos; a `suite-integrity` leg enforcing a test-count floor (a deleted test makes a suite
  greener *and* faster, so nothing else catches it); and bot-PR triage/auto-merge plus a weekly
  release train. None of this changes the shipped package.

**Aim the pentest, then prove the aim.** This round adds the planning layer that turns websec's recon
into a testing plan, closes the loop with real scans — and then hardens the result against a class of
defect found by dogfooding: a transport or protocol reality (a redirect, a dead socket, a scanner that
never ran) being silently converted into a security verdict.

### Added — the planning trio

- **§3a Attack-surface inventory** + `attack-surface.json` — one ranked row per endpoint (method/path →
  handler → auth verdict → path params → risk tags → sinks in that file → an explainable risk score
  with reasons). The "test in this order" table. Sink attribution is FILE-scoped and says so.
- **§4b DAST prediction** — the concrete scanner alert each static finding will raise (`missing-csp` →
  ZAP 10038/10055, `sqli` → ZAP 40018 / sqlmap, `ssrf` → Nuclei OAST…), *and* the blind spots no
  scanner can find (BOLA, missing-auth, mass-assignment, RLS, secrets, supply-chain) with why — so a
  clean scan is never mistaken for "safe". Plus "scan answers not to trust at face value".
- **§5b Pentest runbook** — a phased, pre-aimed plan (safe recon → authz with two identities →
  injection at sink-backed endpoints only), each item carrying a real target, a tool command and a
  confirm/disconfirm oracle. Phase 3 is gated behind an explicit authorization warning.
- **§5c Fix prompts** — one paste-ready instruction per finding, each ending in a class-specific
  VERIFY step (BOLA → re-run the two-identity probe; secret → ROTATE, deleting doesn't un-leak).
- **§4c FP pre-triage** — tags findings a reviewer/LLM-reviewer routinely filters, with the reason.
  Tags only; never drops.
- **§3e OpenAPI contract** — shadow (undocumented) endpoints diffed from SOURCE, stale spec entries,
  and contract hygiene. An unusable spec produces NO verdict rather than a wrong one.

### Added — integration & coverage

- `websec run --diff REF` — PR scoping with exact changed-hunk line ranges (`diff-scope.json`), and
  `--fail-on` narrows to changed files.
- `websec emit-context` — recon as a Claude Code SessionStart `additionalContext` envelope, so any
  agent starts pre-scoped.
- `websec calibrate --ingest-dast` — feed a real ZAP/Nuclei report back to confirm/refute predictions
  and personalise `P(real)`.
- **Reachability + EPSS/KEV enrichment** for dependency CVEs ("reachable AND exploitable"), with
  `scripts/refresh-epss-kev.sh`.
- `--sbom` (CycloneDX/SPDX), **osv-scanner** wired as a second SCA engine, **gosec**/**Brakeman**
  per-language SAST, opt-in **TruffleHog** `--verify-secrets`, MCP `env`/`headers` secret detection,
  and HISTORY-ONLY secret flagging.

### Fixed — verdict correctness (the headline)

- **Redirects are no longer followed when judging auth** (bug-208). A route answering `307 → /login`
  was scored as the login page's `200` and reported **OPEN-no-auth** — reported live on a real repo
  against `/api/platform-admin/secrets`. All three auth probes were affected.
- **A 200 that means "denied"** (`{"user":null,"error":"not authenticated"}`, a login/SPA shell) is no
  longer reported open (bug-210).
- **A crash mid-scan no longer aborts the run** — a failed body read kept the status (bug-209).
- **The forged-token probe is no longer dead on redirect-gated apps** and reports INCONCLUSIVE rather
  than a pass when nothing was testable (bug-210).
- **An unreachable target is no longer a clean bill of health** (bug-210).
- **`mint()` no longer follows a login redirect**, which could mint a bogus identity and run the whole
  BOLA matrix against two fake tenants (bug-210).
- **Write findings are no longer deleted by a GET's verdict** — dynamic correlation is method-exact
  (bug-211); and every "gated" verdict is recognised as protection, guarded by a drift test.
- **The calibration overlay can no longer be poisoned** by an untrustworthy run or by a passive-only
  scan's silence (bug-212).
- **`--diff --fail-on` now gates on access-control findings** (they carry a route path, so they were
  always "untouched"), the line-in-hunk validation actually runs, and git config can't empty the
  scope (bug-213).
- **The authenticated BOLA probe no longer fires side-effecting endpoints** like `/send-invoices`
  (bug-214); a 200 soft-deny is no longer a CRITICAL "leak"; IaC findings no longer collapse across
  resources; UNKNOWN severity can trip a gate.
- **`SIDE_EFFECTING` no longer over-matches**, which silently hid `/api/generated-content`,
  `/api/sender-profiles` and `/api/runners` from every probe (bug-216).
- Secrets in `.github/workflows/` and dependency manifests are no longer demoted as "documentation
  placeholders"; oversized files are disclosed; SARIF no longer emits route paths as unmappable
  artifact URIs; copy-paste commands are shell-safe (bug-215).

### Testing

413 → **551 tests**. The real-server probe tests were de-flaked (threading + socket close); several
tests that had asserted wrong behavior as correct were corrected. Self-scan ledger unchanged
throughout — every change strictly additive or a correction.


## [0.11.0] — 2026-07-11

Distribution & integration round — reach every agent host, run as a local guardrail, and compose with
a knowledge graph. Adapted from a review of [graphify](https://github.com/Graphify-Labs/graphify);
websec keeps its zero-runtime-deps guarantee throughout (stdlib-only HTTP + JSON graph parsing).

### Added

- **MCP over HTTP** (`websec mcp --http`). The MCP server gained an HTTP JSON-RPC transport alongside
  stdio, so a team can point one URL at the recon tools instead of every client spawning its own
  process. Built on the stdlib `http.server` — **no starlette, no new dependency** — with a
  `GET /health` endpoint and a `POST` JSON-RPC endpoint. Binds `127.0.0.1:8733` by default (the tools
  read local paths, so localhost-only unless `--host` is set on a trusted network); still read-only.
  The request handler was refactored into a transport-agnostic `process()` shared by both transports.
  11 new tests (incl. a live HTTP round-trip).

- **`BENCHMARKS.md`** — open, reproducible measurement methodology: coverage (`websec proof` 10/10),
  calibrated precision with Wilson 95% CIs from the labeled corpus (n=59), the zero-dependency /
  determinism guarantees, and a documented identical-conditions protocol for a future Semgrep/Bandit
  comparison (no head-to-head numbers are claimed until that harness is run). Adapted from graphify's
  benchmark discipline.

- **Blast-radius enrichment from a graphify knowledge graph** (`graph_enrich.py`, opt-in, zero new
  deps). If the scanned repo has `graphify-out/graph.json` (or `--graph <file>` is passed), each
  finding is tagged with how much of the app transitively **depends on** the vulnerable code —
  reverse-reachability over dependency edges (calls/imports/references/inherits/…). A SQLi in a
  leaf handler and the same SQLi in a shared helper imported by 40 modules stop looking equally
  urgent. Findings gain a `graph` block (`nodes`, `blast_radius`, `dependents` sample, `community`)
  and the ledger a `graph_enrichment` summary. Pure stdlib JSON (never imports tree-sitter, so the
  zero-runtime-deps guarantee holds), reverse-BFS bounded at 20k visits with disclosed truncation,
  and wrapped so a malformed/oversized graph can never fail a run. **Surfaced in every consumer**: a
  ranked "★ Blast radius" section in `AGENT-BRIEFING.md` (verify high-radius findings first), a
  per-finding blast-radius line in `REPORT.md`, and a `blastRadius` property + message note in SARIF
  (so GitHub Code Scanning sees it too). 14 new tests.

- **`websec hooks` — git guardrail** (`hooks.py`). Wires the baseline-diff into git so websec runs
  automatically per commit/push: `hooks install` writes an advisory **post-commit** hook (recon-only,
  ~1s, prints a `baseline: N new` heads-up, never blocks); `hooks install --pre-push` writes a
  blocking **pre-push gate** that fails the push when NEW findings at/above `WEBSEC_HOOK_FAIL_ON`
  (default `high`) are introduced. Marker-delimited install/uninstall (appends to and preserves an
  existing hook), interpreter pinned + allowlist-sanitized so it survives pipx/uv isolation without
  shell-injection risk, hooks dir resolved via `git rev-parse` (worktrees + core.hooksPath aware),
  and old guardrail runs pruned to the last 5. `WEBSEC_SKIP_HOOK=1` overrides. Stdlib only, 10 new
  tests incl. an end-to-end real-commit run. Adapted from graphify's hook installer.

- **`websec install <host>` — multi-host agent installer** (`install.py`). Teaches any of the core
  agent hosts to reach for websec-validator on a security review: `claude`, `codex`, `cursor`,
  `gemini`, `aider`, plus a `generic` `AGENTS.md` writer. Skill-style hosts (Claude, Cursor) get a
  dedicated skill/rule file; shared-instruction hosts (Codex/Gemini/Aider/generic) get an idempotent
  marked block injected into their standing-instructions file without clobbering the user's own
  content. `--user` installs home-wide, `--uninstall` removes cleanly, `websec install status` lists
  what's present. Closes the gap between the README's "any agent can act on it" and shipping only a
  Claude plugin. Stdlib only, path-safety-guarded, 12 new tests.

- **No-Row-Level-Security detection** (`missing-rls` class, in `schemas.py` + the ledger) — committed
  Postgres/Supabase DDL declares owner/tenant-scoped tables but ships **zero** `CREATE POLICY` /
  `ENABLE ROW LEVEL SECURITY` anywhere in the `.sql` corpus (the CVE-2025-48757 "Lovable" class).
  Ledger-only correlation of existing facts (**not** a new extractor, count unchanged). Heavily FP-guarded:
  fires only on an owner-column-bearing table, aggregates RLS tokens across all migrations, gates on a
  Postgres/Supabase stack, honors the truncation guard, strips SQL comments, and ships **MEDIUM/LOW**
  with an explicit "RLS may be dashboard-defined — verify" caveat (escalates to HIGH only when a Supabase
  anon key makes the tables directly browser-reachable). Distinct from the existing `rls-context` class.
- **`agent_config` extractor** (21st extractor) — scans the repo's OWN agent/MCP wiring as untrusted data
  (`.claude/settings.json`, `.mcp.json`, cursor/copilot rules, `CLAUDE.md`/`AGENTS.md`), mapped to the
  OWASP Top 10 for Agentic Applications. Five classes: invisible/bidi Unicode in a rules file
  (Rules-File-Backdoor), a pre-consent hook with a fetch-and-execute command **shape** (CVE-2025-59536
  class), blanket MCP auto-approval, a non-vendor `*_BASE_URL` override (key-exfil), and unpinned/remote
  MCP servers. It reads a fixed bounded allow-list directly off the root and **never executes** anything it
  finds. Tool-description *poisoning* (prose-grammar match) is intentionally deferred to keep the FP bar.
- **Log-injection (CWE-117) sink class** — the 17th `surface` sink. User input concatenated/interpolated
  into a logging call (`console`/`logger`/`logging`/`winston`/`pino`) with no CR/LF neutralization (log
  forging). **LOW** severity (not RCE). Structured/parametrized logging (`logger.info('u=%s', x)`, pino's
  object arg, `extra={…}`), bare `print()`, and client/CLI/no-web-surface files are all suppressed.
- **`dependencies` extractor** (22nd extractor) — offline supply-chain hygiene for the AI slopsquat /
  malicious-dep class Trivy can't see. Two ledger classes: a **malicious install/lifecycle script**
  (fetch-and-execute/eval body — the Shai-Hulud shape, MEDIUM) and **lockfile drift** (a manifest dep
  absent from an existing JSON lockfile's installed set, LOW). Unpinned/floating versions and
  dependency-confusion-shaped names are surfaced as **advisory facts only** (never routed to the ledger,
  so they can't inflate findings). Registry resolution / known-hallucinated-name / typosquat-distance are
  **deferred behind an opt-in `--network` step** — the default pass makes zero network calls.
- Metrics: **20 → 22 extractors** (`agent_config`, `dependencies`), **16 → 17 sink classes**
  (log-injection), **285 → 324 tests**. New finding classes: `missing-rls`, `log-injection`,
  `agent-config-hidden-unicode` / `agent-hook-autoexec` / `agent-mcp-autoapprove` /
  `agent-config-baseurl-override` / `agent-mcp-unpinned-server`, `malicious-install-script`,
  `lockfile-drift`. `schema_version` unchanged (`1.0`, additive facts). All findings flow through the
  existing calibrated-`P(real)` + de-dup + `.websec-ignore` machinery.
- Open-source hygiene surface: root `SECURITY.md` (GitHub-recognized security policy with
  private-reporting flow), `CONTRIBUTING.md` (ground rules + dev setup + PR checklist),
  `CODE_OF_CONDUCT.md` (Contributor Covenant 2.1), issue templates (bug / **false positive** /
  feature) + PR template, and Dependabot config (GitHub Actions + Docker base image).
- README status badges (CI, PyPI, Python, zero-deps, SARIF, license).
- PyPI metadata: trove classifiers and `[project.urls]` (homepage, docs, changelog, issues) —
  populates the sidebar on the PyPI project page from the next release.

- **Fixture/example code is scoped out of the attack surface.** Test/example/fixture routes are split
  out (kept in `FACTS.json` under `fixture_endpoints`, counted but not probed) so a project that
  vendors a demo app isn't profiled as if that demo were the product; secrets in fixture files are
  demoted to LOW and annotated rather than dropped. `--include-fixtures` treats all of it as product
  code. Fixture package manifests no longer drive framework detection. Also adds raw-server detection.

### Changed

### Fixed

- **`--exclude` now reaches every scanner** (bug-205). It was honored by trivy/semgrep but dropped by
  the gitleaks/checkov paths and the findings post-filter (which only excluded built-in `SKIP_DIRS`).
  Added a single post-filter choke point that applies every `--exclude` glob across all scanners, with
  a disclosed `user_excluded_dropped` hygiene counter.

### Removed

## [0.10.0] — 2026-07-03

Minor: the **browser-vuln trio** (XSS / clickjacking / CSRF) closes the classic-web-vuln gap, and a
new **enterprise / CI integration surface** turns websec from a CLI-a-human-runs into a truth source a
pipeline, dashboard, or any MCP agent can consume — SARIF, a `--fail-on` gate, git-diff baselining, a
GitHub Action, an MCP server, and versioned output schemas. All stdlib, zero new runtime deps.

### Added
- **SARIF 2.1.0 output** (`formats.py`) — every `run` writes `results.sarif` (one `rule` per attack
  class carrying its CWE/ASVS/OWASP citation; severity → error/warning/note; stable
  `partialFingerprints`). Drops into GitHub Code Scanning (inline PR annotations + Security tab),
  GitLab, Azure DevOps, VS Code, DefectDojo. `--format sarif` also emits it to stdout for piping.
- **CI gate** — `--fail-on {critical,high,medium,low}` exits 1 when a finding at/above that severity
  remains (report-only by default).
- **Baseline / diff** (`baseline.py`) — `--baseline <prior findings-ledger.json>` marks findings
  `new`/`unchanged`/`fixed` via a stable per-finding fingerprint (surfaced as SARIF `baselineState`);
  `--fail-on` then gates on **only the new** findings, so a legacy backlog doesn't block every PR.
- **Reusable GitHub Action** (`action.yml`) — composite action: install → run → upload SARIF, with
  `fail-on` / `baseline` / `scan` inputs.
- **MCP server** (`mcp_server.py`, `websec mcp` + a `websec-mcp` entry point) — Model Context Protocol
  over stdio (raw JSON-RPC 2.0, stdlib only) exposing `websec_recon` / `websec_findings` /
  `websec_sarif` / `websec_briefing` so Cursor/Cline/Windsurf/Zed can call recon as typed tools.
- **Versioned output contract** — `schema_version` on FACTS/ledger/envelope + published JSON Schemas
  (`schemas/facts.schema.json`, `schemas/ledger.schema.json`); a `findings.envelope.json` artifact.
- **JSON envelope output** (`--format json`) — a self-describing wrapper around the ledger for
  non-GitHub CI / dashboards.
- **Reflected / DOM / template XSS sink class** (`surface.py`, 16th sink class) — the classic
  browser-rendered vuln the recon layer previously deferred entirely to optional Semgrep. Detects
  DOM sinks (`innerHTML`/`outerHTML`/`insertAdjacentHTML`/`document.write`/jQuery `.html()`), React
  `dangerouslySetInnerHTML`, Vue `v-html`, and server template-escape-off (Jinja `|safe`, `mark_safe`,
  `Markup(`, `{% autoescape false %}`, interpolated `res.send`/`res.write` HTML). A per-file sanitizer
  guard (DOMPurify / sanitize-html / bleach / `escapeHtml`) suppresses the lead so a sanitized render
  doesn't false-fire; kept LOW-confidence like every surface signal (`xss` → CWE-79/CWE-116, ASVS V5.3.3).
- **Framework-agnostic clickjacking baseline** (`transport_security.py`) — a web surface that sets
  neither `X-Frame-Options` nor a CSP `frame-ancestors` directive is framable (UI-redress). Previously
  clickjacking was only checked inside Next.js configs; now it parallels the CSP/HSTS baseline for
  Express/Flask/Django/any surface (`clickjacking` → CWE-1021/CWE-451, ASVS V14.4.7).
- **CSRF baseline** (`transport_security.py`) — a cookie/session-authenticated app with HTTP routes
  but no anti-CSRF token library/middleware (csurf/csrf-csrf/@fastify/csrf/Django/Rails) and no
  `SameSite` cookie attribute. Derived from the auth extractor so a Bearer-token-only API is exempt —
  low-FP by design (`csrf` → CWE-352, ASVS V4.2.2).

### Changed
- Metrics: 15 → **16 sink classes**, 238 → **285 tests**. New modules: `formats.py`, `baseline.py`,
  `mcp_server.py`, `schemas/`. New CLI: `--format`, `--fail-on`, `--baseline`, `websec mcp`.

### Added (coverage — false negatives the FP/FN audit surfaced)
- **AWS SAM / serverless route modeling** (`routes.py`) — a `template.yaml`'s `AWS::Serverless::Function`
  Api/HttpApi events and Function URLs are now mapped to routes (handler resolved to the source file,
  build-dir `dist/`→`src/` aware), so a serverless backend is no longer 0-routes/unprobed. A Function URL
  with `AuthType: NONE` emits an **unauthenticated-serverless-endpoint** finding (a public dashboard
  serving account/P&L/PII data is the risk). Stdlib-only line/regex parse — no YAML dependency. On the
  audit corpus this surfaced a public P&L dashboard and a 19-route backend that were previously invisible.
- **Broken-auth backdoor detector** (`auth.py`) — the total-auth-bypass bugs the route/guard model can't
  see because the endpoint *is* "guarded", just by something forgeable. Flags a **dev-token backdoor**
  (`token.startsWith('dev-')` deriving a principal), an **accept-any-credential** login (explicit
  accept-any/MVP intent, or a password-length-only check with no hash compare), and a **fail-open
  signature/secret verification** (`if(env.*_SECRET){ verify }` that silently skips when the secret is
  unset). New classes `auth-backdoor` (CRITICAL, CWE-288/798/287) and `fail-open-auth` (HIGH, CWE-636/325).
  On the audit corpus it caught a treasury API's `dev-*` bearer bypass, an accept-any-password login that
  self-elevates to admin, and a fail-open Stripe webhook verify — all previously missed.

### Fixed
Real-repo false-positive audit (ran recon against a diverse set of real GitHub repos — TS/Python
frontends, backends, CLIs, static sites):
- **Path-scoped standalone guard mounts** (`authz.py`) — `app.use('/api', requireAuth)` on its own
  line, with routers mounted on `/api` in later statements, is now recognized (resolving each router
  instance's import and respecting Express source order, so a router mounted *before* the guard — e.g.
  a public login route — stays unguarded). Cut a real backend's guarded-route false positives 63→5.
- **Frontend API-client files no longer parsed as server routes** (`routes.py`) — in a combined
  frontend+backend monorepo, a React axios client (`import {api} from './client'; api.get('/x')`) and
  static hosting config (`public/_redirects`) were emitted as endpoints and flagged missing-auth. Now
  dropped via a client-vs-handler discriminator that still keeps serverless handlers (Cloudflare Pages
  `onRequest*`, Lambda `handler`) even when they call axios/fetch. Cut a monorepo's missing-auth 185→3.
- **Python test files** (`test_*.py` / `*_test.py` / `conftest.py`) are now classified as tests
  (`base.py`), so a `test_curl.py` doing `requests.get()` no longer false-fires SSRF.
- **Browser-hardening findings gated on a served-web surface** (`transport_security.py`) — CSP / HSTS /
  clickjacking no longer fire on a non-web Python/CLI tool that merely builds an HTML string (a report
  generator); they require an HTTP-serving construct (`new Response` / `res.send` / a framework).

Second FP audit — a 15-agent adversarial workflow verified every finding across the corpus against the
real code and clustered the false positives; the dominant patterns are now fixed (corpus findings
308 → 191, −37%, with zero true-positive loss):
- **App-specific auth-wrapper recognition** (`authz.py`) — a handler wrapped in an application HOF that
  composes a known guard (`withDealAuth = withAuth(...)`, `withSuperAdmin`, `requireUserRecord`) is now
  credited (dynamic guard-alias resolver, generic-aware `withDealAuth<{…}>(`). Also recognizes Fastify
  `addHook('onRequest', auth)` / per-route `{preHandler: auth}` and a secret-bearer guard
  (`Bearer ${CRON_SECRET}`). Cut one real app's missing-auth 94→3 (total 111→18).
- **Request-driven sinks gated on a web surface** (`surface.py`) — SSRF / path-traversal /
  command-injection / open-redirect are suppressed on a repo with no HTTP listener (a CLI / library /
  data tool: `languages` analyzed, no routes, no framework) and in more script/CLI file classes
  (research/, tools/, notebooks/, a Python `__main__`/argparse module).
- **PKCE is not password hashing** (`crypto_usage.py`) — a `createHash('sha256')` over an OAuth PKCE
  `code_verifier` (RFC 7636) no longer false-fires weak-password-hash.
- **webhook-forgery requires receiver evidence** (`integrations.py`) — an OAuth authorization-code
  callback, a webhook-subscription-management CRUD route, or a GET stub at a webhook-ish path is no
  longer flagged unsigned; a weak path (`/callback`) now needs raw-body/event/signature evidence, and
  verification via an imported helper (`constructEvent`) counts. Cleared ~16 FPs; kept real leads.
- **CSRF credits framework defaults** (`transport_security.py`) — NextAuth/Auth.js (SameSite=Lax by
  default) and Next.js Server Actions (built-in Origin check) no longer trigger the no-SameSite CSRF lead.

## [0.9.1] — 2026-07-02

Patch: recognise a Supabase **anon/publishable** key (a JWT with `role: anon`, or an `sb_publishable_`
key) as **intended-public** — it's designed to ship to the browser and is protected by Row-Level
Security — so the generic secret scanners' "JWT token" hit on it is downgraded to INFO instead of
ranking as a HIGH secret above the real findings. A **service_role** key (bypasses RLS) is still
surfaced as a CRITICAL leak. 238 unit tests.

### Fixed
- **Supabase anon-key false positive** (`client_exposure.py`, `findings.py`) — decode the JWT `role`
  claim (or read the `sb_publishable_` / `sb_secret_` prefix) to classify the key by trust tier. Any
  scanner JWT finding (gitleaks/trivy/semgrep) on a file whose key is the anon/publishable key is
  reclassified to INFO; the anon key is listed at INFO (acknowledged-and-cleared) and a `service_role`
  key literal is raised to CRITICAL (`supabase_service_role_in_client`). Provider-agnostic by value —
  an arbitrary third-party JWT is left to the generic value-leak path.

## [0.9.0] — 2026-07-02

Licensed-app & browser-extension coverage. Recon now models manifest-less stacks (Deno/Supabase edge
functions + Chrome/WebExtension MV3 + `.sql` schemas) that a `package.json`-only scan saw as `stack: ?`,
and adds a 20th extractor plus three provider-agnostic finding classes for licensing/entitlement and
client-trust flaws. 232 unit tests.

### Added
- **WebExtension extractor** (`extractors/webext.py`, the 20th) — flags a **client-side entitlement gate**
  (a paid tier/level read from `chrome.storage.local`/`localStorage` and used as the only enforcement),
  **over-broad `host_permissions`** (`<all_urls>` / `*://*/*`), `world:"MAIN"` content scripts, and
  `onMessageExternal` handlers with no sender validation.
- **License/entitlement verification-trust findings** (`integrations.py`) — `entitlement-revocation-bypass`
  (HIGH: grants on a truthy `success`/`valid` alone, never inspecting refund/chargeback/dispute/cancel/
  status) and `missing-usage-cap` (no per-license seat/device/activation cap or rate limit). License/
  subscription providers (Gumroad/Stripe/Paddle/Lemon Squeezy/Keygen/…) are detected by API host even
  when called via a raw `fetch` (no npm SDK). Detection is provider-agnostic — matched on generic
  refund/cancel/seat/device/quota concepts as code, not any one provider's field names.
- **`entitlement-abuse` probe** — a seat/device-cap replay + revocation-bypass draft (`templates/probes/`).
- New attack classes with CWE/OWASP citations + remediations: `entitlement-revocation-bypass`,
  `missing-usage-cap`, `client-side-entitlement`, `excessive-permissions`, `extension-message-trust`.

### Changed
- **Stack detection** (`stack.py`) — file-extension fallback (a `.ts`/`.js`/`.py` repo with no manifest
  now reports a language) + detects **Deno**, **Supabase edge functions**, **WebExtension**
  (`manifest_version`), and a `.sql` schema → `postgres`, so `stack`/`datastores` are no longer `?`.
- **Route discovery** (`routes.py`) — synthesizes `POST /functions/v1/<name>` routes from `Deno.serve`
  handlers (Noir/the regex frameworks don't parse Deno), and counts `Deno.serve` as a handler signal.
- **Schema extractor** (`schemas.py`) — parses `CREATE TABLE` from `.sql` files (entities + ownership
  fields like `license_hash`), which were previously never read (`.sql` isn't in `CODE_EXT`).
- **Tenant candidates** (`tenant.py`) — adds per-license/per-device ownership keys (`license_hash`,
  `licenseKey`, `visitorId`, …) as BOLA-isolation candidates.

## [0.8.1] — 2026-06-23

Correctness/robustness patch. Merges the PR #8 review (3 reproduced regex/logic bugs on the always-on
run path — Flask route-fallback drop/mislabel, password-policy `re.I` lowercase false-negative, GHA
detail double-`github.`), then clears that PR's deferred backlog. 203 unit tests; no behavior change
beyond fixing the bugs.

### Fixed
- **Checkov findings were 100% discarded** (`scanners.py`) — Checkov writes `results_json.json` (not
  the `<key>.json` the tool recorded), had no `_count_findings` branch, and no parser. Added
  `_norm_checkov` (handles the single-object and per-framework-list shapes; null severity → MEDIUM),
  registered it, fixed the output path, and added a count branch. Verified live: 3 findings now flow
  through where 0 did.
- **Secret de-dup could hide a second real secret** (`scanners.py`) — the secret fingerprint omitted
  the line, so two distinct secrets matched by the same rule in one file collapsed to one row. Added
  `StartLine` to the trivy + gitleaks secret fingerprints (the safe direction: never hide a distinct
  secret; accept rare cross-tool duplicates).
- **gitignored-secret downgrade was a silent no-op** (`scanners.py`) — `git check-ignore` wants
  repo-relative paths and echoes the exact input, but `trivy fs` emits absolute paths, so nothing
  matched. `_gitignored` now normalizes to repo-relative and maps results back to the original strings.
- **`websec dynamic` robustness** (`dynamic.py`) — `mint()` crashed (`5[0]` `TypeError`) on a singular
  scalar tenant field and produced a single-char tenant for a scalar string (`_first_tenant` coerces to
  a list); and the cross-tenant LEAK verdict string-matched a 3-element empty-body allowlist that
  misclassified common empty wrappers (`{"items":[]}`, whitespace, paginated) as leaks (`_no_records`
  now tests JSON emptiness structurally, conservatively — never masks a real leak).

### Changed
- Docs test count synced to **203** (TEST-SPEC service-to-test map, ENVIRONMENT, README).

## [0.8.0] — 2026-06-22

Coverage release closing the deferred backlog from the 0.7.0 dogfooding pass — three new
broken-access-control / transport classes plus a `authz_dataflow` extractor, each gated tightly to
hold the line on precision (no ledger blow-up on the validation target). 15 new unit tests (196 total).

### Added
- **CORS misconfiguration** (`transport_security`) — flags an `Access-Control-Allow-Origin` that
  reflects the request `Origin` (or `*`) **together with** `Allow-Credentials: true` (HIGH — any site
  reads authenticated responses, CWE-942); reflect-without-allowlist alone is MEDIUM.
- **Next.js security-header gap, monorepo-aware** (`transport_security`) — globs every
  `**/next.config.{js,mjs,ts}` (not just the repo root) and flags a config with no `headers()` security
  block (missing CSP / X-Frame-Options / HSTS / nosniff).
- **External script without Subresource-Integrity** (`transport_security`) — an external
  `<script src="https://…">` in server-emitted HTML with no `integrity=` hash / version pin (CWE-829
  supply-chain).
- **Host-header → redirect** (`surface`) — a redirect `Location`/origin built from the
  attacker-controllable `Host`/`X-Forwarded-Host` header with no host allow-list (CWE-601).
- **SSRF-hardening: follows redirects with no allow-list** (`surface`) — an outbound client that
  deliberately follows redirects (`follow_redirects=True` / `maxRedirects>0`) with no host allow-list /
  private-range deny, **incl. Python worker/job scripts** the route scan never reached (CWE-918).
- **NEW `authz_dataflow` extractor** — authorization *correctness*, not just presence: **unsigned-cookie
  authorization** (an access decision keyed on a client-settable cookie with no signature check —
  CWE-565/602), **claim-keyed authorization** (an authz check comparing a user-influenceable JWT body
  claim — CWE-639/807), and **transaction-local RLS context** (`set_config('app.*', …, true)` emitted
  outside a transaction, so the RLS principal resets before the query — CWE-1188).

### Changed
- `findings` ledger cites the new CWE/OWASP classes (cors-misconfig, subresource-integrity,
  open-redirect via host header, cookie-authz, claim-authz, rls-context) with remediations.

## [0.7.0] — 2026-06-22

Self-improvement release driven by dogfooding on a large real-world LLM-agent monorepo: a 15-agent
verification pass adversarially confirmed every finding, then the verdicts were encoded back as
extractor fixes + two new detector families. The dominant false-positive clusters are gone (HIGH
178 → 15 on the validation target) and the previously-uncovered AI-agent + crypto surfaces are now
detected. **Two new extractors** (`llm_security`, `crypto_usage`); 40 new stdlib unit tests (181 total).

### Added
- **NEW LLM / AI-agent security extractor** (`extractors/llm_security.py`) — the OWASP LLM Top 10
  surface that was entirely uncovered: indirect **prompt injection** (untrusted RAG/tool/web content
  into a prompt with no sanitizer/fence, esp. "render this URL verbatim"), **insecure output
  handling** (model text → `JSON.parse`/tool-call dispatch), **excessive agency** (a state-changing
  agent tool with no human gate), **unbounded generation** (no `maxTokens`/timeout → cost DoS), and
  **guardrail fail-open**. Server-side, test/script-excluded, gated on a real LLM call site for
  precision. Surfaced in the briefing + ledger with LLM01/02/06/10 + CWE citations.
- **docker-compose host-exposure detector** (`extractors/iac_ci.py`): flags `docker.sock` mounts,
  `pid: host` / host-root bind mounts, `privileged: true`, host networking / dangerous `cap_add`, and
  plaintext secret env when a `secrets:` block exists — a whole compose class that had no parser.
- **Secret-suppression audit** (`extractors/iac_ci.py`): flags `.gitleaksignore`/`.trivyignore`/
  `.semgrepignore` entries that SILENCE a leak in a real `.env`/secrets/key file (a true positive
  being hidden, not rotated/purged) — the committed-`.env.prod` CRITICAL class.
- **Reverse-proxy prefix-escape detector** (`extractors/surface.py`): flags a confined-deputy proxy
  that joins user-controlled catch-all path segments after a fixed prefix and forwards a server-minted
  token with no `..`/encoded-slash rejection (`/api/x/%2e%2e/admin` normalizes past the prefix → any
  upstream route with valid creds). CWE-441/CWE-22.
- **NEW crypto-usage extractor** (`extractors/crypto_usage.py`): weak password hashing (fast/unsalted
  SHA-256/MD5 instead of argon2/scrypt/bcrypt — CWE-916/759, HIGH), `jwtVerify` without an
  `algorithms` allowlist (CWE-347, latent alg-confusion), and predictable principals (a tenant/user
  id derived as a public hash of an identity field — CWE-330).
- **Shared file-class helpers** (`extractors/base.py`): `is_test_file` / `is_script_file` /
  `is_client_file`, so sink/exposure extractors stop scanning test fixtures, build/CLI scripts, and
  browser code as if they were deployed server handlers (the dominant cross-cutting FP driver).
- `client_exposure`: an `intended_public_analytics` bucket (PostHog/Usertour/Segment/… write-only
  ingest tokens) reported at **INFO**, separated from real browser-secret leaks.

### Changed
- **Router-mount auth modeling** (`extractors/authz.py`): recognize Express
  `app.use('/prefix', authMiddleware(...), createXRouter())` mount-level auth and propagate it to the
  mounted router's files via a local-import-graph BFS (TS `.js`→`.ts` ESM resolution, inner
  `router.use` inheritance, test-harness mounts ignored). Also recognize custom auth helpers
  (`getRequestSessionAuth`-style) and one-hop delegated guards in thin Next.js route handlers.
- `surface` SSRF: require a **request-derived** URL (not any template literal), gate to server-side
  files, and skip same-origin relative / hardcoded-host+token fetches.
- `client_exposure`: gate name-based `NEXT_PUBLIC_*`/`VITE_*` leaks to packages that actually have a
  frontend bundler; `PUBLIC_*` is SvelteKit-gated.
- `iac_ci` GHA script-injection: position-aware — only flag untrusted context inside a `run:` step
  body (not `if:`/`env:`/`with:`); SHA/ref-typed contexts drop to LOW.
- `transport_security`: recognize the cookie `Secure` flag set conditionally (`secure: isProduction()`).
- `upload_security`: credit `Content-Disposition: attachment`; tighten the file-serve sink (no bare
  `getObject` / metrics `res.set` FP); broaden the allow-list to `ACCEPTED_*`.
- `pii_exposure`: count same-file call sites (a masker wired in its own module is not "dead");
  exclude secret-maskers from the PII category; dead-control downgraded HIGH→LOW.
- `routes`: exclude `postman_collection.json` from app routes (it's an API spec, not a handler).

### Fixed
- The dominant false-positive clusters, validated end-to-end against a real production LLM-agent
  monorepo: the FP-removal alone took the ledger **403 → 72** and **HIGH 178 → 8** (missing-auth
  292→30, ssrf 41→0, pii 8→0) with **no loss of the genuine findings**. With the new LLM /
  docker-compose / secret-suppression / proxy-escape / crypto detectors then adding real,
  previously-invisible findings, the end state is **128 findings / 15 HIGH** (CRITICAL 1) — noise
  gone, true coverage up. 181 stdlib unit tests pass.

### Removed

## [0.6.3] — 2026-06-19

Framing-only release: lead every agent-facing surface with a defensive scope-and-authorization
statement so a careful coding agent stops flagging a plain "security-review my repo" as suspicious.
No behavior change.

### Added
- **METHODOLOGY: "Why your agent might pause — and how to phrase the request"** — explains the
  dual-use false-positive (a careful agent stalling on a plain "security-review my repo") and the
  three levers that fix it (how you ask · what the tool tells the agent · provenance).

### Changed
- **Authorization-envelope framing across the agent-facing surfaces** — the skill `description`, the
  top of `SKILL.md`, the `AGENT-BRIEFING.md` header (`briefing.py`), the plugin/marketplace/PyPI/CLI
  descriptions, and all 22 staged probe templates now lead with a defensive scope-and-authorization
  statement (defensive · your OWN code · read-only by default · prod/third-party out of scope · human
  approves each probe). Reduces dual-use false-positive pauses. The README hero line now leads with a
  defensive, ownership-asserting phrasing and the PyPI install. **No behavior change** — wording/order
  only; the live-fire confirmation checkpoint is intentionally preserved.

## [0.6.2] — 2026-06-12

### Added
- **Report-the-passes for cookies (P3)** — `transport_security` now reports a cookie-hardening PASS
  (`HttpOnly + Secure + SameSite` present → ✓, surfaced in the briefing's §3c "report-the-pass / gap"
  line) and flags the gap as a new `insecure-cookie` finding (CWE-1004/614) when a flag is missing.
  Saying "checked ✓" builds trust and turns the control into a regression assertion.

## [0.6.1] — 2026-06-12

Precision fixes found by re-running 0.6.0 on the same Cloudflare Worker.

### Fixed
- **Skip `.wrangler` / `.vercel` dev-build caches** — these hold BUNDLED output, so the new router-call
  heuristic was emitting phantom duplicate routes from them (a real run dropped 62 → 47, all real now).
- **Mass-assignment now catches the shorthand `{...record, tier}`** (a privileged field pulled from a
  same-named var — the actual tier-downgrade / role-escalation form), gated on a privileged-field list
  so `{...state, theme}` and a literal `{...record, role:'x'}` stay silent.

## [0.6.0] — 2026-06-12

Field-feedback release from a real run on a Cloudflare Worker (hand-rolled router + HMAC cookies).
Fixes the route-discovery blind spot that silently no-op'd the whole dynamic half, plus auth-scheme,
CSP, secret-triage, and config gaps.

### Added
- **Generic router-call route discovery (P1)** — a `<obj>.<verb>('/path')` / `.on('METHOD','/path')`
  heuristic that ALWAYS supplements Noir (which collapses hand-rolled / itty-router / Hono / Workers
  routers to ~1 endpoint), with a leading-`/` FP guard, plus a surface-coverage warning when
  handler-ish functions outnumber mapped routes (an empty §3 then reads as "couldn't map").
- **HMAC-signed-cookie auth detection (P2)** — `crypto.subtle.sign/verify` + cookie usage → scheme
  `hmac-signed-cookie` (was misread as `api-key`).
- **CSP baseline for server-rendered / template-literal HTML (P3)** — `transport_security` now fires
  on Workers / SSR apps that build HTML in code, not just frontend frameworks.
- **Mass-assignment via object spread (P3)** — `{...record, ...req.body}` / `Object.assign(record,
  req.body)` (the tier-downgrade / privilege-escalation class) as a 15th surface sink.
- **Provider-prefix secret triage (P4)** — name a secret by prefix (`whsec_`/`sk_live_`/`gho_`/`SG.`/…),
  HIGH for real secrets vs LOW for sandbox (`sk_test_`) / publishable (`pk_live_`), with the
  rotate-FIRST remediation order (gitignoring a committed key doesn't scrub pushed history).
- **Managed-platform config parsing (P5)** — `wrangler`/`vercel`/`netlify`/`serverless` → framework +
  datastore (KV / D1→sqlite / R2 / Durable Objects) + cron triggers.

### Changed
- **Auth probes gated by detected scheme (P2)** — `forged-token` stages for any token/cookie auth
  (forges into bearer OR the signed cookie); `jwt-attacks` / `hs256-brute-force` only when JWT is
  actually present. `ALWAYS` trimmed to `unauth-baseline` + `rate-limit-burst`.
- **Cloudflare KV family + redis added to the NoSQL set (P6)** so classic SQLi alerts auto-down-rank
  on a KV-only app.

(135 tests; 16 extractors; 15 surface sink classes.)

## [0.5.0] — 2026-06-12

### Added
- **Client-trust-boundary detection group** — generalized the man-in-the-browser / display-integrity
  class beyond wallets to ANY security-critical sink value (crypto/bank address, IBAN/routing, 2FA/TOTP
  seed, recovery/mnemonic phrase, API/license key, webhook URL), detected by **data-flow role** and
  classified by **blast radius** (money/credential → HIGH severity, config → MEDIUM); confidence stays
  LOW (architectural, "verify the compensating controls"). Adds a **grindable safety-code / fingerprint**
  check (`weak-fingerprint`, CWE-331) and an **over-claimed "tamper-proof" control-framing** check
  (`overclaimed-control`, CWE-693).
- **`transport_security` extractor** (16th) — framework-agnostic CSP + HSTS baseline audit: missing/weak
  CSP (`missing-csp`), inline event handlers that force `unsafe-inline`, and missing/partial HSTS scope
  (`incomplete-hsts`, the "set on /api but not the HTML document" gap).
- **Cross-cloud secret-shape detection** in `client_exposure` — Azure (storage `AccountKey=`, SAS,
  connection string) and GCP (service-account JSON, PEM private key) value-shapes alongside AWS, so the
  ships-to-browser scan is cloud-agnostic (AWS/Azure/GCP).
- **Follow-up client-trust-boundary classes** — `client-tamper-vector` (#2: a security-critical value fed
  by an interceptable client fetch instead of server-rendered), `abusable-action-endpoint` (#5: outbound
  email/SMS/push handlers with no auth-gate or only IP-only rate-limiting), and `redundant-secret-fetch`
  (#6: the same secret-manager key pulled more than once per path). All LOW/architectural ("verify"), in
  `integrations` + `client_integrity`.
- 23 regression tests (103 → 126) covering the new groups + the false-positive fixes below.

### Changed
- AppSync introspection remediation now explains that **fronting AppSync with API Gateway is not a
  security fix** — it can't enforce GraphQL semantics and doesn't cover the separate realtime WebSocket
  endpoint; steer to engine-level controls and treat any gateway/WAF as defense-in-depth only.
- `client_integrity` severity now tracks the sink's **irreversibility** (money/credential = HIGH) instead
  of a fixed MEDIUM.

### Fixed
- **False-positive tuning from dogfooding on 5 real repos (68 → 11 new-group findings; 0 confirmed FPs left):**
  - `abusable-action-endpoint` now requires a real comms send-CALL inside a request-handler / serverless
    function (not a mere SDK import) and skips test/type/config/script files — was firing on dozens of
    non-handler files in a real-world app (config, repositories, tests, load tests).
  - `client_integrity` sinks (and the `weak-fingerprint` check) are gated to genuine frontend files, so a
    backend service / SDK model that merely references an `account`/`recipient` field is no longer flagged
    as a browser display; a backend HMAC truncation is no longer a "grindable safety code."
  - `SKIP_DIRS` now excludes `.aws-sam`, `cdk.out`, `.sst`, `.amplify` — stops scanning vendored build
    dependencies (was flagging third-party SDK code under an AWS SAM build dir).
  - client_integrity findings now carry their own `file` (correct location in the ledger, not always
    `sensitive_display[0]`).

### Removed

## [0.4.2] — 2026-06-10

Documentation-only release (no source change).

### Added
- DocGuard (Canonical-Driven Development) doc set: `docs-canonical/` (ARCHITECTURE, SECURITY, TEST-SPEC,
  ENVIRONMENT), `AGENTS.md`, `CHANGELOG.md`, `DRIFT-LOG.md`; `.docguard.json` + `.docguardignore`. Repo
  now passes `docguard guard` (86/86, 96/100 A+).

### Fixed
- README: corrected a stale test count (23 → 103); added Usage + License sections.

## [0.4.1] — 2026-06-10

### Fixed
- **CRITICAL recon false-negative**: a repo living under a skip-named *ancestor* directory had every
  route and finding silently dropped (the tool reported a vulnerable app as clean). Skip-dir matching
  is now relative to the scan root.
- HTTP 500 is no longer escalated to missing-auth (nor recorded as a confirmed oracle sample).
- Sink classes now cite their specific CWE (sqli / nosql / redos / eval) instead of a generic SAST label.

### Changed
- The full ranked static finding set flows into the ledger; walk-truncation is disclosed; webhook-forgery
  routed to the ledger. (+8 regression tests.)
- `.websec-ignore` skips the maintainer's gitignored `base-research/` on self-scan.

> 0.4.0 was tagged from a stale local `main` and shipped to PyPI without the `#1`/`#2` fixes already on
> `origin/main`; 0.4.1 rebases the retest work onto them and ships the complete set.

## [0.4.0] — 2026-06-10

### Added
- REF-PENTEST retest: four new detection classes and 15 extractor refinements.

### Fixed
- Two false positives the retest disproved: AppSync introspection **is** disablable engine-level, and
  AppSync `API_KEY`-default is anonymous-auth, **not** CSWSH.

## [0.3.0] — 2026-06-07

### Added
- Closed REF-PENTEST detection gaps; added the **man-in-the-browser / tamperable-display** class
  (`client_integrity`).
- AWS-CDK / managed-AppSync / VTL boundary parsing (`.graphql` / `.gql` / `.vtl`).

## [0.2.x] — 2026-05-30 → 2026-06-01

The initial public line. Highlights across 0.2.1–0.2.9:

### Added
- FACTS-driven probe bodies; auth-bypass probe; forged-token engine extended to cookie-only auth.
- PyPI publishing via Trusted Publishing (OIDC, tag-triggered semver releases).
- Static at-risk routes; non-web-app false-positive flagging.

### Changed
- `__version__` derived from package metadata (single source of truth: `pyproject.toml`).
- Secret-finding precision: generic/entropy rules tiered to MEDIUM; secrets in docs/example files tiered to LOW.

### Fixed
- Scanner-contamination and rate-limit fixes (agent-wallet dogfood).

[Unreleased]: https://github.com/raccioly/websec-validator/compare/v0.28.0...HEAD
[0.28.0]: https://github.com/raccioly/websec-validator/compare/v0.27.1...v0.28.0
[0.27.1]: https://github.com/raccioly/websec-validator/compare/v0.27.0...v0.27.1
[0.27.0]: https://github.com/raccioly/websec-validator/compare/v0.26.0...v0.27.0
[0.26.0]: https://github.com/raccioly/websec-validator/compare/v0.25.0...v0.26.0
[0.25.0]: https://github.com/raccioly/websec-validator/compare/v0.24.0...v0.25.0
[0.24.0]: https://github.com/raccioly/websec-validator/compare/v0.23.3...v0.24.0
[0.23.3]: https://github.com/raccioly/websec-validator/compare/v0.23.2...v0.23.3
[0.23.2]: https://github.com/raccioly/websec-validator/compare/v0.23.1...v0.23.2
[0.23.1]: https://github.com/raccioly/websec-validator/compare/v0.23.0...v0.23.1
[0.23.0]: https://github.com/raccioly/websec-validator/compare/v0.22.3...v0.23.0
[0.22.3]: https://github.com/raccioly/websec-validator/compare/v0.22.2...v0.22.3
[0.22.2]: https://github.com/raccioly/websec-validator/compare/v0.22.1...v0.22.2
[0.22.1]: https://github.com/raccioly/websec-validator/compare/v0.22.0...v0.22.1
[0.22.0]: https://github.com/raccioly/websec-validator/compare/v0.21.1...v0.22.0
[0.21.1]: https://github.com/raccioly/websec-validator/compare/v0.21.0...v0.21.1
[0.21.0]: https://github.com/raccioly/websec-validator/compare/v0.20.0...v0.21.0
[0.20.0]: https://github.com/raccioly/websec-validator/compare/v0.19.2...v0.20.0
[0.19.2]: https://github.com/raccioly/websec-validator/compare/v0.19.1...v0.19.2
[0.16.0]: https://github.com/raccioly/websec-validator/compare/v0.15.3...v0.16.0
[0.14.0]: https://github.com/raccioly/websec-validator/compare/v0.13.0...v0.14.0
[0.15.3]: https://github.com/raccioly/websec-validator/compare/v0.15.2...v0.15.3
[0.15.2]: https://github.com/raccioly/websec-validator/compare/v0.15.1...v0.15.2
[0.15.1]: https://github.com/raccioly/websec-validator/compare/v0.15.0...v0.15.1
[0.13.0]: https://github.com/raccioly/websec-validator/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/raccioly/websec-validator/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/raccioly/websec-validator/compare/v0.10.0...v0.11.0
[0.4.2]: https://github.com/raccioly/websec-validator/compare/v0.4.1...v0.4.2
[0.4.1]: https://github.com/raccioly/websec-validator/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/raccioly/websec-validator/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/raccioly/websec-validator/compare/v0.2.9...v0.3.0
[0.2.x]: https://github.com/raccioly/websec-validator/releases
