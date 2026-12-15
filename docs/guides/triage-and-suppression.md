# Triage and suppression

This guide explains how to work through a websec report. It shows how to read clusters and priority
signals. It also shows how to scope out, acknowledge or report findings without hiding anything a
real leak would need. It is the reference for the `.websec-ignore` file, `--exclude`, fixture auto-scoping,
baselines, `websec feedback` and `websec explain`.

One rule runs through all of it: **nothing disappears silently.** Every suppression is either
counted, kept visible with its reason, or recorded in the coverage manifest.

## The four outcomes

For every finding (or cluster of findings), pick one:

| Outcome | Mechanism | Finding afterwards |
|---|---|---|
| Real finding: fix it | change the code, re-run | `no-longer-observed` against a baseline (not proof of repair) |
| Not your product | path or `category:` line in `.websec-ignore`, or `--exclude` | dropped from the ledger and counted in `suppressed`, or never analyzed (`--exclude`) |
| Reviewed false positive or accepted risk | `fingerprint:<fp> expires:<date>  # reason` in `.websec-ignore` | kept, shown as acknowledged, not gating until it expires |
| The detector is wrong | `websec feedback` (in addition to one of the above) | unchanged. Feedback never suppresses. |

## Read the report before you suppress anything

### One issue, N sites: clusters

The ledger carries a `clusters[]` list, and REPORT.md renders it as **§1a Clustered view**, which
groups findings two ways:

- **rule**: the same detector firing at several sites. One pattern, one fix, several places to
  apply it.
- **incident**: secrets whose files were removed from the working tree in the same commit. One
  deletion, one remediation (rotate), however many blobs it left behind.

websec omits single-site groups. Each cluster takes the worst severity and confidence of its
members, lists every site with its own `fingerprint`, and carries a `gating_note`. The console and
`cluster_summary` report `distinct_issues` alongside the total.

Clusters are a **view, not a filter**. `total`, `--fail-on` counts, per-site fingerprints, SARIF
results and baselines are all unchanged, so every site still gates on its own. You acknowledge
sites, not clusters.

### Secrets say where they live

Every Gitleaks finding carries `in_tree`. Suppose a finding's file is gone from the working tree.
Then websec labels the finding `in-tree: false`, marks it `history_only`, and names the commit it
was last seen in. Deleting a file does not un-leak it, because the blob stays fetchable from the
repository. The remediation is to **rotate** the credential, and the report says so.

### Priority signals

All of these signals are additive. They annotate a finding. They never change its severity, drop
it or add one, so they cannot reintroduce a false positive.

| Field | What it tells you |
|---|---|
| `severity` | How bad the finding is if real. The gate uses this field. |
| `calibrated` | Measured `P(real)` for this attack class and confidence, with a 95% interval and sample size `n`. Read the interval, not the point estimate. |
| `triage.disposition` | `agent-fixable` (local change with a mechanical verification) or `human-required`, with a per-class reason. Nothing gates on it. |
| `likely_filtered`, `filter_reason` | Classes a downstream reviewer would routinely drop (for example ReDoS, a bare open redirect, a missing rate limit). Tagged, never dropped. |
| `reachability` (dependency CVEs, `--scan`) | `imported`: an import of the package was found in first-party source. `no-import-found`: the title says "declared-only"; likely unreachable, verify. `n/a`: ecosystems whose imports are not parsed (Go, Rust and others), so no claim. Name-based, not a call graph. |
| `epss`, `epss_pct`, `kev` (`--scan`) | FIRST.org EPSS exploit probability and CISA KEV membership, joined from a local cache. Absent when no local snapshot exists; `websec intel refresh` downloads one (public feeds only, no project data sent). |

`--scan` runs both Trivy and OSV-Scanner when installed. websec collapses the same CVE from both
into one row with `tools: [osv-scanner, trivy]`.

To learn offline what a class means and how to confirm or refute it:

```bash
websec explain bola
websec explain CWE-918
websec explain --list          # every attack class this build cites
```

## Scoping tools

### Fixture auto-scoping (on by default)

websec splits test, example and fixture code away from your attack surface without hiding it:

- Fixture routes go to `FACTS.json` → `fixture_endpoints`. The console counts them. websec does not
  probe them.
- Under `--scan`, websec **demotes to LOW and annotates** secrets that scanners find in test files.
  It never drops them, because a real key pasted into a test is still a committed leak.
- Fixture package manifests do not drive framework detection, so a CLI that vendors an Express demo
  is not read as an Express app.

websec does **not** demote recon findings inside test directories (for example a hard-coded
fallback signing secret in `tests/fixtures/`). Scope them explicitly if they are not your product.
Pass `--include-fixtures` to treat all fixture code as product code.

Suppose most of a run's findings sit in test or example code and no `.websec-ignore` exists. Then
websec prints a one-line pointer to the suppression mechanism. It never edits your repository for
you.

### `--exclude`

```bash
websec run . --exclude 'tests/**' --exclude 'examples/**'
```

`--exclude` (repeatable) removes a path from **both** recon and the static scanners. Recon never
reads excluded files. Trivy, Semgrep and gosec get the patterns as their own exclude flags. Since
0.22.0 Checkov gets equivalent `--skip-path` patterns anchored to the target root, so its parse
errors in excluded trees no longer fail a run. Gitleaks and OSV-Scanner have no path flag, so
websec drops their findings in excluded paths afterwards. The coverage record counts excluded files
as `excluded`, and `coverage.json` lists the patterns under `files.excludes`. A pattern matches when
it is a substring of the repository-relative path or a glob that matches it.

**`--exclude` is scope; `.websec-ignore` is a findings filter.** Use `--exclude` for content you
never want read or parsed, such as generated code, dumps and vendored trees. It is the only way to
keep a scanner from parsing a path. Use `.websec-ignore` for committed, reviewable policy about
findings. Recon still reads a path listed only in `.websec-ignore`, and every scanner still parses
it. So a scanner that fails on a file there still fails.

### `websec init`

```bash
websec run . --scan     # recommended first: init reads this run's ledger
websec init --dry-run   # print the proposal; write nothing
websec init             # write .websec-ignore
websec init --force     # replace an existing file (it may hold reviewed acknowledgements)
```

`init` proposes conventional non-product directories (tests, fixtures, seed data, examples,
load-test harnesses, `third_party` and similar) that exist in your tree and hold files, each with
its file count. It also reports how much of the analyzed surface the proposal covers. It refuses to
overwrite an existing `.websec-ignore` without `--force` (exit `2`). It does not propose directories
that the walker already skips, such as `vendor` and `node_modules`.

A directory glob is blunt. It hides every finding under the directory, including findings that do
not exist yet, such as a real credential pasted into a fixture next month. Since 0.22.0:

- Every proposed glob line ends with `also suppresses FUTURE findings here, including real
  secrets; prefer fingerprint: acks`.
- `init` reads a prior run's findings ledger. It never runs an analysis itself. It looks for the
  ledger in this order: `--ledger PATH`, else `<target>/websec-out/latest/findings-ledger.json`,
  else the same path under the current directory. `init` ignores a ledger recorded for a different
  target. An explicit `--ledger` that does not match exits `2`.
- When the only findings that ledger records under a proposed directory are secrets, `init`
  proposes one acknowledgement per finding and leaves the glob commented out:

  ```text
  # tests/                                            # NOT applied: … Uncommenting this also suppresses FUTURE findings here, including real secrets; prefer fingerprint: acks
  fingerprint:9ff8da3937b6b5f4 expires:2027-01-08  # REVIEW: test/fixture credential, confirm it is fake or rotate it (tests/fixtures/users.ts:1)
  ```

  The expiry is 90 days out and the `REVIEW:` reason is a placeholder. Confirm that each value is
  fake, or rotate it. Rewrite the reason before you commit. The acknowledged findings stop gating.
  A new secret in the directory still gates.
- A directory that also holds non-secret findings, or whose findings cannot all be tied to a file in
  this working tree, keeps the warned glob.

`latest` moves only after a completed run. If your run was partial, pass its ledger explicitly with
`--ledger websec-out/runs/<run-id>/findings-ledger.json`. To add acknowledgements to an existing
`.websec-ignore`, run `websec init --dry-run` and copy the lines you want. `--force` replaces the
whole file, including acknowledgements you already reviewed for paths outside the proposal.

## `.websec-ignore` reference

### Location

websec reads `.websec-ignore` from the **analyzed target directory**, not the current working
directory. `websec run services/api` reads `services/api/.websec-ignore`, not the repository root's
file. websec reads the file under the same contained read policy as source, up to 64 KiB. A policy
file that websec cannot fully read makes the requested execution incomplete. `coverage.json` →
`review_policy` records this.

### Line kinds

`#` starts a comment that runs to the end of the line. Blank lines are ignored.

```text
# 1. Path patterns: DROP matching findings (this is not your product)
tests/
examples/**

# 2. Category: DROP every finding in a category (blunt; prefer paths)
category:graphql

# 3. Fingerprint acknowledgement: KEEP the finding, shown but not gating, until it expires
fingerprint:b9c7f23e49bdab85 expires:2026-12-31  # confirmed FP: the scanner's own detection pattern
```

| Line | Effect | Reason kept? |
|---|---|---|
| `<pattern>` | Matching findings are removed from the ledger. The number removed is reported as `suppressed`. | No. The comment is discarded. |
| `category:<name>` | Every finding whose `category` equals `<name>` exactly is removed. Copy the name from the ledger's `category` field: scanner findings are `static-secret`, `static-sca`, `static-sast` or `static-iac`; recon findings use names such as `supply-chain` or `graphql`. `category:secret` matches nothing. | No |
| `fingerprint:<fp> [expires:YYYY-MM-DD]  # reason` | The finding stays in the ledger under `acknowledged`, in REPORT.md §1b *Acknowledged (shown, not gating)*, and in SARIF as a suppressed result. It is excluded from the gating total. | Yes, and required |

This repository's own [.websec-ignore](../../.websec-ignore) is a worked example of path and
category scoping for a security tool whose source contains the patterns it detects.

### How path patterns match

Since 0.22.0, path patterns match on whole path components, close to `.gitignore`. Matching is
case-insensitive. A line is a **path pattern** when it contains `/`, a glob character (`*`, `?`,
`[`) or ends in a file extension such as `.js`. It is compared against every path the finding
names: its file, any `(path)` inside its location (recon findings write `VITE_KEY  (src/app.ts)`),
and the location itself with `:line[:col]` and a leading `./` removed.

- A leading `/` anchors the pattern at the analyzed target's root.
- Without a leading `/`, the pattern matches at any depth, **even when it has a slash in the
  middle**. This is a deliberate difference from `.gitignore`. A leading `**/` means the same.
- A trailing `/` matches directories only. A matched directory hides everything beneath it.
- Globs use `fnmatch` on component-aligned sub-paths, so `*` can still cross `/`.

Any other line is a **bare word**, which keeps the old behavior: a substring of the finding's
category, location or title.

The table shows what the new rule matches. Where the new rule is narrower than the old rule, this
release still suppresses the difference, with a warning (see below).

| Pattern | Behavior |
|---|---|
| `services/api/` | everything under that directory, at any depth |
| `services/api/**` | same, as a glob |
| `services/api/*.js` | matches `services/api/src/routes.js:13` (`*` crosses `/`; the `:13` is stripped first) |
| `/tests/` | only the top-level `tests/`, not `a/tests/` |
| `api/routes.js` | matches `services/api/routes.js`; a middle slash does not anchor |
| `tests/` | `tests/x.py` and `a/tests/x.py`, but not `contests/x.py`. In this release `contests/…` is **still suppressed** by the legacy rule, with a warning |
| `ssrf` | a bare word: any finding with "ssrf" in its category, location or title. Bare words are dangerous. |
| `!tests/fixtures/` | no negation. The line does not un-suppress anything. |

**Legacy matching during the transition.** Upgrading must never silently un-suppress a finding.
So websec still hides a finding when either the new rule or the old one matches (the old rule is a
substring of category, location or title, or an `fnmatch` glob of the raw location). websec surfaces
a finding hidden **only** by the old rule:

- stderr prints one warning per `.websec-ignore` line, with how many findings it hid that way, up to
  three examples, and the exact replacement line, for example:

  ```text
  websec: .websec-ignore line 'tests/' hid 1 finding(s) only by legacy substring matching (path patterns now match whole path components, not substrings; e.g. contests/x.py:3). They stay suppressed in this release; to keep hiding exactly these, use: /contests/x.py
  ```

- the ledger counts them in `suppressed_legacy_substring`, lists them in `suppressed_legacy[]`
  (each with `suppression.legacy_substring: true`, at most 200 records), and groups them per line in
  `suppression_warnings[]` (`pattern`, `pattern_kind`, `hidden`, `replacement`, `examples`).

```bash
jq '.suppression_warnings[] | {pattern, hidden, replacement}' websec-out/latest/findings-ledger.json
```

If the warning names something you did mean to hide, add the replacement line. If not, the warning
shows you a finding that your policy was hiding by accident.

Path and category suppressions apply to findings, not to recon. Routes and other facts in suppressed
paths still appear in `FACTS.json`. Use `--exclude` to stop websec from reading a path at all.

### Acknowledgement states

websec parses each `fingerprint:` line into a state. Only two states excuse a finding:

| State | When | Excuses the finding? |
|---|---|---|
| `active` | `expires:` date is today or later, reason present | yes, through the whole expiry day |
| `legacy-no-expiry` | no `expires:` token, reason present | yes, indefinitely. Prefer a date. |
| `expired` | expiry date has passed | no. The finding gates again with a `reopened_reason`. |
| `malformed` | anything other than exactly one `expires:YYYY-MM-DD` token after the fingerprint | no |
| `missing-reason` | nothing after `#` | no |

If the same fingerprint appears twice, the later line wins. The ledger's `acknowledgement_history`
records every entry, including the ones that excuse nothing:

```bash
jq '.acknowledgement_history[] | {fingerprint, state, expires, reason}' \
  websec-out/latest/findings-ledger.json
```

The claimspec `ignore` export (`websec init --claimspec`) was removed in 0.28.0. claimspec v1 no
longer has an `ignore` kind for finding suppressions, so every exported file was invalid. For an
auditor, use `.websec-ignore` itself and the `acknowledgement_history` above.

### Where suppressed findings go

- **Path and category lines** remove the finding body from the ledger. What survives is the count
  (`suppressed` in the ledger, `N suppressed` in the console) and the policy file's source and
  content digest in `coverage.json` → `review_policy`. Use them for code that is genuinely not your
  product. A path line also hides findings in that path that do not exist yet, including a real
  secret committed there later. Path lines never change what the scanners read. `--exclude` does
  that.
- **Fingerprint acknowledgements** keep the full finding, its reason and its expiry. This is the
  right home for "this specific finding is a confirmed false positive".

## Fingerprints

A fingerprint is a 16-hex-character semantic identity. websec builds it from the finding's attack
class, category, location (with any line number removed) and structured identifiers such as rule,
package, CVE, resource or sink. The fingerprint excludes title, severity and threat intelligence, so
it survives line moves and title rewording. websec keeps older fingerprints as
`fingerprint_aliases`. It treats an alias shared by several current findings as ambiguous. Such an
alias cannot hide them.

Find fingerprints in the ledger, or in each cluster's `sites` list:

```bash
jq -r '.findings[] | "\(.fingerprint)  \(.severity)  \(.location)  \(.title)"' \
  websec-out/latest/findings-ledger.json
```

## Baselines

`--baseline <prior findings-ledger.json or websec.baseline.json>` compares the current run with an
earlier ledger, or with the compact baseline that `websec baseline write` makes from one, and labels
each finding:

| State | Meaning | Counts toward `--fail-on`? |
|---|---|---|
| `new` | not in the baseline | yes |
| `changed` | in the baseline, but severity went up or the CVE is newly in CISA KEV | yes |
| `reopened` | was acknowledged and is no longer, for example because the acknowledgement expired | yes |
| `unchanged` | same finding as before | no |
| `no-longer-observed` | in the baseline, absent now | n/a. Absence is not proof of repair. |

Acknowledged findings in the current run still count as observed, so websec never reports them as
gone. A malformed or unreadable baseline makes the requested execution incomplete (exit `3`).

Local pre-push hooks keep their own accepted baseline under `.git/websec-guardrail/`. Only a
successful gate advances it. Advisory and failed runs never advance it.

## Reporting a wrong detector: `websec feedback`

`.websec-ignore` answers "stop showing me this here". `websec feedback` answers "this detector is
wrong and upstream should know". Neither one writes to the other.

```bash
# not a real issue
websec feedback --fingerprint <fp> --verdict false-positive \
  --reason "behind an nginx auth_request"

# real, but misrated
websec feedback --fingerprint <fp> --verdict severity-wrong \
  --expected-severity LOW --reason "only reachable from the admin VPN"

# something websec missed (no fingerprint)
websec feedback --verdict false-negative --attack-class ssrf \
  --file-extension user_controller.ex --reason "Req.get on a request param in an Elixir controller"
```

`--file-extension` accepts an extension (`.ex` or `ex`) or a file name such as
`user_controller.ex`, and keeps only the extension. websec refuses a value with no derivable
extension, with exit `2`. It does not record an empty value.

- **Offline.** Nothing is sent. The command appends a record to `feedback.jsonl` in the output
  directory (`websec-out/` by default, or `--out`). It prints a prefilled GitHub issue URL that you
  may open yourself.
- **Metadata-only by default.** The record carries classification and identity (attack class,
  category, rule, severity, confidence, fingerprint, standards, calibration, file extension). It
  carries no path, route, title or evidence. `--include-snippet` adds title, location, file, method
  and evidence. It shows you the exact record and asks before writing. It needs `--yes` when stdin
  is not a terminal.
- **Reads the latest ledger** (`websec-out/latest/findings-ledger.json`) unless you pass `--ledger`.
- **False positives become calibration candidates, not labels.** A `false-positive` verdict queues
  a pending candidate in your user-level calibration overlay (under `~/.cache/websec-validator/`
  unless `WEBSEC_CALIBRATION_HOME` is set). No probability changes until a reviewer promotes the
  candidate:

  ```bash
  websec calibrate --review
  websec calibrate --accept <candidate-id> --reason "<why it is wrong>"
  websec calibrate --reject <candidate-id>
  ```

- **It does not suppress.** To silence the finding locally as well, add a `fingerprint:` line.

## In the agent loop

`websec gate` applies `.websec-ignore` exactly as `run` does. Path and category lines drop findings.
Active acknowledgements move findings to `acknowledged`. Expired, malformed or reasonless
acknowledgements excuse nothing. websec reports a finding attributed to a repository file outside
the requested scope under `outside_scope`, and it does not block. A finding that names no file still
blocks. See [AI agents](ai-agents.md).

## See also

- [Adopting websec in an existing project](existing-projects.md): where triage fits in a rollout.
- [Outputs reference](../reference/outputs.md): every ledger and coverage field.
- [Configuration reference](../reference/configuration.md): environment variables and files.
- [Methodology](../METHODOLOGY.md#layer-3--the-findings-ledger): how findings and confidence are built.
