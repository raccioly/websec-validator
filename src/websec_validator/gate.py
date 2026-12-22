"""`websec gate` — a fast, scoped security check for INSIDE the agent loop.

A finding surfaced after forty merges is a backlog item. The same finding surfaced inside the loop,
on the edit that caused it, is a retry. That is the whole difference, and it needs a pass that is
cheap enough to run per edit and a verdict an agent harness can act on.

`run` cannot be that: it walks and analyzes the whole tree (~43s on a 320-file repo), stages probe
templates, renders REPORT.md and AGENT-BRIEFING.md, emits SARIF and publishes an immutable run
directory. All of that is right for a review and wrong for a per-edit check.

`gate` keeps only the parts that decide pass/fail:
  * analysis scoped with `--only` semantics (~13x faster; see RepoContext for the two-tier design),
  * the findings ledger,
  * a severity threshold,
  * a JSON verdict on stdout and a meaningful exit code.

It writes NOTHING by default. An in-loop check that litters the tree with artifacts on every edit
would be worse than useless — and it must never advance an accepted baseline or a `latest` pointer,
because a fast scoped check is not a review.

TARGET SELECTION. Agent edits are UNCOMMITTED by definition, and `diffscope` uses three-dot
`base...HEAD`, which sees only committed work — it would return nothing for the exact case this
command exists to catch. So the default scope is the WORKING TREE: tracked modifications plus
untracked files, which is what an agent has just produced.

HONEST LIMITS, surfaced in the verdict rather than buried in docs:
  * A scoped pass sees one slice of the repo. It is a fast retry signal, NOT a review, and the
    verdict says so in `scope_note`.
  * Files outside the scope are not reported on. Evidence that a check needs from them (guards, routes,
    "nowhere in the repository") is still read, so scoping never INVENTS a finding, which is the
    property that matters for a gate.
  * `missed` paths were never analyzed. Their absence from the findings is not a clean result.
  * Some extractors read manifests directly (CI workflows; with OWASP Noir, a `wrangler.jsonc`
    route table) no matter what `--only` names, so a scoped pass can still produce a finding ATTRIBUTED to a file
    outside the scope. That finding was not caused by this edit; it is reported under
    `outside_scope` and does not gate. A finding that names no repository file cannot be shown to
    be outside the scope, so it still gates — the safe direction for an unattributable result.
  * `.websec-ignore` applies exactly as it does in `run`: path/category suppressions drop, active
    `fingerprint:` acknowledgements move a finding to `acknowledged`, and an expired, malformed or
    reasonless acknowledgement excuses nothing (the finding gates with its `reopened_reason`).
"""
from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

SEV_ORDER = ["low", "medium", "high", "critical"]
_TIMEOUT = 20
_MAX_FILES = 200
_LIST_CAP = 20

from ._filetypes import GATE_CODE_SUFFIXES, is_analyzable_path

# Analyzing a file is pointless if no detector reads that suffix; this only trims the scope, it
# never suppresses a finding (an unlisted suffix would produce none anyway).
_CODE_SUFFIXES = GATE_CODE_SUFFIXES


def _git(repo: Path, *args: str):
    try:
        from .git_read import run
        proc = run(repo, *args, timeout=_TIMEOUT)
    except Exception:
        return None
    return proc.stdout if proc.returncode == 0 else None


def working_tree_paths(repo: Path) -> dict:
    """Files an agent has just touched: tracked modifications plus untracked files.

    NOT `base...HEAD`. Three-dot diff is committed-only and would return nothing for uncommitted
    work, which is the entire case an in-loop gate exists to catch.
    """
    if _git(repo, "rev-parse", "--is-inside-work-tree") is None:
        # No VCS means no changed-file set. That is NOT "nothing changed": `scope_determined`
        # False tells the caller the question was never answered (see UNDETERMINED_SOURCES).
        return {"paths": [], "source": "not-a-git-repository", "scope_determined": False,
                "note": "no VCS to derive changed files from; pass paths explicitly with --only"}
    # Porcelain paths are ALWAYS relative to the repository root (status.relativePaths is ignored
    # in porcelain mode), while the gate analyzes relative to the TARGET. Gating a subdirectory
    # (`websec gate svc`) therefore asked for `svc/src/app.py` under `svc/`, matched nothing, and
    # passed an uncommitted vulnerability as "missed". Translate through the target's prefix.
    prefix = _git(repo, "rev-parse", "--show-prefix")
    if prefix is None:
        return {"paths": [], "source": "working-tree-unavailable", "scope_determined": False,
                "note": "`git rev-parse --show-prefix` did not complete, so the changed-file set "
                        "is unknown; pass paths explicitly with --only"}
    prefix = prefix.strip()
    out: list[str] = []
    # -z keeps paths with spaces/newlines intact; porcelain v1 is stable across git versions.
    # The `.` pathspec (relative to `-C repo`) keeps status from walking siblings of a subdirectory
    # target; the prefix filter below is what guarantees containment.
    raw = _git(repo, "status", "--porcelain", "-z", "--untracked-files=all", "--", ".")
    if raw is None:
        # `git status` failed (timeout, index.lock contention, non-zero exit). An empty
        # path list here is NOT an empty working tree, and reporting source="working-tree"
        # would make the two indistinguishable — the gate would then pass having analyzed
        # nothing. The rev-parse check above already draws this distinction; so does this.
        return {"paths": [], "source": "working-tree-unavailable", "scope_determined": False,
                "note": "`git status` did not complete, so the changed-file set is unknown; "
                        "pass paths explicitly with --only"}
    entries = raw.split("\0") if raw else []
    index = 0
    while index < len(entries):
        entry = entries[index]
        index += 1
        if len(entry) < 4:
            continue
        status, path = entry[:2], entry[3:]
        if status[0] in "RC":
            # With -z a rename/copy is "XY new\0old": the ORIGINAL name is the NEXT token, not a
            # record of its own. Parsing it as one read its first two characters as a status and
            # the rest as a path, so `src/old.py` became the phantom path `/old.py`.
            index += 1
        if "D" in status:                # deleted: nothing left to analyze
            continue
        if prefix:
            if not path.startswith(prefix):
                continue                 # outside the target: no finding of this run can be there
            path = path[len(prefix):]
        out.append(path)
    seen, paths = set(), []
    for path in out:
        if path in seen:
            continue
        seen.add(path)
        if is_analyzable_path(path, include_json=True):
            paths.append(path)
    return {"paths": sorted(paths)[:_MAX_FILES], "source": "working-tree", "scope_determined": True,
            "truncated": len(paths) > _MAX_FILES,
            "note": "tracked modifications plus untracked files; deletions excluded"}


# Scope sources under which the changed-file set is UNKNOWN. An empty path list from one of these
# is not "nothing changed": the gate never learned what to analyze, which is the INCOMPLETE class
# (exit 3), not a pass. `not-a-git-repository` used to fall through to the "no changed files" pass
# and exit 0 having checked nothing.
UNDETERMINED_SOURCES = frozenset({"working-tree-unavailable", "not-a-git-repository"})


def scope_undetermined(discovered: dict) -> bool:
    """True when `working_tree_paths` could not establish the changed-file set at all."""
    return (discovered.get("scope_determined") is False
            or discovered.get("source") in UNDETERMINED_SOURCES)


CONF_ORDER = ["low", "medium", "high"]


def evaluate(root: Path, paths: list, threshold: str, *, version: str, scope_source: str,
             min_confidence: str = "low", excludes: list | None = None,
             scope_truncated: bool = False) -> dict:
    """The one gate path, shared by `websec gate` and the PostToolUse hook.

    Both used to build the ledger themselves with no ignore policy, and drifted from `run`
    identically: a finding reviewed and acknowledged in `.websec-ignore` blocked every agent edit.
    One function means the policy cannot be dropped from one entry point and kept in the other.
    """
    from . import findings, recon
    from .extractors.base import RepoContext
    root = Path(root)
    facts = recon.build_facts(root, version, excludes, only=paths or None)
    if scope_truncated:
        from .coverage import add_gap
        add_gap(facts, "gate_scope_limit", "changed-file selection exceeded the gate limit")
    # One non-walking context serves both reads: `load_*` would otherwise walk the whole tree
    # twice more, tripling the cost of a check that runs on every edit.
    policy = RepoContext(root, walk=False)
    ledger = findings.build_ledger(facts, None, None,
                                   findings.load_suppressions(root, context=policy),
                                   findings.load_acknowledgements(root, context=policy))
    return verdict(ledger, facts, threshold, scope_source=scope_source,
                   min_confidence=min_confidence)


def _scope_key(path: str) -> str:
    # The exact normalization RepoContext applies to `only`, so both sides compare alike.
    return Path(path).as_posix()


def _named_paths(finding: dict, root: Path | None) -> list[str]:
    """Repository-relative paths a finding names: its `file` and its `location` minus :line."""
    out = []
    members = [row.get("file") for row in finding.get("members") or [] if isinstance(row, dict)]
    for value in (finding.get("file"), finding.get("location"), *members):
        value = re.sub(r":L?\d+(?::\d+)?$", "", str(value or "").replace("\\", "/"))
        if not value:
            continue
        if Path(value).is_absolute():
            # A route location (/api/users) is absolute-looking too; only a path under the root
            # can name a repository file.
            try:
                value = Path(value).relative_to(root).as_posix() if root else ""
            except ValueError:
                value = ""
        if value and value not in out:
            out.append(value)
    return out


def _covered(path: str, wanted: set) -> bool:
    """`path` was requested itself, or lies under a requested DIRECTORY (component boundary).

    `--only` accepts directories (RepoContext selects every file below one). A finding in
    `src/app.py` under a requested `src` must therefore gate; matching only exact file names would
    classify it `outside-scope` and let it through. A requested FILE can never be a parent of
    another path, so walking the parents is safe for both kinds of entry. `.` is the target itself.
    """
    if path in wanted or "." in wanted:
        return True
    parts = path.split("/")
    return any("/".join(parts[:i]) in wanted for i in range(1, len(parts)))


def _is_repo_file(root: Path, rel: str) -> bool:
    try:
        resolved = (root / rel).resolve()
        resolved.relative_to(root.resolve())
        return resolved.is_file()
    except (OSError, ValueError, RuntimeError):
        return False


def scope_state(finding: dict, requested: list, root: Path | None) -> str:
    """'in-scope' | 'outside-scope' | 'unattributed' for one finding against the requested paths.

    Outside-scope needs POSITIVE evidence: the finding names a file that exists in the repository
    and is not one of the requested paths. A route-only location or a missing file proves nothing
    about where the finding came from, so it stays gating ('unattributed').
    """
    if not requested:
        return "in-scope"
    wanted = {_scope_key(p) for p in requested}
    named = _named_paths(finding, root)
    if any(_covered(_scope_key(p), wanted) for p in named):
        return "in-scope"
    if root is not None and any(_is_repo_file(root, p) for p in named):
        return "outside-scope"
    return "unattributed"


def verdict(ledger: dict, facts: dict, threshold: str, *, scope_source: str = "explicit",
            min_confidence: str = "low") -> dict:
    """Pass/fail plus everything a harness needs to explain the decision to a model.

    THRESHOLD CHOICE. The default is MEDIUM, not HIGH, and that is deliberate: command injection,
    SSRF and the other classes this exists to catch on agent-written code are frequently rated
    MEDIUM here, so a HIGH default would look like it worked while missing the main case.

    CONFIDENCE. Severity and calibrated confidence are separate axes, and the gate does NOT apply a
    confidence floor by default. Repo-wide, MEDIUM/LOW is the largest bucket (38 of 97 on this
    project) — but a gate only ever analyzes the one to three files just edited, so the per-edit
    volume is small. In the loop a false block costs one agent turn and is immediately recoverable,
    while a miss ships a vulnerability; at merge time that trade runs the other way. Confidence is
    reported on every finding so a model or a human can judge, and `--min-confidence` is there for
    teams that measure it as too noisy.
    """
    floor = SEV_ORDER.index(threshold.lower()) if threshold.lower() in SEV_ORDER else 1
    conf_floor = CONF_ORDER.index(min_confidence.lower()) if min_confidence.lower() in CONF_ORDER else 0

    def _blocks(f) -> bool:
        sev = str(f.get("severity", "LOW")).lower()
        if sev not in SEV_ORDER or SEV_ORDER.index(sev) < floor:
            return False
        conf = str(f.get("confidence", "LOW")).lower()
        # An UNKNOWN or unrecognized confidence must never be treated as below the floor: silently
        # dropping a finding because its confidence could not be graded is the wrong direction.
        return conf not in CONF_ORDER or CONF_ORDER.index(conf) >= conf_floor

    scope = facts.get("analysis_scope") or {}
    root = Path(facts["target"]) if facts.get("target") else None
    in_scope, outside = [], []
    for f in ledger.get("findings", []) or []:
        state = scope_state(f, scope.get("requested") or [], root)
        (outside if state == "outside-scope" else in_scope).append((f, state))
    # Routes outside the scope are not evaluated at all. Those in a configuration file are listed, so
    # an edit that leaves one alone still says where it is.
    named = {f.get("file") or f.get("location") for f, _ in outside}
    outside += [({"title": "Routes in this configuration file were not evaluated", "file": path}, "outside-scope")
                for path in (facts.get("routes") or {}).get("outside_scope_config_files") or [] if path not in named]
    blocking = [(f, state) for f, state in in_scope if _blocks(f)]
    acknowledged = ledger.get("acknowledged", []) or []
    from .coverage import execution_errors
    coverage = facts.get("coverage")
    # Sparse verdict-only callers predate coverage; production evaluate always supplies it.
    errors = execution_errors(coverage) if coverage is not None else []
    matched = scope.get("matched", [])
    analyzed = [p for p in matched if p in coverage.get("inputs", {})] if isinstance(coverage, dict) else matched
    out = {
        "tool": "websec-validator",
        "command": "gate",
        "threshold": threshold.lower(),
        "min_confidence": min_confidence.lower(),
        "passed": not blocking and not errors,
        "execution_complete": not errors,
        "execution_errors": errors,
        "blocking_count": len(blocking),
        "total_findings": ledger.get("total", len(ledger.get("findings", []) or [])),
        "analyzed": analyzed,
        "matched": matched,
        "missed": scope.get("missed", []),
        "scope_source": scope_source,
        "findings": [{"severity": f.get("severity"), "confidence": f.get("confidence"),
                      "title": f.get("title"), "file": f.get("file"),
                      "location": f.get("location"), "line": f.get("line"),
                      "attack_class": f.get("attack_class"), "rule_id": f.get("rule_id"),
                      "remediation": f.get("remediation"), "fingerprint": f.get("fingerprint"),
                      "scope": state,
                      **({"reopened_reason": f["reopened_reason"]}
                         if f.get("reopened_reason") else {})}
                     for f, state in blocking],
        "outside_scope_count": len(outside),
        "outside_scope": [{"severity": f.get("severity"), "title": f.get("title"),
                           "file": f.get("file") or f.get("location"),
                           "fingerprint": f.get("fingerprint")}
                          for f, _ in outside[:_LIST_CAP]],
        "acknowledged_count": len(acknowledged),
        "acknowledged": [{"severity": f.get("severity"), "title": f.get("title"),
                          "file": f.get("file") or f.get("location"),
                          "fingerprint": f.get("fingerprint"),
                          "expires": (f.get("acknowledgement") or {}).get("expires"),
                          "reason": f.get("ack_reason")}
                         for f in acknowledged[:_LIST_CAP]],
        "scope_note": ("a scoped pass over the files just changed. This is a fast retry signal, not "
                       "a review: files outside the scope and repository-wide checks are not reported, and a "
                       "clean result here does not mean the repository is clean."),
    }
    if outside:
        out["outside_scope_note"] = ("findings attributed to repository files OUTSIDE the requested "
                                     "scope (typically read directly from a config manifest). This "
                                     "edit did not cause them and they do not gate here; `websec "
                                     "run` still reports and gates them")
    if acknowledged:
        out["acknowledged_note"] = ("findings matched by an active `fingerprint:` acknowledgement in "
                                    ".websec-ignore; shown, not gating, exactly as in `websec run`")
    if out["missed"]:
        out["missed_note"] = ("these requested paths were never analyzed (excluded, generated, "
                              "unsupported suffix or absent); their absence from the findings is "
                              "NOT a clean result")
    return out


def render_text(result: dict) -> str:
    """What the agent harness feeds back to the model on a block — specific enough to act on."""
    incomplete = ""
    if result.get("execution_complete") is False:
        incomplete = ("websec gate: INCOMPLETE — this edit was not fully security-checked.\n"
                + "\n".join("  " + e for e in result.get("execution_errors", []))
                + f"\n{result['blocking_count']} blocking finding(s) retained; resolve the execution gaps and re-run.")
        if not result["blocking_count"]:
            return incomplete
    if result["passed"]:
        n = len(result["analyzed"])
        missed = len(result.get("missed") or [])
        # Say what was set aside, so a pass never reads as "nothing was there at all".
        aside = [f"{c} {label}" for c, label in
                 ((result.get("acknowledged_count", 0), "acknowledged in .websec-ignore"),
                  (result.get("outside_scope_count", 0), "outside the changed files"))
                 if c]
        tail = f"; not gating: {', '.join(aside)}" if aside else ""
        # A pass over zero analyzed files is the reading that must never look clean. The verdict
        # itself is unchanged (see `verdict`'s contract and test_gate_command); only the sentence
        # the model reads is, because a bare "pass (0 file(s) analyzed)" is indistinguishable from
        # a genuine all-clear.
        if missed and not n:
            return (f"websec gate: pass — but 0 file(s) were analyzed and {missed} requested path(s) "
                    f"were never looked at (threshold {result['threshold']}). "
                    "This is NOT a clean result: " + result.get("missed_note", "") + tail)
        if missed:
            return (f"websec gate: pass ({n} file(s) analyzed, threshold {result['threshold']}) — "
                    f"{missed} requested path(s) never analyzed; not a clean result for those{tail}")
        return f"websec gate: pass ({n} file(s) analyzed, threshold {result['threshold']}){tail}"
    lines = [f"websec gate: FAILED — {result['blocking_count']} finding(s) at or above "
             f"{result['threshold']} in this scoped analysis.", ""]
    for f in result["findings"][:10]:
        # Recon findings carry `location` (`src/auth.ts:12`, a route, `(response headers)`) and no
        # `file`; rendering only `file` printed "(no file)" for every one of them, leaving the model
        # nothing to act on.
        where = f.get("file") or f.get("location") or "(no file)"
        location = str(f.get("location") or "")
        if f.get("file") and not f.get("line") and location.startswith(f"{f['file']}:"):
            where = location             # same file, and the location also carries the line
        if f.get("line") and not str(where).endswith(f":{f['line']}"):
            where += f":{f['line']}"
        lines.append(f"  [{f.get('severity')}] {where} — {f.get('title')}")
        if f.get("scope") == "unattributed":
            lines.append("      scope: unattributed — not proven to originate in the changed files; "
                         "kept gating because outside-scope attribution is unverified.")
        if f.get("remediation"):
            lines.append(f"      fix: {f['remediation']}")
        if f.get("reopened_reason"):
            lines.append(f"      note: {f['reopened_reason']} (fingerprint {f.get('fingerprint')})")
    if result["blocking_count"] > 10:
        lines.append(f"  … and {result['blocking_count'] - 10} more")
    lines += ["", "Fix these, then the check will re-run on the next edit.",
              "This is a scoped check of the changed files, not a full review."]
    return (incomplete + "\n\n" if incomplete else "") + "\n".join(lines)


def to_json(result: dict) -> str:
    return json.dumps(result, indent=2)
