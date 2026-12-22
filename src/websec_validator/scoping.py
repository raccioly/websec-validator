"""Keep a narrowed run (`--only`) to the files it was asked about.

`--only` narrows which files the detectors match. Three kinds of finding still arrived from
elsewhere: checks that read configuration files directly, checks about the repository as a whole
("no HSTS header anywhere"), and scanner or imported SARIF results for the whole tree. None of them
describes the selection, and a repository-wide "absent" claim is not even decidable from a slice. They
are left out of the ledger and COUNTED, by class, so the omission is never silent.
"""
# @implements websec.large-monorepo-scans#FR-001
from __future__ import annotations

from collections import Counter
from pathlib import Path

NOTE = ("--only reports findings that belong to the selected files. Findings in other files and "
        "repository-wide checks are not evaluated in a narrowed run; a full run reports them.")


def selection(facts: dict) -> list | None:
    """The requested paths of a narrowed run; None for a full run. An empty list selects nothing."""
    scope = (facts or {}).get("analysis_scope")
    return None if scope is None else list(scope.get("requested") or [])


def belongs(finding: dict, requested: list, root: Path | None, routes: set | None = None) -> bool:
    """Does this finding belong to the selection?

    By the file it names, by a selected path in its evidence, or by a route of the selection (an
    access-control finding can carry only the route as its location).
    """
    from .gate import scope_state
    if not requested:
        return False
    if scope_state(finding, requested, root) == "in-scope":
        return True
    location = str(finding.get("location") or "")
    if routes and location in routes:
        return True
    wanted = [Path(p).as_posix() for p in requested]
    texts = [str(finding.get("title") or "")]
    texts += [str(row.get("detail") or "") for row in finding.get("evidence") or [] if isinstance(row, dict)]
    return any(path != "." and path in text for path in wanted for text in texts)


def narrow(ledger: dict, facts: dict) -> dict | None:
    """Drop what a narrowed run cannot speak for. Returns the disclosure, also stored in the ledger."""
    requested = selection(facts)
    if requested is None:
        return None
    root = Path(facts["target"]) if facts.get("target") else None
    routes = {str(row.get("path")) for row in (facts.get("routes") or {}).get("endpoints") or [] if row.get("path")}
    left_out: Counter = Counter()
    for key in ("findings", "acknowledged"):
        kept = []
        for finding in ledger.get(key) or []:
            if belongs(finding, requested, root, routes):
                kept.append(finding)
            else:
                left_out[str(finding.get("attack_class") or "unclassified")] += 1
        ledger[key] = kept
    ledger["total"], ledger["acknowledged_n"] = len(ledger["findings"]), len(ledger["acknowledged"])
    for name, pick in (("by_severity", lambda f: f["severity"]), ("by_confidence", lambda f: f["confidence"]),
                       ("by_disposition", lambda f: f["triage"]["disposition"])):
        ledger[name] = dict(Counter(pick(f) for f in ledger["findings"]))
    if "calibration" in ledger and isinstance(ledger["calibration"], dict) and "by_basis" in ledger["calibration"]:
        ledger["calibration"]["by_basis"] = dict(Counter(f["calibrated"]["basis"] for f in ledger["findings"]))
    ledger["outside_scope"] = {"count": sum(left_out.values()), "by_class": dict(sorted(left_out.items())),
                               "routes": (facts.get("routes") or {}).get("outside_scope_excluded", 0), "note": NOTE}
    return ledger["outside_scope"]
