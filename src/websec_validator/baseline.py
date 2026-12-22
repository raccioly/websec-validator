"""Semantic finding identity and observation history. Disappearance is not proof of repair."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import re
import tempfile
from collections import Counter, defaultdict
from pathlib import Path

SEV_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 1, "INFO": 0}
FINGERPRINT_VERSION = 2
COMPACT_SCHEMA_VERSION = "1.0"
COMPACT_FORMAT = "websec-compact-baseline"
_MAX_BASELINE_BYTES = 16 * 1024 * 1024


def legacy_fingerprint(f: dict) -> str:
    key = f"{f.get('attack_class','')}|{f.get('location','')}|{f.get('title','')}"
    return hashlib.sha256(key.encode()).hexdigest()[:16]


def _location(value) -> str:
    # Source line/column positions move with unrelated edits; route method/path remain meaningful.
    return re.sub(r":L?\d+(?::\d+)?$", "", str(value or "").replace("\\", "/"))


def identity(f: dict) -> dict:
    """Use structured rule/resource/sink identity, excluding title, severity and intelligence."""
    result = {"attack_class": f.get("attack_class", ""), "category": f.get("category", ""),
              "location": _location(f.get("location", ""))}
    aliases = {"rule_id": ("rule_id", "rule", "check_id"), "package": ("package", "pkg"),
               "cve": ("cve", "vulnerability_id"), "resource": ("resource", "resource_id"),
               "sink": ("semantic_id", "sink_id", "sink"), "symbol": ("symbol", "function"),
               "service": ("service", "service_id"), "method": ("method",), "parameter": ("parameter",)}
    for dest, keys in aliases.items():
        for key in keys:
            if f.get(key) is not None:
                result[dest] = f[key]
                break
    if f.get("file"):
        result["file"] = _location(f["file"])
    # Old scanner summaries only carried the CVE in prose. Extract its stable identifier, not title.
    if f.get("attack_class") == "cve" and "cve" not in result:
        match = re.search(r"\b(?:CVE-\d{4}-\d+|GHSA-[\w-]+)\b", str(f.get("title", "")), re.I)
        if match:
            result["cve"] = match.group().upper()
    return result


def fingerprint(f: dict) -> str:
    key = json.dumps(identity(f), sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(key.encode()).hexdigest()[:16]


def annotate(ledger: dict) -> dict:
    for f in (ledger.get("findings", []) or []) + (ledger.get("acknowledged", []) or []):
        aliases = set(f.get("fingerprint_aliases", []))
        aliases.add(legacy_fingerprint(f))
        if f.get("title_previous") and f["title_previous"] != f.get("title"):
            # A reworded title (dependency rows, see dependency_fix) must not orphan a v1 baseline entry.
            aliases.add(legacy_fingerprint({**f, "title": f["title_previous"]}))
        if f.get("fingerprint") and f.get("fingerprint_version") != FINGERPRINT_VERSION:
            aliases.add(f["fingerprint"])
        f["fingerprint"] = fingerprint(f)
        f["fingerprint_version"] = FINGERPRINT_VERSION
        f["fingerprint_aliases"] = sorted(aliases - {f["fingerprint"]})
        f["identity_precision"] = "semantic" if len(identity(f)) > 3 else "class-location"
    ledger["fingerprint_version"] = FINGERPRINT_VERSION
    return ledger


def _severity(finding: dict) -> str:
    return str(finding.get("severity") or "UNKNOWN")


def _known_occurrences(findings: list, baseline_fps) -> dict[int, str]:
    """id(finding) -> its severity in the baseline, for findings that share one identity.

    An identity has no line, so two findings in one file can share it. A baseline that holds two of
    them accepts two. A third one is new, and one that is more severe than the accepted ones is changed.
    """
    current: dict[str, list] = {}
    for finding in findings:
        if finding["fingerprint"] in getattr(baseline_fps, "occurrences", {}):
            current.setdefault(finding["fingerprint"], []).append(finding)
    known = {}
    for fp, rows in current.items():
        free, others = Counter(baseline_fps.occurrences[fp]), []
        for finding in rows:
            if free[_severity(finding)] > 0:
                free[_severity(finding)] -= 1
                known[id(finding)] = _severity(finding)
            else:
                others.append(finding)
        for finding, severity in zip(others, sorted(free.elements(), key=lambda value: -SEV_RANK.get(value, 0))):
            known[id(finding)] = severity
    return known


class Baseline(set):
    """Set-compatible baseline retaining prior observations for lifecycle comparisons."""
    def __init__(self, rows=(), *, format: str = "ledger", tool_version: str | None = None,
                 ruleset_digest: str | None = None, known_attack_classes=(), known_rule_ids=()):
        super().__init__()
        self.records = {}
        self.errors = []
        self.aliases = {}
        self.ambiguous = set()
        self.occurrences: dict[str, Counter] = {}     # identity -> severities, when findings share one identity
        self.format = format
        self.tool_version = tool_version
        self.ruleset_digest = ruleset_digest
        self.known_attack_classes = set(known_attack_classes or ())
        self.known_rule_ids = set(known_rule_ids or ())
        for row in rows:
            if not isinstance(row, dict):
                continue
            row = dict(row)
            row["baseline_source_version"] = row.get("fingerprint_version", 1)
            annotate({"findings": [row]})
            fp = row["fingerprint"]
            first = self.records.get(fp)
            if first and row["baseline_source_version"] == first["baseline_source_version"] == FINGERPRINT_VERSION \
                    and row.get("status") == first.get("status"):
                self.occurrences.setdefault(fp, Counter([_severity(first)]))[_severity(row)] += 1
                continue
            listed = row.get("occurrences")
            if isinstance(listed, dict):
                counts = Counter({str(name): number for name, number in listed.items()
                                  if type(number) is int and 0 < number <= 100_000})
                if sum(counts.values()) > 1:
                    self.occurrences[fp] = counts
            if fp in self.records:
                self.ambiguous.add(fp)
                fp = legacy_fingerprint(row)
                self.ambiguous.add(fp)
            self.add(fp)
            self.records[fp] = row
            for alias in row["fingerprint_aliases"]:
                self.aliases[alias] = fp


def _read_bounded_json(path: Path) -> object:
    descriptor = os.open(
        path,
        os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0),
    )
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > _MAX_BASELINE_BYTES:
            raise ValueError("baseline must be a regular file no larger than 16 MiB")
        raw = stream.read(_MAX_BASELINE_BYTES + 1)
        if len(raw) > _MAX_BASELINE_BYTES:
            raise ValueError("baseline exceeds 16 MiB")
    return json.loads(raw)


def compact_entry(finding: dict, *, status: str | None = None) -> dict:
    """Return a deterministic, secret-free compact baseline record for one finding."""
    ident = identity(finding)
    entry = {
        "fingerprint": fingerprint(finding),
        "fingerprint_version": FINGERPRINT_VERSION,
        "attack_class": ident.get("attack_class", ""),
        "category": ident.get("category", ""),
        "severity": str(finding.get("severity") or "UNKNOWN"),
    }
    for key in ("rule_id", "file", "location", "package", "cve",
                "resource", "sink", "symbol", "service", "method", "parameter"):
        if key in ident:
            entry[key] = ident[key]
    effective_status = status or finding.get("status")
    if effective_status == "acknowledged":
        entry["status"] = "acknowledged"
    if finding.get("kev") is True:
        entry["kev"] = True
    if finding.get("members"):
        entry["members"] = [{key: row[key] for key in ("fingerprint", "severity") if row.get(key)}
                            for row in finding["members"] if row.get("fingerprint")]
    return entry


def build_compact(ledger: dict, *, tool_version: str = "", ruleset_digest: str = "",
                  known_attack_classes=(), known_rule_ids=()) -> dict:
    """Project a findings ledger into a deterministic, committable compact baseline."""
    if not isinstance(ledger, dict) or not isinstance(ledger.get("findings"), list):
        raise ValueError("source ledger must be a JSON object with a 'findings' list")
    cov = ledger.get("coverage") if isinstance(ledger.get("coverage"), dict) else {}
    by_fp: dict[str, dict] = {}
    counts: defaultdict = defaultdict(Counter)
    for row in ledger.get("acknowledged") or []:
        if isinstance(row, dict):
            entry = compact_entry(row, status="acknowledged")
            by_fp[entry["fingerprint"]] = entry
    for row in ledger.get("findings") or []:
        if isinstance(row, dict):
            entry = compact_entry(row)
            counts[entry["fingerprint"]][entry["severity"]] += 1
            by_fp[entry["fingerprint"]] = entry
    for fp, severities in counts.items():
        if sum(severities.values()) > 1:
            worst = max(severities, key=lambda value: (SEV_RANK.get(value, 0), value))
            by_fp[fp].update(severity=worst, occurrences=dict(sorted(severities.items())))
    entries = sorted(
        by_fp.values(),
        key=lambda e: (
            str(e.get("file") or e.get("location") or ""),
            str(e.get("rule_id") or e.get("attack_class") or ""),
            str(e.get("severity") or ""),
            e["fingerprint"],
        ),
    )
    return {
        "schema_version": COMPACT_SCHEMA_VERSION,
        "format": COMPACT_FORMAT,
        "fingerprint_version": FINGERPRINT_VERSION,
        "tool_version": str(tool_version or ledger.get("tool_version") or ""),
        "ruleset_digest": str(ruleset_digest or cov.get("detector_revision") or ""),
        "known_attack_classes": sorted({str(x) for x in known_attack_classes if x}),
        "known_rule_ids": sorted({str(x) for x in known_rule_ids if x}),
        "entries": entries,
    }


def write_compact(source_ledger: Path, out_path: Path, *, tool_version: str = "",
                  ruleset_digest: str = "", known_attack_classes=(), known_rule_ids=()) -> dict:
    """Write a deterministic compact baseline atomically without following leaf symlinks."""
    if out_path.is_symlink():
        raise ValueError("baseline output path must not be a symlink")
    ledger = _read_bounded_json(source_ledger)
    files = ((ledger.get("coverage") or {}).get("files") or {}) if isinstance(ledger, dict) else {}
    if isinstance(files, dict) and files.get("analysis_scope"):
        raise ValueError("this ledger comes from a narrowed run (--only or --only-changed), so it does not hold "
                         "the findings of the other files; write the baseline from a full run")
    doc = build_compact(
        ledger,
        tool_version=tool_version,
        ruleset_digest=ruleset_digest,
        known_attack_classes=known_attack_classes,
        known_rule_ids=known_rule_ids,
    )
    out_path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(doc, indent=2) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".websec-baseline-", dir=str(out_path.parent))
    try:
        if hasattr(os, "fchmod"):
            target_mode = stat.S_IMODE(out_path.lstat().st_mode) if out_path.exists() else 0o644
            os.fchmod(fd, target_mode)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            fd = None
            handle.write(payload)
        os.replace(tmp_name, out_path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
    return doc


def load_baseline(path: Path) -> Baseline:
    """Read an explicit regular artifact (ledger or compact baseline) with bounded memory."""
    result = Baseline()
    try:
        data = _read_bounded_json(path)
        meta: dict = {}
        if isinstance(data, dict) and data.get("format") == COMPACT_FORMAT:
            rows = data.get("entries")
            meta = {
                "format": COMPACT_FORMAT,
                "tool_version": data.get("tool_version") or None,
                "ruleset_digest": data.get("ruleset_digest") or None,
                "known_attack_classes": data.get("known_attack_classes") or (),
                "known_rule_ids": data.get("known_rule_ids") or (),
            }
        elif isinstance(data, dict):
            rows = (data.get("findings") or []) + (data.get("acknowledged") or [])
            cov = data.get("coverage") if isinstance(data.get("coverage"), dict) else {}
            meta = {
                "format": "ledger",
                "tool_version": data.get("tool_version") or None,
                "ruleset_digest": cov.get("detector_revision") or None,
                "known_attack_classes": (),
                "known_rule_ids": (),
            }
        else:
            rows = data
        if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
            raise ValueError("baseline findings must be a list of records")
        return Baseline(rows, **meta)
    except (OSError, ValueError, TypeError) as error:
        result.errors.append(str(error))
        return result


def _coarse(finding: dict) -> str:
    return json.dumps({"attack_class": finding.get("attack_class"), "category": finding.get("category"),
                       "location": _location(finding.get("location")),
                       "resource": finding.get("resource", finding.get("resource_id"))}, sort_keys=True)


def _compatible_legacy(previous: dict, current: dict) -> bool:
    old, new = identity(previous), identity(current)
    return all(old[key] == new[key] for key in old.keys() & new.keys()
               if old[key] not in (None, ""))


def diff(ledger: dict, baseline_fps: set[str], *,
         current_ruleset_digest: str | None = None,
         current_tool_version: str | None = None,
         scope: list | None = None) -> dict:
    """Compare a ledger with a baseline. `scope` lists the paths of a narrowed run (`--only`).

    A baseline finding outside that scope was not looked for, so it is `not-evaluated`; calling it
    "no longer observed" would read as progress.
    """
    annotate(ledger)
    records = getattr(baseline_fps, "records", {})
    alias_map = getattr(baseline_fps, "aliases", {})
    matched, new, unchanged, events = set(), [], [], []
    coarse_current, coarse_previous, alias_current = {}, {}, {}
    for row in (ledger.get("findings", []) or []) + (ledger.get("acknowledged", []) or []):
        coarse_current.setdefault(_coarse(row), []).append(row)
        for alias in row.get("fingerprint_aliases", []):
            alias_current.setdefault(alias, set()).add(row["fingerprint"])
    for fp, row in records.items():
        if row.get("baseline_source_version", 1) < FINGERPRINT_VERSION:
            coarse_previous.setdefault(_coarse(row), []).append(fp)
    unresolved = []
    group_of = {row.get("fingerprint"): (fp, row) for fp, record in records.items()
                for row in record.get("members") or [] if row.get("fingerprint")}
    occurrences = _known_occurrences(ledger.get("findings", []) or [], baseline_fps)
    for f in ledger.get("findings", []) or []:
        fp = f["fingerprint"]
        keys = [fp] + f.get("fingerprint_aliases", [])
        member = None
        prior = fp if fp in baseline_fps and fp not in matched and fp not in getattr(baseline_fps, "ambiguous", set()) else None
        # V2 semantics take precedence. A coarse V1 alias must never override a changed sink ID.
        if fp in getattr(baseline_fps, "occurrences", {}):
            prior = fp if id(f) in occurrences else None
            member = {"severity": occurrences.get(id(f))}
            keys = keys[:1]
        if prior is None:
            prior = next((key for key in keys[1:] if key in baseline_fps and key not in matched
                          and key not in getattr(baseline_fps, "ambiguous", set())
                          and len(alias_current.get(key, {fp})) == 1
                          and (not records or (records.get(key, {}).get("baseline_source_version", 2) < FINGERPRINT_VERSION
                                               and _compatible_legacy(records[key], f)))), None)
        if prior is None:
            prior = next((alias_map[key] for key in keys if key in alias_map and alias_map[key] not in matched
                          and len(alias_current.get(key, {fp})) == 1
                          and records.get(alias_map[key], {}).get("baseline_source_version", 2) < FINGERPRINT_VERSION
                          and _compatible_legacy(records[alias_map[key]], f)), None)
        if prior is None and _coarse(f) in coarse_previous:
            candidates = [candidate for candidate in coarse_previous[_coarse(f)]
                          if _compatible_legacy(records[candidate], f)]
            if len(candidates) == 1 and candidates[0] not in matched and len(coarse_current[_coarse(f)]) == 1:
                prior = candidates[0]
                events.append({"fingerprint": fp, "event": "legacy-identity-migrated", "previous": prior})
            else:
                unresolved.append({"fingerprint": fp, "reason": "ambiguous or incompatible legacy identity; retained as new", "candidates": candidates})
        if prior is None and f.get("members"):
            # Before 0.29 each of these routes was its own finding. Known routes make a known group.
            known = [row.get("fingerprint") for row in f["members"] if row.get("fingerprint") in baseline_fps]
            if known and len(known) == len(f["members"]):
                prior = known[0]
                matched.update(known)
                events.append({"fingerprint": fp, "event": "routes-grouped", "previous": known[0], "routes": len(known)})
        if prior is None and not f.get("members") and fp in group_of:
            # The group is now too small to stay one finding: routes were fixed, or `--only` selected a few.
            prior, member = group_of[fp]
            events.append({"fingerprint": fp, "event": "route-ungrouped", "previous": prior})
        if prior is not None and f.get("members"):
            # The group keeps its identity when a route joins it, so the new route must be looked for.
            known = {row.get("fingerprint") for row in (records.get(prior) or {}).get("members") or []} | set(baseline_fps)
            added = [row for row in f["members"] if row.get("fingerprint") not in known]
            if added and (records.get(prior) or {}).get("members"):
                matched.add(prior)
                events.append({"fingerprint": fp, "event": "routes-added", "previous": prior,
                               "routes": [f"{row.get('method')} {row.get('path')}" for row in added][:20]})
                prior = None
        if prior is None:
            f["baseline_state"] = "new"
            new.append(f)
            continue
        matched.add(prior)
        f["baseline_state"] = "unchanged"
        unchanged.append(f)
        previous = records.get(prior)
        if previous and member:
            # Compare with this route or occurrence, not with the worst one of the same entry.
            previous = {**previous, "severity": member.get("severity") or "LOW", "evidence": f.get("evidence")}
        if f.get("reopened_reason") or (previous and previous.get("status") == "acknowledged" and f.get("status") != "acknowledged"):
            f["baseline_state"] = "reopened"
            f.setdefault("reopened_reason", "previous acknowledgement is no longer active")
            events.append({"fingerprint": fp, "event": "reopened", "reason": f["reopened_reason"]})
        elif previous and (SEV_RANK.get(f.get("severity"), 0) > SEV_RANK.get(previous.get("severity"), 0)
                           or (f.get("kev") is True and previous.get("kev") is not True)):
            f["baseline_state"] = "changed"
        if previous:
            f["fingerprint_aliases"] = sorted(set(f["fingerprint_aliases"] + previous.get("fingerprint_aliases", [])))
            for field, kind in (("evidence", "evidence-changed"), ("severity", "severity-changed"),
                                ("kev", "kev-changed"), ("epss", "intelligence-changed"),
                                ("intelligence", "intelligence-changed"),
                                ("intel", "intelligence-changed"),
                                ("intel_status", "intelligence-changed")):
                if previous.get(field) != f.get(field):
                    events.append({"fingerprint": fp, "event": kind, "field": field,
                                   "previous": previous.get(field), "current": f.get(field)})
    # Acknowledged findings remain observed even though they are excluded from the active gate.
    for f in ledger.get("acknowledged", []) or []:
        for key in [f["fingerprint"]] + f.get("fingerprint_aliases", []):
            if key in baseline_fps:
                matched.add(key)
            elif key in alias_map:
                matched.add(alias_map[key])
    missing = sorted(set(baseline_fps) - matched)
    not_evaluated = []
    if scope is not None:
        from .gate import scope_state
        not_evaluated = [fp for fp in missing
                         if not scope or scope_state(records.get(fp) or {}, scope, None) != "in-scope"]
        missing = sorted(set(missing) - set(not_evaluated))
    base_digest = getattr(baseline_fps, "ruleset_digest", None)
    cur_digest = current_ruleset_digest or (
        (ledger.get("coverage") or {}).get("detector_revision")
        if isinstance(ledger.get("coverage"), dict) else None
    )
    base_ver = getattr(baseline_fps, "tool_version", None)
    cur_ver = current_tool_version or ledger.get("tool_version")
    ruleset_changed = bool(
        (base_digest and cur_digest and base_digest != cur_digest)
        or (base_ver and cur_ver and base_ver != cur_ver)
    )
    added_rule_rows = []
    if ruleset_changed:
        known_classes = getattr(baseline_fps, "known_attack_classes", set()) or set()
        known_rules = getattr(baseline_fps, "known_rule_ids", set()) or set()
        for f in new:
            by_class = bool(known_classes and f.get("attack_class") and f.get("attack_class") not in known_classes)
            by_rule = bool(known_rules and f.get("profile_id") and f.get("rule_id") and f.get("rule_id") not in known_rules)
            if by_class or by_rule:
                f["from_added_rule"] = True
                added_rule_rows.append({
                    "fingerprint": f.get("fingerprint", ""),
                    "attack_class": f.get("attack_class", ""),
                    "rule_id": f.get("rule_id", ""),
                    "location": f.get("location", ""),
                    "severity": f.get("severity", ""),
                })
    ruleset_mismatch = ({
        "baseline_version": base_ver,
        "current_version": cur_ver,
        "baseline_digest": base_digest,
        "current_digest": cur_digest,
    } if ruleset_changed else None)
    return {"new": new, "unchanged": unchanged, "new_count": len(new),
            "unchanged_count": len(unchanged), "events": events,
            "reopened_count": sum(f.get("baseline_state") == "reopened" for f in unchanged),
            "changed_count": sum(f.get("baseline_state") == "changed" for f in unchanged),
            "unresolved_migrations": unresolved, "baseline_errors": getattr(baseline_fps, "errors", []),
            "ruleset_changed": ruleset_changed,
            "ruleset_mismatch": ruleset_mismatch,
            "added_rule_findings": added_rule_rows,
            "added_rule_findings_count": len(added_rule_rows),
            "no_longer_observed": [{"fingerprint": fp, "state": "no-longer-observed",
                                     "previous": records.get(fp)} for fp in missing],
            "no_longer_observed_count": len(missing), "fixed_count": 0,
            "not_evaluated": [{"fingerprint": fp, "state": "not-evaluated", "previous": records.get(fp)}
                              for fp in not_evaluated],
            "not_evaluated_count": len(not_evaluated),
            "fixed_count_deprecated": "absence never verifies a fix; use build-bound repair evidence"}


def gate_count(ledger: dict, threshold: str, new_only: bool = False) -> int:
    floor = SEV_RANK.get(threshold.upper(), 99)
    return sum(1 for f in ledger.get("findings", []) or []
               if (not new_only or f.get("baseline_state") in ("new", "reopened", "changed"))
               and SEV_RANK.get(f.get("severity", "LOW"), 0) >= floor)
