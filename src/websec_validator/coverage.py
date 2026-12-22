"""Execution evidence and explicit scope limits, independent of finding counts."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path


from .provenance import detector_revision as _detector_revision


def detector_revision(root: Path | None = None) -> str:
    """Hash shipped implementation and rule/template data relative to this module."""
    return _detector_revision(Path(__file__).parent if root is None else root)


def include_reads(cov: dict, ctx, *, input_prefix: str = "", execution: bool = True) -> None:
    """Merge auxiliary reads; optional enrichment losses are scope gaps, not source losses."""
    cov.setdefault("inputs", {}).update({input_prefix + key: value for key, value in ctx.input_hashes.items()})
    cov["analyzed_input_digest"] = _digest(cov["inputs"])
    files = cov.setdefault("files", {})
    files["read"] = len(cov["inputs"])
    files.setdefault("auxiliary_read_policies", {})[input_prefix] = source_read_policy(ctx)
    files.setdefault("auxiliary_source_bytes", {})[input_prefix] = ctx.cached_source_bytes
    for key in ("unreadable", "oversized", "byte_budget_exceeded"):
        paths = {input_prefix + path for path in getattr(ctx, key)}
        # The source-loss lists are independently checked by repair/proof consumers.
        # Optional enrichment must not contaminate that required-execution evidence.
        if execution:
            files[key] = sorted(set(files.get(key, [])) | paths)
        if getattr(ctx, key):
            add_gap({"coverage": cov}, key,
                    "auxiliary input could not be read completely: " + ", ".join(sorted(paths)),
                    execution=execution)


def source_read_policy(ctx) -> dict:
    from .extractors.base import MAX_BYTES, MAX_DATA_FILE_BYTES, LIMIT_ENV
    return {"max_file_bytes": MAX_BYTES, "max_cached_raw_bytes_per_context": ctx.source_bytes_limit,
            "accounting": "successful cache entries; aliases share payload, separate read caps count separately",
            # #245: the active limits, so a PARTIAL run says which one to raise and how.
            "data_inputs": {"max_file_bytes": MAX_DATA_FILE_BYTES,
                            "max_bytes": getattr(ctx, "data_bytes_limit", None),
                            "max_sql_files": getattr(ctx, "max_sql_files", None),
                            "scope": "dependency lockfiles and .sql files; separate from the source cache"},
            "overrides": {"--max-source-bytes": LIMIT_ENV["max_source_bytes"],
                          "--max-data-bytes": LIMIT_ENV["max_data_bytes"],
                          "--max-sql-files": LIMIT_ENV["max_sql_files"]}}


def _digest(inputs: dict) -> str:
    return "sha256:" + hashlib.sha256(json.dumps(inputs, sort_keys=True).encode()).hexdigest()


def budget_advice(ctx) -> list[dict]:
    """The flag and value that let every file seen so far fit, for each exhausted read budget.

    Ten percent of headroom, in steps of 64 MiB, because later extractors may read a little more.
    """
    rows = []
    shortfall = getattr(ctx, "budget_shortfall", None) or {}
    for kind, flag, used in (("source", "--max-source-bytes", ctx.cached_source_bytes),
                             ("data", "--max-data-bytes", getattr(ctx, "data_bytes_read", 0))):
        if shortfall.get(kind):
            step = 64 * 1024 * 1024
            needed = -(-(used + shortfall[kind]) * 11 // (10 * step)) * 64
            rows.append({"flag": flag, "value": f"{needed}M", "unread_bytes": shortfall[kind]})
    return rows


def warnings(facts: dict) -> list[str]:
    """What the operator must see before the results: input this run did not read, and the fix."""
    files = (facts.get("coverage") or {}).get("files") or {}
    rows = []
    unread = files.get("byte_budget_exceeded") or []
    if unread:
        advice = " ".join(f"{row['flag']} {row['value']}" for row in files.get("budget_advice") or [])
        rows.append(f"PARTIAL SCAN: {len(unread)} file(s) were not read because the read budget was exhausted. "
                    "Findings in them are missing, and checks that need them are undecided."
                    + (f" Run again with {advice}" if advice else ""))
    oversized = files.get("oversized") or []
    if oversized:
        shown = ", ".join(oversized[:3]) + (f" (+{len(oversized) - 3} more)" if len(oversized) > 3 else "")
        rows.append(f"PARTIAL SCAN: {len(oversized)} file(s) are over the size limit for one file and were not read: {shown}. "
                    "If a file is generated or is not your source, use --exclude with its path")
    if facts.get("files_truncated"):
        rows.append(f"PARTIAL SCAN: the tree has more files than one scan reads (cap {facts.get('file_cap', '?')} "
                    "code files). Use --exclude, or scan each part of the repository as its own target.")
    return rows


def from_context(ctx, outcomes: dict) -> dict:
    """Snapshot after extractors finish so lazy reads and failures are represented."""
    gaps = []
    for key, outcome in outcomes.items():
        if outcome["outcome"] != "completed":
            cause = outcome.get("cause")
            gaps.append({"kind": "extractor", "detail": f"{key}: {cause}" if cause else key, "execution": True})
    for key, rows in (("unreadable", ctx.unreadable), ("oversized", ctx.oversized),
                      ("byte_budget_exceeded", ctx.byte_budget_exceeded),
                      ("glob_limit", ctx.glob_truncated)):
        if rows:
            detail = f"{len(rows)} affected file(s) or queries"
            if key == "byte_budget_exceeded":
                advice = " ".join(f"{row['flag']} {row['value']}" for row in budget_advice(ctx))
                detail = f"{len(rows)} file(s) not read; run again with {advice}" if advice else detail
            gaps.append({"kind": key, "detail": detail, "execution": True})
    if ctx.truncated:
        gaps.append({"kind": "file_limit", "detail": "file inventory or code selection capped", "execution": True})
    if ctx.unsupported_files:
        gaps.append({"kind": "unsupported_source", "detail": f"{len(ctx.unsupported_files)} source files", "execution": False})
    # Name the languages, not just the count: "3 source files" does not tell an operator that their
    # Elixir service was never looked at. Scope limitation, never an execution failure — nothing
    # failed to run; there was nothing here to run.
    from .extractors.base import unanalyzed_languages
    unanalyzed = unanalyzed_languages(ctx.unsupported_files, getattr(ctx, "unsupported_dialects", {}))
    if unanalyzed:
        named = ", ".join(f"{lang} ({n} file(s))" for lang, n in unanalyzed.items())
        gaps.append({"kind": "language_without_analyzer",
                     "detail": f"no analyzer for {named}; these files were never read or matched, "
                               "so their absence from the findings is not a clean result",
                     "execution": False})
    if ctx.excludes:
        gaps.append({"kind": "excluded_scope", "detail": "operator exclusions applied", "execution": False})
    if ctx.skip_counts:
        gaps.append({"kind": "walker_policy", "detail": "private, generated or disallowed files excluded from traversal", "execution": False})
    # A pruned build/vendor/output directory that holds source is a hole in what was analyzed. The
    # walker_policy line above says THAT something was skipped; this says WHAT, so a project whose
    # own code lives in `build/` or `out/` is never told "complete" in silence.
    skipped_code = list(getattr(ctx, "skipped_code_dirs", []) or [])
    if skipped_code:
        shown = ", ".join(f"{row['path']} ({row['code_files']}{'+' if row.get('count_truncated') else ''})"
                          for row in skipped_code[:10])
        more = ctx.skipped_code_dir_count - min(len(skipped_code), 10)
        gaps.append({"kind": "skipped_directory_code",
                     "detail": f"{ctx.skipped_code_files} file(s) with an analyzable suffix under "
                               f"{ctx.skipped_code_dir_count} skipped build/dependency/output "
                               f"director(ies) were never read: {shown}"
                               + (f" (+{more} more)" if more > 0 else "")
                               + (" (count budget exhausted; further directories not counted)"
                                  if getattr(ctx, "skipped_code_probe_exhausted", False) else "")
                               + ". If one holds your own source, scan it as its own target",
                     "execution": False})
    # `--only` entries that selected nothing. FACTS `analysis_scope.missed` already lists them, but
    # coverage is what consumers gate and render on; a requested path never analyzed must show
    # there too. A scope LIMIT, not an execution failure: nothing failed to run.
    missed = list(getattr(ctx, "scope_missed", []) or [])
    if missed:
        shown = ", ".join(missed[:10]) + (f" (+{len(missed) - 10} more)" if len(missed) > 10 else "")
        gaps.append({"kind": "scope_missed",
                     "detail": f"{len(missed)} requested --only path(s) selected no analyzable file and "
                               f"were never analyzed: {shown}. Their absence from the findings is "
                               "NOT a clean result",
                     "execution": False})
    result = {
        "profile": "heuristic-static-recon", "execution_complete": not any(g["execution"] for g in gaps),
        "protection_complete": False,
        "limitation": "Completed execution does not prove absence of vulnerabilities or full framework coverage.",
        "detector_revision": detector_revision(), "analyzed_input_digest": _digest(ctx.input_hashes),
        "inputs": dict(sorted(ctx.input_hashes.items())),
        "extractors": outcomes, "scanners": {}, "gaps": gaps,
        "files": {"seen": ctx.files_seen, "scanned": len(ctx.code_files), "read": len(ctx.input_hashes),
                  "types": dict(ctx.file_types), "unreadable": list(ctx.unreadable),
                  "oversized": list(ctx.oversized), "unsupported": list(ctx.unsupported_files),
                  "byte_budget_exceeded": list(ctx.byte_budget_exceeded),
                  "budget_advice": budget_advice(ctx),
                  # #249: integration/low-code files read by a named profile, not by the code extractors.
                  "dialects": {name: len(paths) for name, paths in sorted((getattr(ctx, "dialect_files", {}) or {}).items())},
                  "source_bytes": ctx.cached_source_bytes, "data_bytes": getattr(ctx, "data_bytes_read", 0),
                  "read_policy": source_read_policy(ctx),
                  "truncated": bool(ctx.truncated), "inventory_truncated": ctx.walk_truncated,
                  "glob_truncated": list(ctx.glob_truncated), "excludes": list(ctx.excludes),
                  "include_fixtures": ctx.include_fixtures,
                  "unanalyzed_languages": unanalyzed,
                  # The headline distinction: source was present, none of it could be analyzed.
                  # Machine-readable so a consumer never has to parse the rendered banner.
                  "no_analyzable_source": bool(ctx.files_seen and not len(ctx.code_files)
                                               and (unanalyzed or ctx.unsupported_files)),
                  "skipped_counts": dict(ctx.skip_counts), "skipped_samples": list(ctx.skipped_files),
                  "skipped_code_files": getattr(ctx, "skipped_code_files", 0),
                  "skipped_code_dirs": list(getattr(ctx, "skipped_code_dirs", []) or [])},
    }
    if getattr(ctx, "scope", None) is not None:
        result["files"]["analysis_scope"] = {"requested": len(ctx.scope_requested),
                                             "matched": len(ctx.scope_matched),
                                             "missed": list(ctx.scope_missed)}
    scope_fields = {"profile": result["profile"], "excludes": ctx.excludes,
                    "read_policy": result["files"]["read_policy"],
                    "include_fixtures": ctx.include_fixtures,
                    "extractors": sorted(outcomes),
                    "unsupported_types": sorted({Path(p).suffix for p in ctx.unsupported_files})}
    if "analysis_scope" in result["files"]:
        scope_fields["analysis_scope"] = result["files"]["analysis_scope"]
    result["scope_digest"] = _digest(scope_fields)
    return result


def add_gap(facts: dict, kind: str, detail: str, *, execution: bool = True) -> None:
    cov = facts.setdefault("coverage", {"execution_complete": True, "gaps": [], "scanners": {}})
    gap = {"kind": kind, "detail": detail, "execution": execution}
    if gap not in cov["gaps"]:
        cov["gaps"].append(gap)
    if execution:
        cov["execution_complete"] = False


def add_profiles(facts: dict) -> None:
    analysis = (facts.get("stack") or {}).get("profiles") or {}
    cov = facts["coverage"]
    cov["profiles"] = analysis.get("profiles", [])
    cov["service_inventory"] = analysis.get("service_inventory", [])
    cov["profile_limitations"] = analysis.get("limitations", [])
    cov["profile_errors"] = analysis.get("errors", [])
    for error in cov["profile_errors"]:
        add_gap(facts, "profile_error", f"{error.get('file', '?')}: {error.get('check', '?')}: {error.get('error', 'analysis failed')}")
    unverified = sum(check.get("status") != "completed" for profile in cov["profiles"]
                     for check in profile.get("checks", []))
    if unverified:
        add_gap(facts, "profile_scope", f"{unverified} named checks require manual review or lack applicable input",
                execution=False)
    thin = thin_languages(cov)
    if thin:
        named = ", ".join(sorted(thin))
        add_gap(facts, "thin_language_coverage",
                f"{named}: files were read, but websec has no injection, secret or authorization "
                "rules for these languages — only the named configuration checks in `profiles`. "
                "Absence of findings is not evidence of absence for them",
                execution=False)


# A language is "thin" when its files were read but no profile gives it a sink check — i.e. the
# deep classes (injection, command execution, secrets, authz) have no rule. Derived from the
# published capability catalog so adding a real ruleset removes the warning automatically, and a
# future language cannot be quietly added to CODE_EXT without either rules or this disclosure.
def thin_languages(cov: dict) -> set:
    from .extractors.profiles import capabilities
    catalog = capabilities()["profiles"]
    with_sinks = {lang for spec in catalog for lang in spec["languages"]
                  if any(check["kind"] == "sink" for check in spec["checks"])}
    # Languages whose deep analysis lives in the main extractors rather than a named profile.
    FIRST_CLASS = {"python", "node", "typescript"}
    seen = {lang for service in cov.get("service_inventory", []) or []
            for lang in (service.get("languages") or [])}
    return seen - with_sinks - FIRST_CLASS


def add_optional_rules(facts: dict) -> None:
    """#265: configuration-driven rules say whether they ran, so silence is never read as a pass."""
    hygiene = (facts.get("surface") or {}).get("hygiene") or {}
    audit = hygiene.get("audit_rule")
    if audit is not None:
        facts["coverage"].setdefault("optional_rules", {})["audit"] = audit


def add_source_flow(facts: dict, ignore_patterns: list | None = None) -> None:
    """#194: name the files whose bounded source-flow analysis stopped at a budget.

    A budget limit means that file was not fully analyzed, so — exactly like an oversized file —
    it stays an execution gap (the extractor gap already records that). What changes is that the
    gap names the files and the reason instead of a bare "surface", so an operator can act on it.
    """
    surface = facts.get("surface") or {}
    from ._ignore_match import _path_match, _pattern_kind
    paths = [pattern for pattern in (ignore_patterns or []) if _pattern_kind(pattern) == "path"]
    rows, hidden = [], {}
    for lane in ("sql_flow", "assigned_flow"):
        for row in (surface.get(lane) or {}).get("errors") or []:
            if isinstance(row, dict):
                rows.append(f"{row.get('file', '?')} ({lane}: {row.get('kind', '?')}"
                            + (f": {row['detail']}" if row.get("detail") else "") + ")")
                pattern = next((item for item in paths if _path_match(item, str(row.get("file") or ""))), None)
                if pattern:
                    hidden.setdefault(pattern, []).append(str(row.get("file")))
    if rows:
        more = f" (+{len(rows) - 8} more)" if len(rows) > 8 else ""
        # #227: a `.websec-ignore` path line hides FINDINGS; it does not take a file out of analysis,
        # so the file still spent the budget. Still an execution gap (the run is not complete), but
        # say which stopped files are already ignored and how to take them out of scope instead.
        note = ""
        if hidden:
            named = "; ".join(f"{len(files)} under .websec-ignore line '{pattern}'" for pattern, files in hidden.items())
            note = (f". Of these, {named}: that line hides findings but does not remove files from "
                    "analysis. If those files are generated or duplicated, pass the same pattern to "
                    "--exclude so they are not analyzed")
        add_gap(facts, "source_flow_limit",
                f"{len(rows)} file(s) not fully analyzed by source-flow: {'; '.join(rows[:8])}{more}{note}")


def add_routes(facts: dict) -> None:
    """Preserve route-parser scope uncertainty separately from execution loss."""
    for engine in ('django', 'connexion', 'trpc'):
        _add_route_analysis(facts, engine)
    # An installed-but-failing OWASP Noir used to read exactly like an absent one. Routes still come
    # from the regex fallback, so this is a visible scope limit, not lost execution: Noir is never an
    # explicitly requested check, and failing --require-complete on it would gate shipping on a tool
    # the operator did not ask for.
    # #244: routes dropped as test/example/fixture code used to be printed to the console only.
    # Coverage is what consumers gate and render on, so the count and its sources go there too. A
    # scope POLICY (re-include with --include-fixtures), not an execution failure.
    routes = facts.get("routes") or {}
    if routes.get("fixture_excluded"):
        sources = sorted({str(row.get("code_path", "")) for row in routes.get("fixture_endpoints", []) or []})
        facts["coverage"]["fixture_excluded_routes"] = routes["fixture_excluded"]
        add_gap(facts, "fixture_excluded_routes",
                f"{routes['fixture_excluded']} route(s) in test/example/fixture code were excluded from "
                f"analysis: {', '.join(sources[:5])}" + (f" (+{len(sources) - 5} more)" if len(sources) > 5 else "")
                + ". Re-include them with --include-fixtures if they are application routes",
                execution=False)
    noir = routes.get("noir") or {}
    if isinstance(noir, dict) and noir.get("state") == "failed":
        add_gap(facts, "route_engine",
                f"OWASP Noir failed: {noir.get('reason', 'unknown')} — routes came from the regex fallback",
                execution=False)


def _add_route_analysis(facts: dict, engine: str) -> None:
    analysis = (facts.get("routes") or {}).get(engine) or {}
    if not analysis:
        return
    if (not isinstance(analysis, dict)
            or any(not isinstance(analysis.get(key, []), list)
                   or any(not isinstance(row, dict) for row in analysis.get(key, []))
                   for key in ("routes", "candidates", "gaps", "errors"))):
        add_gap(facts, "route_error", "Route discovery returned malformed diagnostics")
        return
    facts["coverage"].setdefault("route_discovery", {})[engine] = {
        "routes": len(analysis.get("routes", [])), "candidates": len(analysis.get("candidates", [])),
        "gaps": analysis.get("gaps", []), "errors": analysis.get("errors", []),
        "limits": analysis.get("limits", {}), "diagnostics_truncated": analysis.get("diagnostics_truncated", 0)}
    for row in analysis.get("gaps", []):
        add_gap(facts, "route_scope", f"{row.get('file', '?')}: {row.get('kind', '?')}: {row.get('detail', '')}",
                execution=False)
    for row in analysis.get("errors", []):
        add_gap(facts, "route_error", f"{row.get('file', '?')}: {row.get('kind', '?')}: {row.get('detail', '')}")
    if analysis.get("diagnostics_truncated"):
        add_gap(facts, "route_diagnostics_truncated", f"{engine} diagnostics exceeded the reporting budget")


def add_scanners(facts: dict, detected: dict, results: list, unified: dict | None, *,
                 scan: bool, only: list[str] | None = None, verify_secrets: bool = False) -> dict:
    from . import scanners
    cov = facts.setdefault("coverage", {"execution_complete": True, "gaps": [], "scanners": {}})
    installed = {s["key"] for s in detected.get("available", [])}
    relevant = installed | {s["key"] for s in detected.get("missing", [])}
    selected = set(only or [])
    registry = {s.key: s for s in scanners.REGISTRY}
    if scan and only is None:
        selected = {key for key in installed if registry[key].argv is not None
                    and (key not in scanners._OPT_IN_SCANNERS or verify_secrets)}
    by_key = {r["key"]: r for r in results}
    parse_failed = set((unified or {}).get("parse_failed", []))
    errors = set((unified or {}).get("scanner_errors", []))
    parsed = set((unified or {}).get("parse_attempted", []))
    for key in sorted(relevant | selected | set(by_key)):
        adapter = registry.get(key)
        result = by_key.get(key)
        runnable = bool(adapter and adapter.argv is not None)
        chosen = key in selected and scan
        outcome = "not_selected" if key in installed else "unavailable"
        if chosen:
            if key not in installed:
                outcome = "unavailable"
            elif not runnable:
                outcome = "unsupported_adapter"
            elif result is None:
                outcome = "not_run"
            elif result.get("status") == "timeout":
                outcome = "timeout"
            elif key in errors or result.get("status"):
                outcome = "error"
            elif key in parse_failed:
                outcome = "parse_failed"
            elif key not in parsed:
                outcome = "missing_output"
            else:
                outcome = "completed"
            # A scanner that ran but whose individual RULES did not complete is neither "completed"
            # nor "error" — it is PARTIAL, and saying so is the whole point. `semgrep: error` told
            # the operator their scanner was broken when in fact five named high-value rules timed
            # out and everything else ran (field report #7).
            rule_details = (unified or {}).get("report_details", {}).get(key, {}) or {}
            incomplete_rules = rule_details.get("rules_incomplete") or []
            if outcome == "completed" and incomplete_rules:
                outcome = "partial"
            if outcome != "completed":
                add_gap(facts, "scanner", f"{key}: {outcome}")
            if incomplete_rules:
                kinds = ", ".join(rule_details.get("rules_incomplete_kinds") or ["did not complete"])
                shown = ", ".join(incomplete_rules[:8])
                more = f" (+{len(incomplete_rules) - 8} more)" if len(incomplete_rules) > 8 else ""
                # Its own gap KIND: a consumer filtering on "scanner" gaps is asking "did a tool
                # fail", which is a different question from "did a rule fail".
                add_gap(facts, "scanner_rules",
                        f"{key}: {len(incomplete_rules)} rule(s) did not complete ({kinds}) — "
                        f"{shown}{more}. The scanner ran; these specific rules produced no result, "
                        f"so their finding classes are UNMEASURED, not clean.")
            # #193/#196: a per-file parse limitation (Semgrep PartialParsing on valid bash, a
            # Checkov framework that could not parse one in-scope file) is visible scope loss for
            # that file, NOT a failed scanner — the run is complete and every other file was
            # analyzed. A real scanner failure is still an `error` outcome above.
            limited = rule_details.get("file_limitations") or []
            if chosen and outcome in {"completed", "partial"} and limited:
                paths = [row.get("path", "?") for row in limited]
                more = f" (+{len(paths) - 8} more)" if len(paths) > 8 else ""
                add_gap(facts, "scanner_file_limits",
                        f"{key}: {len(paths)} file(s) not fully analyzed — {', '.join(paths[:8])}{more}",
                        execution=False)
        cov["scanners"][key] = {"installed": key in installed, "runnable": runnable,
                                 "selected": chosen, "ran": result is not None, "outcome": outcome,
                                 "reported_version": (unified or {}).get("report_versions", {}).get(key),
                                 "version_verified": bool((unified or {}).get("report_versions", {}).get(key))}
        details = (unified or {}).get("report_details", {}).get(key, {})
        cov["scanners"][key]["report_details"] = details
        if details.get("rules_incomplete"):
            cov["scanners"][key]["rules_incomplete"] = details["rules_incomplete"]
        if details.get("file_limitations"):
            cov["scanners"][key]["file_limitations"] = details["file_limitations"]
        for policy in ("configuration_policy", "suppression_policy"):
            if result and policy in result:
                cov["scanners"][key][policy] = result[policy]
        if result and result.get("stderr_tail") and outcome not in ("completed", "partial"):
            errors_list = list(details.get("errors") or [])
            cov["scanners"][key]["report_details"] = dict(details, errors=errors_list + [result["stderr_tail"]])
        if chosen and result and result.get("no_applicable_input"):
            cov["scanners"][key]["no_applicable_input"] = True
            add_gap(facts, "scanner_scope", f"{key}: no package sources found; nothing applicable to scan",
                    execution=False)
        resolution = (result or {}).get("dependency_resolution") if chosen else None
        if resolution:
            cov["scanners"][key]["dependency_resolution"] = resolution
            names = ", ".join(resolution.get("unresolved") or []) or "unnamed packages"
            if resolution.get("mode") == "failed":
                pass  # the scanner outcome is already an error gap
            else:
                add_gap(facts, "dependency_resolution",
                        f"{key}: transitive dependencies not resolved for {len(resolution.get('manifests') or []) or 1} "
                        f"manifest(s) ({names} not found in the public registry); "
                        + ("direct dependencies checked" if resolution.get("mode") == "direct-only"
                           else "packages that did resolve were checked"),
                        execution=False)
        if chosen and details.get("skipped_checks"):
            add_gap(facts, "scanner_scope", f"{key}: {details['skipped_checks']} checks suppressed by native scanner policy",
                    execution=False)
    # #249: built-in analysis has no rules for these languages, but a whole-tree scanner may still
    # have read the files. Say which layer covered what, so the gap never claims "never seen".
    ran = sorted(key for key, row in cov["scanners"].items() if row.get("outcome") in ("completed", "partial")
                 and key in ("semgrep", "gitleaks", "gitleaks-dir", "trivy", "checkov", "trufflehog"))
    for gap in cov.get("gaps", []):
        if gap.get("kind") == "language_without_analyzer" and ran and "scanners that ran" not in gap["detail"]:
            gap["detail"] += (f". Built-in analysis: none; scanners that ran over the whole tree ({', '.join(ran)}) "
                              "read these files with their own rules")
    files = cov.get("files") or {}
    scope_fields = {"profile": cov.get("profile"),
                    "excludes": files.get("excludes", []),
                    "read_policy": files.get("read_policy"),
                    "include_fixtures": files.get("include_fixtures", False),
                    "extractors": sorted(cov.get("extractors", {})),
                    "unsupported_types": sorted({Path(p).suffix for p in files.get("unsupported", [])}),
                    "scanners": sorted(selected)}
    if "analysis_scope" in files:
        scope_fields["analysis_scope"] = files["analysis_scope"]
    cov["scope_digest"] = _digest(scope_fields)
    return cov


def import_scope(imports: list[dict]) -> list[dict]:
    """Requested import policy and tool configuration, independent of changing result content."""
    scopes = [{"format": "sarif-2.1.0", "policy": report.get("scope", {}),
               "tools": report.get("tool_scope", [])} for report in imports]
    unique = {json.dumps(scope, sort_keys=True): scope for scope in scopes}
    return [unique[key] for key in sorted(unique)]


def add_imports(facts: dict, reports: list[dict]) -> dict:
    """Record explicitly requested artifact imports separately from executed scanners."""
    cov = facts.setdefault("coverage", {"execution_complete": True, "gaps": [], "scanners": {}})
    cov["imports"] = reports
    cov["import_scope"] = import_scope(reports)
    for report in reports:
        for gap in report.get("gaps", []):
            add_gap(facts, gap.get("kind", "sarif_input"), gap.get("detail", "import incomplete"),
                    execution=gap.get("execution") is not False)
        if (report.get("import_complete") is not True or report.get("execution_complete") is not True
                or report.get("analysis_outcome") != "completed"):
            add_gap(facts, "sarif_import", "Requested SARIF import or producer analysis did not complete: " + report.get("path", ""))
    if reports:
        add_gap(facts, "sarif_freshness", "Imported SARIF source freshness is unverified; producer success does not bind results to these analyzed inputs.", execution=False)
    cov["scope_digest"] = _digest({"analysis_scope": cov.get("scope_digest"), "imports": cov["import_scope"]})
    return cov


def render_md(facts: dict) -> str:
    cov = facts.get("coverage") or {}
    if not cov:
        return "\n> Coverage evidence unavailable for this legacy artifact.\n"
    counts = cov.get("files", {})
    # "REQUESTED CHECKS COMPLETED" over an unanalysable tree is the dangerous reading: nothing
    # failed, so execution IS complete — but the operator hears "clean". Lead with the limit.
    scope = counts.get("analysis_scope") or {}
    scope_empty = bool(scope.get("requested")) and not scope.get("matched")
    nothing_selected = "analysis_scope" in counts and not scope.get("requested")
    if nothing_selected:
        status = "NOTHING SELECTED — no changed file to analyze"
    elif counts.get("no_analyzable_source"):
        status = "NO ANALYZABLE SOURCE"
    elif scope_empty:
        # `--only` selected nothing: every extractor "completed" over zero files. Reading that as
        # REQUESTED CHECKS COMPLETED is the same dangerous reading as an unanalysable tree.
        status = "REQUESTED SCOPE NOT ANALYZED"
    elif cov.get("execution_complete"):
        status = "REQUESTED CHECKS COMPLETED"
    else:
        status = "PARTIAL SCAN — REQUESTED CHECKS INCOMPLETE"
    dialects = counts.get("dialects") or {}
    profile_files = (f"; {sum(dialects.values())} profile file(s) ({', '.join(sorted(dialects))})" if dialects else "")
    lines = [f"\n> **{status}** — {counts.get('read', 0)} files read; {counts.get('scanned', 0)} code files selected{profile_files}.",
             "> Completion describes execution, not complete protection. See `coverage.json` for scope and limits."]
    if counts.get("no_analyzable_source"):
        langs = counts.get("unanalyzed_languages") or {}
        named = ", ".join(f"{lang} ({n})" for lang, n in langs.items()) or "the detected file types"
        lines.append(f"> **This scan analyzed nothing.** Source files are present but websec has no analyzer for "
                     f"{named}. An empty findings list here means NOT CHECKED, not secure.")
    elif scope_empty:
        lines.append(f"> **This scan analyzed nothing.** None of the {scope['requested']} `--only` path(s) "
                     "selected an analyzable file (see the `scope_missed` gap). An empty findings list "
                     "here means NOT CHECKED, not secure.")
    elif counts.get("unanalyzed_languages"):
        langs = counts["unanalyzed_languages"]
        named = ", ".join(f"{lang} ({n})" for lang, n in langs.items())
        lines.append(f"> Partially outside coverage: no analyzer for {named}. Those files were never read.")
    if cov.get("imports"):
        lines.append(f"> SARIF imports: {len(cov['imports'])}; producer analysis and import outcomes recorded separately from scanners. Source freshness unverified; repair completion unsupported.")
    if counts.get("byte_budget_exceeded"):
        advice = " ".join(f"{row['flag']} {row['value']}" for row in counts.get("budget_advice") or [])
        lines.append("> Source cache budget exhausted. " + (f"Run again with `{advice}`. " if advice else "")
                     + "Narrow the target or use explicit exclusions and review each "
                     "resulting scope, or raise the budget with --max-source-bytes (--max-data-bytes for lockfiles "
                     "and .sql files); unread inputs are not analyzed.")
    if counts.get("glob_truncated"):
        lines.append("> A file-pattern limit was reached (coverage files.glob_truncated). For `**/*.sql`, raise it with --max-sql-files.")
    profiles = cov.get("profiles", [])
    if profiles:
        checked = sum(check.get("status") == "completed" for profile in profiles for check in profile.get("checks", []))
        lines.append(f"> Profiles: {len(profiles)} across {len(cov.get('service_inventory', []))} service boundaries; "
                     f"{checked} named checks completed. Profile limits remain explicit in coverage.")
    for gap in cov.get("gaps", []):
        from .fixprompt import _data
        lines.append(f"> - {_data(gap['kind'])}: {_data(gap['detail'])}")
    return "\n".join(lines) + "\n"


def add_dynamic(facts: dict, dynamic: dict) -> None:
    cov = facts.setdefault("coverage", {"execution_complete": False, "gaps": [], "scanners": {}})
    outcomes = {}
    for key in ("cross_tenant_bola", "unauth_reachability", "write_auth_enforcement", "forged_token_bypass"):
        row = dynamic.get(key)
        if not isinstance(row, dict):
            continue
        incomplete = bool(row.get("error") or row.get("inconclusive") or row.get("endpoints_over_cap")
                          or row.get("fail_open_suspected") or row.get("target_unreachable")
                          or row.get("state") in {"not-tested", "inconclusive"})
        outcomes[key] = {"outcome": "inconclusive" if incomplete else "completed"}
        if incomplete:
            add_gap(facts, "dynamic", f"{key}: requested checks inconclusive or not tested")
    cov["dynamic"] = outcomes


def execution_errors(cov: dict) -> list[str]:
    """Cross-check a completion claim against its detailed execution evidence.

    Scope exclusions, unsupported languages and unselected tools are limitations, not failed
    execution. This validates internal consistency; it does not authenticate an operator's report.
    """
    if not isinstance(cov, dict):
        return ['coverage must be an object']
    errors = []
    if cov.get('execution_complete') is not True:
        errors.append('execution_complete is not true')
    gaps = cov.get('gaps', [])
    if not isinstance(gaps, list):
        errors.append('coverage gaps must be a list')
    else:
        for row in gaps:
            if not isinstance(row, dict) or type(row.get('execution')) is not bool:
                errors.append('coverage gap has no valid execution classification')
            elif row['execution']:
                errors.append('execution gap: ' + str(row.get('kind', 'unknown')))
    files = cov.get('files', {})
    if not isinstance(files, dict):
        errors.append('coverage files must be an object')
    else:
        for key in ('unreadable', 'oversized', 'glob_truncated', 'byte_budget_exceeded'):
            value = files.get(key, [])
            if not isinstance(value, list) or value:
                errors.append('source read loss or invalid evidence: ' + key)
        for key in ('truncated', 'inventory_truncated'):
            value = files.get(key, False)
            if value is not False:
                errors.append('source selection loss or invalid evidence: ' + key)
        policies = files.get('auxiliary_read_policies', {})
        consumed = files.get('auxiliary_source_bytes', {})
        if not isinstance(policies, dict) or not isinstance(consumed, dict):
            errors.append('auxiliary source byte accounting must be objects')
            policies, consumed = {}, {}
        checks = [(files.get('read_policy', {}), files.get('source_bytes'))]
        checks.extend((policies.get(key, {}), consumed.get(key)) for key in policies.keys() | consumed.keys())
        for policy, count in checks:
            if not isinstance(policy, dict):
                errors.append('source read policy must be an object')
                continue
            if count is not None and (type(count) is not int or count < 0):
                errors.append('invalid source byte accounting')
            for field in ('max_file_bytes', 'max_cached_raw_bytes_per_context'):
                if field in policy and (type(policy[field]) is not int or policy[field] < 0):
                    errors.append('invalid source read byte limit')
            limit = policy.get('max_cached_raw_bytes_per_context')
            if type(count) is int and type(limit) is int and count > limit:
                errors.append('source byte accounting exceeds the declared context budget')
    for group in ('extractors', 'dynamic'):
        outcomes = cov.get(group, {})
        if not isinstance(outcomes, dict):
            errors.append(group + ' outcomes must be an object')
            continue
        for key, row in outcomes.items():
            if not isinstance(row, dict) or row.get('outcome') != 'completed':
                errors.append(group + ' check incomplete: ' + str(key))
            if isinstance(row, dict) and (
                    ('error' in row and row['error'] is not None and row['error'] != '')
                    or ('errors' in row and (not isinstance(row['errors'], list) or row['errors']))):
                errors.append(group + ' reported errors or invalid diagnostics: ' + str(key))
    scanners = cov.get('scanners', {})
    if not isinstance(scanners, dict):
        errors.append('scanner outcomes must be an object')
    else:
        for key, row in scanners.items():
            if not isinstance(row, dict) or type(row.get('selected')) is not bool:
                errors.append('scanner selection evidence invalid: ' + str(key))
            elif row['selected'] and (row.get('ran') is not True or row.get('outcome') != 'completed'
                                       or row.get('installed') is not True or row.get('runnable') is not True):
                errors.append('selected scanner incomplete: ' + str(key))
            if isinstance(row, dict) and row.get('selected') is True and 'report_details' in row:
                details = row['report_details']
                if (not isinstance(details, dict)
                        or not isinstance(details.get('errors', []), list)
                        or details.get('errors')):
                    errors.append('selected scanner reported errors or invalid diagnostics: ' + str(key))
    imports = cov.get('imports', [])
    if not isinstance(imports, list):
        errors.append('imports must be a list')
    else:
        for report in imports:
            if (not isinstance(report, dict) or report.get('import_complete') is not True
                    or report.get('execution_complete') is not True or report.get('analysis_outcome') != 'completed'):
                errors.append('requested report import or producer analysis incomplete')
                continue
            gaps = report.get('gaps', [])
            if (not isinstance(gaps, list) or any(not isinstance(gap, dict)
                    or type(gap.get('execution')) is not bool or gap['execution'] for gap in gaps)):
                errors.append('import has execution gaps or invalid diagnostics')
    profile_errors = cov.get('profile_errors', [])
    if not isinstance(profile_errors, list) or profile_errors:
        errors.append('profile analysis failed or has invalid error evidence')
    route_discovery = cov.get('route_discovery', {})
    if not isinstance(route_discovery, dict):
        errors.append('route discovery outcomes must be an object')
    else:
        for engine, row in route_discovery.items():
            if not isinstance(row, dict):
                errors.append('invalid route discovery outcome: ' + str(engine))
                continue
            diagnostics = row.get('errors', [])
            if not isinstance(diagnostics, list) or diagnostics:
                errors.append('route analysis failed or has invalid error evidence: ' + str(engine))
            truncated = row.get('diagnostics_truncated', 0)
            if type(truncated) is not int or truncated != 0:
                errors.append('route analysis diagnostics truncated or invalid: ' + str(engine))
            scope = row.get('gaps', [])
            if not isinstance(scope, list) or any(not isinstance(gap, dict)
                    or ('execution' in gap and gap['execution'] is not False) for gap in scope):
                errors.append('route scope diagnostics must be objects: ' + str(engine))
            for key in ('routes', 'candidates'):
                if key in row and (type(row[key]) is not int or row[key] < 0):
                    errors.append('route analysis count invalid: ' + str(engine))
            limits = row.get('limits', {})
            if not isinstance(limits, dict) or any(type(value) is not int or value < 0 for value in limits.values()):
                errors.append('route analysis limits invalid: ' + str(engine))
    profiles = cov.get('profiles', [])
    if not isinstance(profiles, list):
        errors.append('profile checks must be a list')
    else:
        for profile in profiles:
            if not isinstance(profile, dict) or not isinstance(profile.get('checks', []), list):
                errors.append('invalid profile check evidence')
                continue
            for check in profile.get('checks', []):
                if (not isinstance(check, dict) or not isinstance(check.get('status'), str)
                        or check['status'] not in {'completed', 'manual', 'unknown', 'not-applicable', 'not_applicable'}):
                    errors.append('profile check failed or malformed')
    return list(dict.fromkeys(errors))
