"""websec — CLI entry point.

Commands:
  websec run <repo> [--scan] [--out DIR]   full pipeline → FACTS.json + AGENT-BRIEFING.md + probes/
  websec recon <repo> [--out DIR]          recon only → FACTS.json
  websec init [<repo>]                     scaffold a .websec-ignore scoped to this repo
  websec doctor [<repo>]                    show which scanners are present / missing

Code-in, artifacts-out. No LLM, no server, no running app. Point your AI coding
agent at the generated AGENT-BRIEFING.md.
"""

from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import os
import stat
import tempfile
import uuid
import sys
from pathlib import Path

from . import (__version__, privacy, baseline, briefing, calibration, clusters, constitution, diffscope, dynamic,
               feedback, findings, coverage, formats, fpfilter, inventory, probes, proof, recon, report,
               scanners, scoping)

# --- process exit contract (field report #1) --------------------------------------------------
# A CI caller has to be able to tell "this repo has a vulnerability" from "my toolchain is broken",
# because the two demand opposite responses: one blocks the merge, the other pages whoever owns the
# runner image. Exit 2 used to mean BOTH — plus argument errors and an MCP bind failure — and, worse,
# the incomplete check SHORT-CIRCUITED the gate, so a run with a real CRITICAL *and* a dead scanner
# exited 2 and the finding never reached the exit code at all.
#
#   0  clean — the gate ran and nothing met the threshold (or no gate was requested)
#   1  FINDINGS at or above --fail-on. A security fact about the code.
#   2  usage / configuration error, or `doctor` found an incompatible scanner. Nothing was scanned.
#   3  requested checks did NOT complete (--require-complete / --fail-on with an execution gap).
#      An operational fact about the toolchain; the gate result is not a pass.
#
# When a run is BOTH incomplete and gate-failing it exits 1, and prints both lines: the finding is
# definite and actionable, while "incomplete" only tells you the picture may be worse still. The
# ledger's `gate.failure_kind` records the combination precisely for machine consumers, so nothing
# is lost by the collapse.
EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2
EXIT_INCOMPLETE = 3


class _UsageExit(SystemExit):
    """Exit EXIT_USAGE; `str()` keeps the message for in-process callers.

    `sys.exit("error: ...")` exits 1, which is EXIT_FINDINGS: a mistyped path or a missing config
    read to CI exactly like a vulnerability. Every argument/configuration error goes through
    `_usage_exit` instead, so 2 means "nothing was scanned", as the contract above says."""

    def __init__(self, message: str):
        super().__init__(EXIT_USAGE)
        self.message = message

    def __str__(self) -> str:
        return self.message


def _usage_exit(message: str):
    print(message, file=sys.stderr)
    raise _UsageExit(message)


def _json_input(path: Path, label: str):
    """Parse an operator-supplied JSON file; malformed input is a usage error (exit 2), not a traceback."""
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        _usage_exit(f"error: {label} is not readable JSON: {path} ({exc.__class__.__name__})")

_FEEDBACK_VERDICTS = feedback.VERDICTS
_FEEDBACK_SEVERITIES = feedback.SEVERITIES

MAX_SARIF_TOTAL_BYTES = 32 * 1024 * 1024


def _sarif_imports(paths, target, *, excludes=(), include_fixtures=False):
    """Bound cumulative expanded evidence, retaining honest failures for every requested input."""
    from . import sarif_ingest
    bundles, retained, exhausted = [], 0, False
    for path in paths:
        bundle = None if exhausted else sarif_ingest.load_report(Path(path).expanduser(), target,
                      excludes=excludes, include_fixtures=include_fixtures)
        size = len(json.dumps(bundle, ensure_ascii=True).encode("utf-8")) if bundle is not None else 0
        if exhausted or retained + size > MAX_SARIF_TOTAL_BYTES:
            original = bundle["report"] if bundle is not None else {}
            report = {key: original.get(key) for key in ("sha256", "bytes", "version")}
            report.update(path=str(Path(path).expanduser().absolute()), import_complete=False,
                          analysis_outcome=original.get("analysis_outcome", "unknown"), execution_complete=False,
                          source_freshness="unverified", tool_scope=[], scope={"aggregate_budget": MAX_SARIF_TOTAL_BYTES},
                          counts={"findings": 0, "observations": 0, "omitted": len((bundle or {}).get("findings", []))
                                  + len((bundle or {}).get("observations", []))},
                          gaps=[{"kind": "sarif_aggregate_limit", "execution": True,
                                 "detail": "Combined expanded SARIF evidence budget exceeded; this requested import was not retained."}],
                          limits={"aggregate_bytes": MAX_SARIF_TOTAL_BYTES},
                          source_references_read=False, commands_executed=False, references_fetched=False)
            bundle, exhausted = {"findings": [], "observations": [], "report": report}, True
        else:
            retained += size
        bundles.append(bundle)
    return bundles


def _resolve_target(raw: str) -> Path:
    p = Path(raw).expanduser().resolve()
    if not p.is_dir():
        _usage_exit(f"error: target is not a directory: {p}")
    return p


def _maybe_nudge_websecignore(target: Path, ledger: dict, unified: dict | None, log) -> None:
    """One-line advisory when most findings sit in test/example/fixture code and no
    `.websec-ignore` exists yet — surfaces the suppression mechanism at the moment of need
    (DocGuard field report: the feature existed but was undiscoverable). Never auto-creates it."""
    from .extractors.base import is_script_file, is_test_file
    if (target / ".websec-ignore").is_file():
        return
    locs = [f.get("location", "") for f in ledger.get("findings", []) or []]
    locs += [f.get("file", "") for f in ((unified or {}).get("all") or [])]
    locs = [x for x in locs if x]
    if len(locs) < 4:
        return
    fixture = sum(1 for x in locs if is_test_file(x) or is_script_file(x))
    if fixture and fixture >= 0.5 * len(locs):
        log(f"\n  ⓘ {fixture}/{len(locs)} findings are in test/example/fixture code. If those aren't "
            "your product,\n    add a .websec-ignore (path globs or `category:` / `fingerprint:` acks) "
            "— see\n    https://github.com/raccioly/websec-validator/blob/main/docs/guides/triage-and-suppression.md"
            "\n    or narrow with --exclude.")


def _default_out(target: Path, out: str | None) -> Path:
    d = Path(out).expanduser().resolve() if out else Path.cwd() / "websec-out"
    if not out and d.is_symlink():
        raise OSError("implicit output directory must not be a symlink; select --out deliberately")
    d.mkdir(parents=True, exist_ok=True)
    return d


def _new_run_dir(out: str | None) -> tuple:
    """Reserve below a real runs directory; publish latest only after artifacts exist.

    The explicitly selected base may resolve through an operator-provided alias.
    Nested runs symlinks are not an authorization to write somewhere else. This
    check does not make subsequent path-based writes race-proof against a process
    concurrently replacing the output tree.
    """
    import datetime
    if not out and (Path.cwd() / "websec-out").is_symlink():
        raise OSError("implicit output directory must not be a symlink; select --out deliberately")
    base = (Path(out).expanduser() if out else Path.cwd() / "websec-out").resolve()
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    base.mkdir(parents=True, exist_ok=True)
    runs = base / "runs"
    try:
        info = runs.lstat()
    except FileNotFoundError:
        runs.mkdir(exist_ok=True)
        info = runs.lstat()
    if not stat.S_ISDIR(info.st_mode):
        raise ValueError("output runs path must be a real directory, not a symlink or other file: " + str(runs))
    run = Path(tempfile.mkdtemp(prefix=stamp + "-", dir=runs))
    return run, run.name


_DIGESTED = ("FACTS.json", "coverage.json", "findings-ledger.json", "findings.envelope.json",
             "results.sarif", "findings.json", "repair-plans.json", "attack-surface.json",
             "REPORT.md", "AGENT-BRIEFING.md", "diff-scope.json", "sarif-imports.json")


def _now_stamp() -> str:
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _artifact_digests(run: Path) -> dict:
    """sha256 of each artifact this run emitted, for integrity checking after the fact.

    Bounded and non-raising: an unreadable artifact records an error string rather than failing a
    run that has already completed its actual work."""
    out: dict = {}
    for name in _DIGESTED:
        path = run / name
        try:
            if not path.is_file():
                continue
            digest = hashlib.sha256()
            with path.open("rb") as handle:
                for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                    digest.update(chunk)
            out[name] = "sha256:" + digest.hexdigest()
        except Exception as error:
            out[name] = f"unreadable: {type(error).__name__}"
    return out


def _publish_run(run: Path, pointer: str = "latest") -> None:
    """Atomically replace a pointer symlink; a failed run leaves its predecessor intact.

    `latest` only ever names a COMPLETED run. `partial` (#245) names the newest partial run, so a
    first partial run is findable and an older `latest` is never mistaken for this one.
    """
    base = run.parent.parent
    temporary = base / (f".{pointer}-" + uuid.uuid4().hex)
    try:
        temporary.symlink_to(Path("runs") / run.name, target_is_directory=True)
        os.replace(temporary, base / pointer)
    finally:
        temporary.unlink(missing_ok=True)


def _run_record(run: Path, complete: bool) -> dict:
    return {"directory": str(run), "execution_complete": bool(complete),
            "published_as": "latest" if complete else "partial",
            "pointer": str(run.parent.parent / ("latest" if complete else "partial"))}


def cmd_update_check(args) -> int:
    from . import updates
    result = updates.check(online=args.online)
    print(json.dumps(result, indent=2) if args.format == "json" else updates.advisory(result))
    return 0  # Release advice never acts as a security or execution gate.


def cmd_doctor(args) -> int:
    target = _resolve_target(args.target) if args.target else None
    langs = recon.detect_stack(target)["languages"] if target else None
    det = scanners.detect(langs, target=target)
    print(f"websec-validator v{__version__} — scanner check"
          + (f"  (stack: {', '.join(langs) or 'unknown'})" if langs else ""))
    # A version string alone does not identify the engine: a stale wheel from /tmp, an
    # editable checkout and a clean index install all print the same number. Say which.
    from . import provenance as _prov
    print()
    for line in _prov.lines():
        print(line)
    from . import updates
    print("\n" + updates.advisory())
    print("\n  available:")
    for s in det["available"]:
        # Presence is not compatibility. `doctor` printed a green ✓ for an osv-scanner whose CLI
        # did not match our invocation, so the most productive scanner in the set was dead for
        # every run and nothing said so (field report #2). Version is now part of the answer.
        mark = "✗" if s.get("status") == "too_old" else ("?" if s.get("status") == "unknown" else "✓")
        ver = f"v{s['version']}" if s.get("version") else "version unknown"
        print(f"    {mark} {s['name']:20} {s['category']:8} {ver}")
        if s.get("note"):
            print(f"        ↳ {s['note']}")
    if not det["available"]:
        print("    (none on PATH)")
    print("\n  missing (optional — install for fuller coverage):")
    for s in det["missing"]:
        print(f"    · {s['name']:20} {s['category']:8} {s.get('install','')}")
    if det.get("not_applicable"):
        print("\n  not applicable to this target (skipped even when installed):")
        for s in det["not_applicable"]:
            print(f"    · {s['name']:20} {s['category']:8} {s.get('reason', '')}")
    engine = det.get("route_engine") or {}
    if engine:
        mark = {"ok": "✓", "unknown": "?", "broken": "✗"}.get(engine.get("status"), "·")
        ver = f"v{engine['version']}" if engine.get("version") else engine.get("status", "")
        print(f"\n  route engine:\n    {mark} {engine.get('name', 'OWASP Noir'):20} routes   {ver}")
        if engine.get("note"):
            print(f"        ↳ {engine['note']}")
        if engine.get("status") == "not_installed":
            print(f"        ↳ regex fallback in use — {engine.get('install', '')}")
        if engine.get("status") == "broken":
            print("        ↳ every run falls back to regex route discovery until this is fixed")
    if det.get("incompatible"):
        print("\n  ⚠ INCOMPATIBLE — installed, but websec's invocation does not match this build.")
        print("    These are SELECTED and RUN, and their failure looks exactly like a clean scan.")
        for s in det["incompatible"]:
            print(f"      ✗ {s['name']} {s.get('version')}  —  {s.get('install','')}")
    print("\n  Docker:", "present" if _which("docker") else "not found "
          "(used for reproducible scanner runs in a future release)")
    # A stale/incompatible analyzer is an operational defect, not just an FYI: exit non-zero so a
    # CI preflight `websec doctor .` can gate on it. 2 = the usage/config class (see EXIT_* in this
    # module) — the toolchain is misconfigured, no scan was attempted and no finding was missed.
    return EXIT_USAGE if det.get("incompatible") else 0


def cmd_init(args) -> int:
    """Scaffold a `.websec-ignore` scoped to THIS repository (field report #8).

    Setup-time scoping is the cheapest noise reduction there is: path-scoping a repo's fixture and
    seed directories removes most of the noise before it ever reaches a report, and doing it after
    the first run means reading a hundred findings to learn something the directory names already
    said. Proposals are evidence-based and always printed before anything is written."""
    from . import init_scope
    target = _resolve_target(args.target)
    # --claimspec (removed in 0.28.0): claimspec v1 dropped the `fingerprint` ignore kind in
    # testguard 0.19.0 and now says a known finding is never excused by an ignore entry, so every
    # document this wrote was rejected. Refuse clearly instead of failing as an unknown flag.
    if getattr(args, "claimspec", None):
        print("error: `websec init --claimspec` was removed in 0.28.0. The claimspec v1 `ignore` "
              "format no longer\n  has a kind for finding suppressions, so the export could only "
              "write invalid files.\n  Keep acknowledgements in .websec-ignore; nothing reads them "
              "from a claimspec file.", file=sys.stderr)
        return EXIT_USAGE
    # #197: a prior run's ledger (read only — init never scans) lets secrets in test directories be
    # acknowledged by fingerprint instead of hidden, with everything after them, by a directory glob.
    explicit = getattr(args, "ledger", None)
    ledger = init_scope.load_prior_ledger(target, Path(explicit) if explicit else None)
    if explicit and ledger is None:
        print(f"error: --ledger {explicit} is not a readable findings ledger for {target}", file=sys.stderr)
        return EXIT_USAGE
    proposal = init_scope.propose(target, ledger=ledger)
    print(f"websec-validator v{__version__} — scope setup for {target}\n")
    if proposal["entries"]:
        print("  proposed scope exclusions (detected in this repo):")
        for e in proposal["entries"]:
            if e.get("mode") == "acknowledge":
                print(f"    {e['path']:<44} {e['files']:>5} file(s)  — NOT globbed: only secret findings here; "
                      f"{len(e['acks'])} fingerprint acknowledgement(s) proposed instead")
                for a in e["acks"]:
                    print(f"      fingerprint:{a['fingerprint']} expires:{a['expires']}  ({a['file']})")
            else:
                print(f"    {e['path']:<44} {e['files']:>5} file(s)  — {e['reason']}")
        print(f"\n  covers {proposal['covered_files']} of {proposal['analyzed_files']} analyzed file(s).")
        print(f"  every proposed directory glob {init_scope.GLOB_WARNING}.")
        if ledger is None:
            # Not `--force`: an existing .websec-ignore may hold reviewed acknowledgements outside the
            # proposal, and --force would replace them. --dry-run prints the lines to merge by hand.
            print("  no prior findings ledger for this target — run `websec run . --scan` first, then\n"
                  "  `websec init --dry-run` to print fingerprint acknowledgements for test-fixture secrets\n"
                  "  (merge them into an existing .websec-ignore by hand; --force would replace it).")
        else:
            print(f"  prior findings ledger: {ledger['path']}")
    else:
        print("  no test/fixture/seed/vendor directories detected — nothing to scope out.")
    # Never suppress silently: the operator sees the list before the file exists.
    print("\n  Suppression is SCOPE, not a verdict: a secret in a fixture is still committed.\n"
          "  For a known, accepted finding prefer a `fingerprint:` acknowledgement — it stays\n"
          "  visible in the report, carries a reason and expires.")
    if getattr(args, "dry_run", False):
        print("\n--- .websec-ignore (dry run, not written) ---")
        print(init_scope.render(proposal))
        return EXIT_OK
    try:
        result = init_scope.write(target, proposal, force=getattr(args, "force", False))
    except OSError as exc:
        print(f"cannot write scope policy: {exc}", file=sys.stderr)
        return EXIT_USAGE
    if not result["written"]:
        print(f"\n  ✗ not written: {result['reason']}\n    {result['path']}")
        print("    An existing .websec-ignore is a policy document — it may hold reviewed "
              "`fingerprint:`\n    acknowledgements that regenerating would discard. Review it, "
              "or re-run with --force.")
        return EXIT_USAGE
    print(f"\n  ✓ wrote {result['path']} ({result['entries']} scope entr(ies), "
          f"{result.get('acknowledgements', 0)} fingerprint acknowledgement(s) to review)")
    print("    Review it, delete what you disagree with, and commit it.")
    return EXIT_OK


def cmd_recon(args) -> int:
    target = _resolve_target(args.target)
    try:
        out = _default_out(target, args.out)
        from .output import checked_path
        checked_path(out, "FACTS.json")
    except OSError as exc:
        print(f"cannot select recon output: {exc}", file=sys.stderr)
        return EXIT_USAGE
    facts = recon.build_facts(target, __version__)
    _safe = privacy.Scrubber(target, out)
    try:
        recon.write_facts(_safe.obj(facts), out / "FACTS.json")
    except OSError as exc:
        print(f"cannot write recon output: {exc}", file=sys.stderr)
        return EXIT_USAGE
    print(f"✓ FACTS.json → {out / 'FACTS.json'}")
    for warning in coverage.warnings(facts):
        print(f"  ⚠ {warning}\n")
    _print_facts_summary(facts)
    return 0


def _route_discovery_caveat(rt: dict) -> str:
    """Why the mapped route count is a floor, not a census — or "" when nothing says so (#195).

    The same flags the briefing already prints: the surface-coverage warning (handler-ish functions
    far outnumber mapped routes: a hand-rolled or dynamic router), a broken Noir, and the regex-only
    engines (Noir absent, or Noir mapped nothing and the regex backstop took over)."""
    engine = str(rt.get("engine") or "")
    if rt.get("coverage_warning"):
        if str(rt["coverage_warning"]).startswith("⚠ surface-coverage"):
            return (f"route discovery likely INCOMPLETE (~{rt.get('handler_signals', '?')} handler-ish "
                    "functions; hand-rolled/dynamic router) — count is a floor")
        return "route discovery has unresolved evidence — count is a floor"
    if (rt.get("noir") or {}).get("state") == "failed":
        return "OWASP Noir failed, regex fallback only — count may be incomplete"
    if engine.startswith(("regex-fallback", "noir (0 routes)")):
        return "regex-fallback route engine — count may be incomplete"
    return ""


def _route_count_md(rt: dict) -> str:
    caveat = _route_discovery_caveat(rt)
    count = f"{rt.get('count', 0)} route(s)"
    return f"{count} [⚠ {caveat}]" if caveat else count


def _auth_scheme_md(auth: dict, rt: dict) -> str:
    """The auth scheme as the evidence supports it. A `low`-confidence scheme (a name-only JWT mention,
    an api-key read off variable names, no mapped route) or one inferred while route discovery is
    flagged incomplete (`routes.coverage_warning`) is labeled an unverified inference — the block
    primes every agent session, and a wrong auth model stated as fact misleads every one (#195)."""
    scheme = auth.get("scheme", "?")
    others = [s.split(" ", 1)[0] for s in auth.get("schemes_detected", []) if s != scheme][:3]
    also = f"; also seen: {', '.join(others)}" if others else ""
    if auth.get("scheme_confidence") == "low" and scheme != "unknown":
        return (f"{scheme.split(' (', 1)[0]} (LOW-CONFIDENCE guess, unverified: "
                f"{auth.get('scheme_basis', 'weak evidence')}{also})")
    if rt.get("coverage_warning") and scheme != "unknown":
        return f"{scheme} (inferred, unverified — route discovery incomplete{also})"
    return f"{scheme}{f' ({also[2:]})' if also else ''}"


def _security_context_md(facts: dict, ledger: dict) -> str:
    """A compact, deterministic security-context block for injection into an agent's session — the
    attack surface at a glance so the agent (or a downstream LLM reviewer) starts pre-scoped."""
    st = facts.get("stack", {})
    rt = facts.get("routes", {})
    tg = rt.get("targeting", {})
    az = facts.get("authz", {})
    gs = az.get("guard_summary", {})
    tc = [t["key"] for t in facts.get("tenant", {}).get("candidates", [])][:3]
    unguarded = az.get("write_endpoints_without_visible_guard", []) or []
    sinks = (facts.get("surface", {}) or {}).get("sink_counts", {}) or {}
    top_sinks = ", ".join(f"{k}({v})" for k, v in list(sinks.items())[:6]) or "none"
    lines = [
        "## SECURITY CONTEXT (websec-validator — deterministic recon, no LLM)",
        f"- Stack: {', '.join(st.get('languages', [])) or '?'} · "
        f"{', '.join(st.get('frameworks', [])) or '?'} · datastores: {', '.join(st.get('datastores', [])) or '?'}",
        f"- Attack surface: {_route_count_md(rt)} · auth: {_auth_scheme_md(facts.get('auth') or {}, rt)} · "
        f"tenant boundary candidate(s): {', '.join(tc) or 'none detected'}",
        f"- Access control: {gs.get('with_visible_guard', 0)} guarded · "
        f"**{gs.get('no_visible_guard', 0)} write endpoint(s) with NO visible guard**",
        f"- Targeting: IDOR={len(tg.get('idor_candidates', []))} SSRF={len(tg.get('ssrf_candidates', []))} "
        f"upload={len(tg.get('upload_candidates', []))} writes={len(tg.get('write_endpoints', []))}",
        f"- Code sinks (user-input-gated): {top_sinks}",
    ]
    if unguarded:
        lines.append("- ⚠ Missing-authz leads: " + "; ".join(str(u) for u in unguarded[:5]))
    if ledger.get("findings"):
        top = ledger["findings"][:5]
        lines.append("- Top recon findings: " + "; ".join(
            f"[{f['severity']}] {f['title'][:70]}" for f in top))
    lines.append(coverage.render_md(facts))
    lines.append("- When editing this repo: treat the unguarded write endpoints + IDOR/SSRF targets "
                 "as the highest-risk surface. Run `websec run . --scan` for the full briefing + probes.")
    return "\n".join(lines)


def cmd_emit_context(args) -> int:
    """Emit websec's recon as a Claude Code SessionStart `additionalContext` JSON envelope (stdout),
    so ANY agent starts a session with the deterministic attack-surface map already in context.
    Recon-only (no scanners) → fast enough for a session hook. `--markdown` prints the raw block."""
    target = _resolve_target(args.target)
    facts = recon.build_facts(target, __version__)
    ledger = findings.build_ledger(facts, None, None,
                                   findings.load_suppressions(target),
                                   findings.load_acknowledgements(target))
    block = _security_context_md(facts, ledger)
    if getattr(args, "markdown", False):
        print(block)
    else:
        print(json.dumps({"hookSpecificOutput": {
            "hookEventName": "SessionStart", "additionalContext": block}}))
    return 0


def cmd_run(args) -> int:
    if len(getattr(args, "sarif", []) or []) > 8:
        print("error: at most 8 explicit --sarif reports are supported per run", file=sys.stderr)
        return EXIT_USAGE
    if getattr(args, "scanners", None) and not args.scan:
        print("error: --scanners requires --scan", file=sys.stderr)
        return EXIT_USAGE
    if getattr(args, "scanners", None) and not any(key.strip() for key in args.scanners.split(",")):
        print("error: --scanners requires at least one scanner key", file=sys.stderr)
        return EXIT_USAGE
    if getattr(args, "verify_secrets", False) and not args.scan:
        print("error: --verify-secrets requires --scan", file=sys.stderr)
        return EXIT_USAGE
    target = _resolve_target(args.target)
    only_paths = getattr(args, "only", None)
    if getattr(args, "only_changed", False):
        if not getattr(args, "diff", None):
            print("error: --only-changed needs --diff REF, which says what changed", file=sys.stderr)
            return EXIT_USAGE
        changed, problem = diffscope.changed_paths(target, args.diff)
        if problem:
            # Never fall back to a full scan or to an empty one: either would answer another question.
            print(f"error: --only-changed cannot list the changes vs {args.diff}: {problem}. In CI, check out "
                  "the full history (fetch-depth: 0) and fetch the base branch.", file=sys.stderr)
            return EXIT_USAGE
        only_paths = sorted({*(only_paths or []), *changed})
    try:
        out, ts = _new_run_dir(args.out)
        _safe = privacy.Scrubber(target, out)
    except (OSError, ValueError) as error:
        print(f"error: cannot reserve output run: {error}", file=sys.stderr)
        return EXIT_USAGE

    # In a machine-output mode (sarif/json) keep STDOUT pure for piping — route human progress to
    # stderr. `websec run app --format sarif > results.sarif` then Just Works in a pipeline.
    fmt = getattr(args, "format", "briefing")
    log = (lambda *a, **k: print(*a, file=sys.stderr, **k)) if fmt != "briefing" else print

    log(f"websec-validator v{__version__}  ·  target: {target}  ·  run {ts}\n")

    # 1. recon
    facts = recon.build_facts(target, __version__, args.exclude,
                              include_fixtures=getattr(args, "include_fixtures", False),
                              only=only_paths)
    # First, before any result: what this run did not read, and the flag that fixes it.
    for warning in coverage.warnings(facts):
        log(f"  ⚠ {warning}\n")
    # OPT-IN registry existence check. Explicit consent, like --verify-secrets: this is the only
    # part of `run` that talks to a third party, and it discloses dependency NAMES.
    _network = getattr(args, "network", False) or getattr(args, "network_dry_run", False)
    if _network:
        from . import registry as _registry
        _deps = facts.get("dependencies") or {}
        if getattr(args, "network_dry_run", False):
            scheduled = _registry.plan(_deps)
            log(f"\n  --network-dry-run: {len(scheduled['queued'])} name(s) WOULD be sent to the "
                f"public registry; {len(scheduled['suppressed'])} suppressed offline. NOTHING was sent.")
            for row in scheduled["queued"]:
                log(f"      would send: {row['ecosystem']}  {row['name']}")
            for row in scheduled["suppressed"][:20]:
                log(f"      suppressed: {row.get('ecosystem')}  {row.get('name')}  ({row.get('why')})")
            facts["dependencies"]["network"] = {"ran": False, "dry_run": True,
                                                "queued": len(scheduled["queued"]),
                                                "suppressed": len(scheduled["suppressed"]),
                                                "note": "dry run: no request was made"}
        else:
            log("\n  --network: sending dependency NAMES (no versions, paths or repo identity) to "
                "registry.npmjs.org / pypi.org to check whether they exist. Names this repo publishes "
                "and privately-bound scopes are suppressed offline first.")
            net = _registry.check(_deps)
            facts["dependencies"]["network"] = net
            facts["dependencies"]["findings"] = (facts["dependencies"].get("findings") or []) + \
                _registry.findings_from(net)
            log(f"      queried {net['queried']} · exists {net['exists']} · "
                f"missing {len(net['missing'])} · unknown {len(net['unknown'])} · "
                f"suppressed {net['suppressed']} · {net['elapsed_seconds']}s")
            if not net["complete"]:
                # UNKNOWN is the tool failing to answer, not the dependency being fine.
                coverage.add_gap(facts, "dependency-existence",
                                 f"{len(net['unknown'])} dependency name(s) could not be resolved "
                                 "(rate limit, timeout or offline); existence is UNKNOWN, not clean")

    langs = facts.get("stack", {}).get("languages", [])
    _print_facts_summary(facts, log)

    # 2. scanners: detect, optionally run.
    # Version-probing spawns `<binary> --version` for every scanner on PATH, which measured 3.4s of
    # a 3.5s run on a machine with the full toolchain installed. The version answers "is this build
    # compatible with the adapter's argv" — a question that only arises when the scanner is about to
    # RUN. Without --scan none of them execute, so the probe buys nothing and is skipped; `doctor`,
    # whose entire job is answering whether the toolchain is usable, still probes every time.
    det = scanners.detect(langs, check_versions=bool(args.scan), target=target)
    scan_results = []
    unified = None
    if args.scan:
        log("\n  running available static scanners (read-only)…")
        only = [key.strip() for key in args.scanners.split(",") if key.strip()] if args.scanners else None
        scan_results = scanners.run_available(target, out, langs, excludes=args.exclude, only=only,
                                             verify_secrets=getattr(args, 'verify_secrets', False))
        for r in scan_results:
            tag = r.get("findings", r.get("status", "?"))
            log(f"    {r['name']}: {tag}")
        unified = scanners.normalize_findings(scan_results, out, target=target, excludes=args.exclude,
                                              include_fixtures=getattr(args, "include_fixtures", False))
        log(f"  → {unified['total']} de-duplicated findings "
            f"({unified['cross_tool_or_dup_merged']} merged) · {unified['by_severity']}")
        _hyg = []
        if unified.get('contamination_dropped'):
            _hyg.append(f"{unified['contamination_dropped']} dropped (skip-dir contamination)")
        if unified.get('user_excluded_dropped'):
            _hyg.append(f"{unified['user_excluded_dropped']} dropped (--exclude)")
        if unified.get('local_only_downgraded'):
            _hyg.append(f"{unified['local_only_downgraded']} downgraded (gitignored/local-only secret)")
        if unified.get('test_fixture_downgraded'):
            _hyg.append(f"{unified['test_fixture_downgraded']} downgraded (test/fixture secret → LOW)")
        if _hyg:
            log(f"    hygiene: {' · '.join(_hyg)}")
        _rx = unified.get('reachability') or {}
        if _rx.get('declared_only'):
            log(f"    reachability: {_rx.get('imported', 0)} imported · "
                f"{_rx['declared_only']} declared-only (import not observed; reachability unproven)")
        _ex = unified.get('exploitability') or {}
        if _ex.get('available') and (_ex.get('kev') or _ex.get('high_epss')):
            log(f"    exploitability: {_ex.get('kev', 0)} CISA-KEV (known-exploited) · "
                f"{_ex.get('high_epss', 0)} high-EPSS")
        elif _ex and not _ex.get('available') and unified.get('by_category', {}).get('sca'):
            log("    exploitability: EPSS/KEV snapshot unavailable or unverified — run websec intel refresh to "
                "prioritize CVEs by real-world exploit likelihood")
    else:
        log(f"\n  scanners available: {', '.join(s['name'] for s in det['available']) or 'none'}"
            "  (add --scan to execute them)")

    only = [key.strip() for key in args.scanners.split(",") if key.strip()] if args.scanners else None
    coverage.add_scanners(facts, det, scan_results, unified, scan=args.scan, only=only,
                          verify_secrets=getattr(args, "verify_secrets", False))
    if args.scan:
        # A compiled binary in the tree carries its own dependency list; say when nothing read it.
        binary_gap = scanners.binary_sca_gap(target, scan_results, args.exclude or ())
        if binary_gap:
            coverage.add_gap(facts, "compiled_binary_sca", binary_gap, execution=False)
    imported = []
    if getattr(args, "sarif", None):
        imported = _sarif_imports(args.sarif, target, excludes=args.exclude or (),
                                 include_fixtures=getattr(args, "include_fixtures", False))
        coverage.add_imports(facts, [bundle["report"] for bundle in imported])
        unified = findings.merge_imports(unified, [row for bundle in imported for row in bundle["findings"]])
        (out / "sarif-imports.json").write_text(_safe.json(imported), encoding="utf-8")
        (out / "findings.json").write_text(_safe.json(unified["all"]), encoding="utf-8")
        log(f"  imported {len(imported)} SARIF report(s): {sum(len(bundle['findings']) for bundle in imported)} findings; source freshness unverified")
    facts["coverage"]["build_id"] = ts
    recon.write_facts(_safe.obj(facts), out / "FACTS.json")
    (out / "coverage.json").write_text(_safe.json(facts["coverage"]), encoding="utf-8")

    # 2c. SBOM (opt-in) — offline CycloneDX/SPDX via Trivy, alongside the other machine artifacts.
    sbom = None
    if getattr(args, "sbom", None):
        sbom = scanners.write_sbom(target, out, args.sbom, excludes=args.exclude)
        if sbom.get("available"):
            log(f"  SBOM ({sbom['format']}): {sbom['components']} components → {sbom['path']}")
        else:
            log(f"  SBOM skipped: {sbom.get('reason', 'unavailable')}")
            coverage.add_gap(facts, "sbom", sbom.get("reason", "unavailable"))

    # 2d. Attack-surface inventory — the ranked per-endpoint planning table (also rendered in §3a of
    # the briefing, and the substrate for the DAST-prediction + pentest-plan sections).
    inv = inventory.build(facts)
    (out / "attack-surface.json").write_text(_safe.json(inv), encoding="utf-8")
    _isum = inv.get("summary", {})
    if _isum.get("endpoints"):
        log(f"  attack surface: {_isum['endpoints']} endpoint(s) ranked · "
            f"{_isum.get('unguarded', 0)} unguarded ({_isum.get('unguarded_writes', 0)} writes) "
            f"→ attack-surface.json")

    # 3. probes: choose + stage
    chosen = probes.applicable(facts)
    manifest = probes.stage(chosen, out, facts)
    log(f"\n  staged {len([m for m in manifest if 'attack_class' in m])} tailored probe template(s) → {out / 'probes'}")

    # 4. traceable findings ledger (recon + static; dynamic merges in via `websec dynamic`)
    suppressions = findings.load_suppressions(target)
    acks = findings.load_acknowledgements(target)
    ledger = findings.build_ledger(facts, unified, None, suppressions, acks)
    outside = scoping.narrow(ledger, facts)
    if outside:
        coverage.add_gap(facts, "scope_narrowed",
                         f"{outside['count']} finding(s) and {outside['routes']} route(s) outside the selected "
                         "files are not reported; repository-wide checks need a full run", execution=False)
        log(f"  scope: {len(scoping.selection(facts))} selected path(s) · {outside['count']} finding(s) and "
            f"{outside['routes']} route(s) outside them not reported")
    ledger["coverage"] = facts["coverage"]
    ledger["target"] = facts["target"]
    ledger["build_id"] = ts
    baseline.annotate(ledger)          # stable per-finding fingerprints (baseline + SARIF tracking)
    if ledger.get("acknowledged_n"):
        log(f"  acknowledged: {ledger['acknowledged_n']} known finding(s) shown but not gating "
            "(fingerprint acks in .websec-ignore)")
    _maybe_nudge_websecignore(target, ledger, unified, log)

    # 4a. optional blast-radius enrichment from a graphify knowledge graph (opt-in, zero-dep). If the
    # repo has graphify-out/graph.json (or --graph is given), tag each finding with how much of the app
    # transitively depends on the vulnerable code. Wrapped so a bad/oversized graph never fails a run.
    graph_arg = getattr(args, "graph", None)
    graph_path = Path(graph_arg).expanduser() if graph_arg else None
    if graph_path or (target / "graphify-out" / "graph.json").exists():
        try:
            from . import graph_enrich
            graph_enrich.enrich_ledger(ledger, target, graph_path, excludes=args.exclude)
            ge = ledger.get("graph_enrichment")
            if ge and ge.get("available", True):
                log(f"\n  graph: {ge['mapped']} finding(s) mapped to {ge['nodes']} nodes · "
                    f"max blast-radius {ge['max_blast_radius']} (source: {ge['graph']})")
            if ge and not ge.get("available", True):
                coverage.add_gap(facts, "graph", ge.get("reason", "unavailable"), execution=bool(graph_path))
                log(f"\n  ⚠ graph: enrichment unavailable — {ge.get('reason', 'unavailable')}"
                    + (" (explicit --graph: requested execution is INCOMPLETE)" if graph_path
                       else " (auto-detected graph: optional, run unaffected)"))
        except Exception as e:  # enrichment is best-effort — never fail the run over it
            coverage.add_gap(facts, "graph", type(e).__name__, execution=bool(graph_path))
            log(f"\n  graph: enrichment skipped ({type(e).__name__}: {e})")

    # 4a1. FP pre-pass: tag (never drop) findings a reviewer/LLM-reviewer would routinely filter,
    # so a downstream consumer can skip its own filtering pass.
    fp_counts = fpfilter.annotate(ledger, facts)
    if fp_counts.get("likely_filtered"):
        log(f"  pre-triage: {fp_counts['likely_filtered']} finding(s) tagged likely-filtered "
            f"(kept + reasoned, not dropped) · {fp_counts['kept']} high-signal")

    # 4a2. --diff: scope to what this branch/PR changed. Tags findings + emits exact hunk ranges so a
    # downstream reviewer (human or LLM) can validate that a finding sits on a CHANGED line.
    diff_scope = diff_counts = None
    if getattr(args, "diff", None):
        diff_scope = diffscope.compute(target, args.diff)
        diff_counts = diffscope.annotate(ledger, diff_scope)
        (out / "diff-scope.json").write_text(json.dumps(
            {"base": diff_scope.get("base"), "error": diff_scope.get("error"),
             "repo_prefix": diff_scope.get("repo_prefix"),
             "files": {f: [list(r) for r in rs] for f, rs in (diff_scope.get("files") or {}).items()},
             "counts": diff_counts}, indent=2), encoding="utf-8")
        if diff_scope.get("error"):
            coverage.add_gap(facts, "diff", diff_scope["error"])
            log(f"  ⚠ --diff {args.diff}: {diff_scope['error']} — running UNSCOPED (whole repo)")
        else:
            log(f"  diff scope: {diff_counts['changed_files']} changed file(s) vs {diff_scope['base']} · "
                f"{diff_counts['in_changed_file']} finding(s) in changed files "
                f"({diff_counts['untouched']} pre-existing) → diff-scope.json")

    # #255: the default application id is the target's path digest, never the local path itself.
    ledger["verification_context"] = {"application_id": getattr(args, "application_id", None) or privacy.target_id(target),
                                       "build_id": getattr(args, "build_id", None) or facts["coverage"]["analyzed_input_digest"],
                                       "source_digest": facts["coverage"]["analyzed_input_digest"]}
    # WHICH CHANGE this finding set describes. A SIBLING of verification_context, never merged into
    # it: repairs compares that object by strict dict equality, so an added key would invalidate
    # every repair plan emitted before this change.
    from . import attribution as _attribution
    ledger["attribution"] = _attribution.build(target, actor=getattr(args, "actor", None))
    # PRESENTATION-ONLY grouping: 39 findings that are really ~6 issues make a well-managed repo
    # look alarming (field report #4). `clusters[]` is a SIBLING of findings[] — it never changes
    # `total`, the gate count, per-site fingerprints, SARIF results or the baseline, all of which
    # other things already depend on. See clusters.py for why collapsing findings[] was rejected.
    ledger["clusters"] = clusters.build(ledger)
    ledger["cluster_summary"] = clusters.summary(ledger["clusters"], ledger.get("total", 0))
    # 4b. baseline / diff — only NEW findings gate CI when a baseline is supplied
    diff = None
    if getattr(args, "baseline", None):
        base_fps = baseline.load_baseline(Path(args.baseline).expanduser())
        for error in getattr(base_fps, "errors", []):
            coverage.add_gap(facts, "baseline", error)
        diff = baseline.diff(
            ledger,
            base_fps,
            current_ruleset_digest=(facts.get("coverage") or {}).get("detector_revision"),
            current_tool_version=__version__,
            scope=scoping.selection(facts),
        )
        ledger["baseline_diff"] = {
            "new_count": diff["new_count"],
            "unchanged_count": diff["unchanged_count"],
            "changed_count": diff["changed_count"],
            "reopened_count": diff["reopened_count"],
            "no_longer_observed_count": diff.get("no_longer_observed_count", 0),
            "not_evaluated_count": diff.get("not_evaluated_count", 0),
            "ruleset_changed": diff["ruleset_changed"],
            "ruleset_mismatch": diff["ruleset_mismatch"],
            "added_rule_findings_count": diff["added_rule_findings_count"],
            "added_rule_findings": diff["added_rule_findings"],
        }
        log(f"\n  baseline: {diff['new_count']} new · {diff['unchanged_count']} unchanged · "
            f"{diff.get('no_longer_observed_count', 0)} no longer observed"
            + (f" · {diff['not_evaluated_count']} outside the selected files, not evaluated"
               if diff.get("not_evaluated_count") else "") + f" (vs {args.baseline})")
        if diff.get("ruleset_changed"):
            mm = diff["ruleset_mismatch"] or {}
            log(f"  ⚠ baseline was written with another ruleset "
                f"(version {mm.get('baseline_version') or '?'} -> {mm.get('current_version') or '?'}, "
                f"digest {str(mm.get('baseline_digest') or '?')[:19]} -> {str(mm.get('current_digest') or '?')[:19]})")
            if diff["added_rule_findings_count"]:
                log(f"    {diff['added_rule_findings_count']} new finding(s) matched rules/classes added after that baseline:")
                for item in diff["added_rule_findings"][:20]:
                    rule = item.get("rule_id") or item.get("attack_class") or "rule"
                    log(f"      · [{item.get('severity') or 'UNKNOWN'}] {rule} {item.get('location') or ''} ({item.get('fingerprint')})")
                log("    Update in one reviewed step: websec baseline write --from websec-out/latest/findings-ledger.json --out websec.baseline.json")

    # 4c. Evaluate the CI gate HERE, before any artifact is written, and record the verdict in the
    # ledger. Previously the gate ran after the artifacts were written and after the run was
    # published, so the verdict existed only as a process exit code: nothing in the run directory
    # said which gate ran, at what threshold, or whether it passed. An exit code is not evidence.
    _incomplete = (bool(getattr(args, "fail_on", None) or getattr(args, "require_complete", False))
                   and not facts["coverage"].get("execution_complete"))
    _scoped = bool(diff_scope and not diff_scope.get("error"))
    _gate_ledger = ledger
    # Registry-existence findings are LEDGER-bound but NOT gate-eligible by default. The UNKNOWN
    # rate is non-deterministic and outside the operator's control (measured 0%, 0%, 0%, 4.5% across
    # four identical runs), so gating on it makes registry availability a dependency of shipping. A
    # 404 is also an observation, not a proof. Opting in is a SECOND, explicit decision.
    _network_classes = {"dependency-nonexistent", "dependency-unpublished-or-removed"}
    _network_excluded = 0
    if not getattr(args, "fail_on_network", False):
        _kept = [f for f in ledger.get("findings", [])
                 if f.get("attack_class") not in _network_classes]
        _network_excluded = len(ledger.get("findings", [])) - len(_kept)
        if _network_excluded:
            _gate_ledger = dict(ledger, findings=_kept)
    if _scoped:
        # --diff narrows the gate to findings in CHANGED files (PR semantics: don't fail a PR on
        # pre-existing debt it didn't touch). Only when scoping actually succeeded.
        _gate_ledger = dict(_gate_ledger, findings=[f for f in _gate_ledger.get("findings", [])
                                                    if f.get("diff_state") in {"in-changed-file", "in-changed-hunk"}])
    _gate = {"threshold": getattr(args, "fail_on", None),
             "require_complete": bool(getattr(args, "require_complete", False)),
             "new_only": bool(diff),
             "baseline": str(args.baseline) if getattr(args, "baseline", None) else None,
             "diff_scoped": _scoped,
             "diff_base": (diff_scope or {}).get("base") if _scoped else None,
             "execution_complete": bool(facts["coverage"].get("execution_complete")),
             "network_findings_excluded": _network_excluded,
             "network_gate_note": ("registry-existence findings are reported but do not gate unless "
                                   "--fail-on-network is given: the UNKNOWN rate is outside operator "
                                   "control and a 404 is an observation, not a proof")}
    # --require-analyzed is a SEPARATE opt-in from --require-complete, because the two describe
    # different failures. Nothing failed to execute here: there was simply no analyser for any of
    # the source present, so execution_complete stays true and --require-complete stays silent.
    # A pipeline that wants "refuse to green-light a repo I cannot read" asks for it explicitly.
    _unanalyzed = (getattr(args, "require_analyzed", False)
                   and facts["coverage"].get("files", {}).get("no_analyzable_source"))
    _gate["require_analyzed"] = bool(getattr(args, "require_analyzed", False))
    # Count the findings FIRST, unconditionally. Previously `_incomplete` short-circuited this, so a
    # run that was both incomplete and gate-failing reported exit 2 and dropped the security signal
    # entirely — the caller could not tell it had a CRITICAL (field report #1). The same ordering
    # applies to --require-analyzed: a real finding outranks "I could not read the rest".
    _n = (baseline.gate_count(_gate_ledger, args.fail_on, new_only=bool(diff))
          if getattr(args, "fail_on", None) else None)
    _gate["incomplete"] = bool(_incomplete)
    if _n:
        _gate.update(count_at_or_above=_n, verdict="fail", exit_code=EXIT_FINDINGS,
                     failure_kind="findings+incomplete" if _incomplete else "findings",
                     note=("findings at or above the threshold AND requested checks did not "
                           "complete — the finding count is a floor, not a total"
                           if _incomplete else None))
    elif _incomplete:
        _gate.update(verdict="incomplete", exit_code=EXIT_INCOMPLETE, count_at_or_above=_n,
                     failure_kind="incomplete",
                     note="requested checks did not complete; the gate result is NOT a pass")
    elif _unanalyzed:
        # EXIT_INCOMPLETE, not EXIT_USAGE: nothing was misconfigured and nothing crashed — the scan
        # simply covered no code, which is a coverage outcome in exactly the sense code 3 names.
        _gate.update(verdict="no-analyzable-source", exit_code=EXIT_INCOMPLETE,
                     count_at_or_above=_n, failure_kind="no-analyzable-source",
                     note="source files were present but none could be analyzed; an empty findings "
                          "list means NOT CHECKED and --require-analyzed refuses to report it as a pass")
    elif getattr(args, "fail_on", None):
        _gate.update(count_at_or_above=_n, verdict="pass", exit_code=EXIT_OK, failure_kind=None)
    else:
        _gate.update(verdict="not-evaluated", exit_code=EXIT_OK, count_at_or_above=None,
                     failure_kind=None,
                     note="no --fail-on was requested; this run gated nothing")
    _gate["exit_code_contract"] = {"0": "clean", "1": "findings at or above --fail-on",
                                   "2": "usage/configuration error (nothing scanned)",
                                   "3": "requested checks did not complete, or --require-analyzed and nothing was analyzable"}
    # Enforcement is a server-side concern. Say so IN THE ARTIFACT, not only in the docs: a local
    # gate can be skipped with --no-verify, an uninstalled hook, or a deleted one.
    _gate["enforcement"] = ("advisory unless run as a required status check. A client-side gate is a "
                            "developer convenience, not a control: it cannot evidence that it ran for "
                            "every change.")
    ledger["gate"] = _gate

    recon.write_facts(_safe.obj(facts), out / "FACTS.json")
    (out / "coverage.json").write_text(_safe.json(facts["coverage"]), encoding="utf-8")
    (out / "findings-ledger.json").write_text(_safe.json(ledger), encoding="utf-8")
    from . import repairs
    (out / "repair-plans.json").write_text(_safe.json(repairs.build(ledger)), encoding="utf-8")
    (out / "CONSTITUTION.md").write_text(_safe.text(constitution.render(constitution.build(facts, ledger))), encoding="utf-8")
    if ledger["total"]:
        log(f"\n  ledger: {ledger['total']} finding(s) · {ledger['by_severity']} · confidence {ledger['by_confidence']}"
            + (f" · {ledger['suppressed']} suppressed" if ledger["suppressed"] else ""))
        _cs = ledger.get("cluster_summary") or {}
        if _cs.get("clusters"):
            log(f"    → {_cs['distinct_issues']} DISTINCT issue(s): {_cs['clusters']} cluster(s) cover "
                f"{_cs['clustered_findings']} of those findings (largest: {_cs['largest']} sites). "
                f"Each site still gates on its own.")

    # 5. briefing + comprehensive REPORT.md (immutable run record) + machine artifacts
    (out / "AGENT-BRIEFING.md").write_text(_safe.text(briefing.render(facts, det, scan_results, manifest, unified, ledger)), encoding="utf-8")
    (out / "REPORT.md").write_text(_safe.text(report.render(facts, det, scan_results, unified, manifest, ts, ledger)), encoding="utf-8")
    # SARIF is ALWAYS written — it's the enterprise/CI interchange artifact (GitHub Code Scanning etc.)
    sarif = formats.to_sarif(ledger, facts, __version__)
    (out / "results.sarif").write_text(_safe.json(sarif), encoding="utf-8")
    (out / "findings.envelope.json").write_text(_safe.json(formats.to_json(ledger, facts, __version__, ts)), encoding="utf-8")
    # drop the full `all` finding list from the manifest — it's a duplicate of findings.json
    manifest_summary = {k: v for k, v in unified.items() if k != "all"} if unified else None
    (out / "manifest.json").write_text(_safe.json(
        {"facts": "FACTS.json", "coverage": "coverage.json", "scanners": det, "scan_results": scan_results,
         "sarif_imports": "sarif-imports.json" if imported else None,
         "findings_summary": manifest_summary, "ledger": {"total": ledger["total"], "by_severity": ledger["by_severity"]},
         "sarif": "results.sarif", "sbom": sbom, "attack_surface": "attack-surface.json",
         "attack_surface_summary": inv.get("summary", {}),
         "probes": manifest, "timestamp": ts,
         # The INPUT side was already content-addressed (analyzed_input_digest, per-file hashes),
         # but nothing hashed what we EMIT: the manifest listed filenames only, so a finding could
         # be deleted from findings-ledger.json in a text editor and no artifact would contradict
         # it. These digests make that edit detectable. They are integrity, NOT tamper-proofing:
         # anyone who can edit an artifact can recompute the manifest, so this is only meaningful
         # alongside an external copy (CI log, forge artifact store).
         "artifact_digests": _artifact_digests(out),
         "artifact_digests_note": ("sha256 of the artifacts emitted by this run, computed after they "
                                   "were written. Detects later edits; does not prove authorship. "
                                   "The manifest itself is not self-hashed.")}))

    if facts["coverage"].get("execution_complete"):
        _publish_run(out)
    else:
        _publish_run(out, "partial")
    log(coverage.render_md(facts))
    log(f"\n✓ run {ts} saved (immutable — nothing overwritten):\n    {out}")
    log("    REPORT.md          — full historical record")
    log("    AGENT-BRIEFING.md  — hand this to your AI coding agent")
    log("    results.sarif      — SARIF 2.1.0 for CI / GitHub Code Scanning")
    if sbom and sbom.get("available"):
        log(f"    {sbom['path']}   — {sbom['format']} SBOM ({sbom['components']} components)")
    if facts["coverage"].get("execution_complete"):
        log(f"  latest → {out.parent.parent / 'latest'}    ·    add `websec-out/` to .gitignore")
    else:
        log(f"  partial attempt retained at {out} (→ {out.parent.parent / 'partial'}); "
            "latest completed scan unchanged")

    # emit the requested machine format on STDOUT (for piping); default 'briefing' emits nothing extra
    if fmt == "sarif":
        print(json.dumps(sarif, indent=2))
    elif fmt == "json":
        print(json.dumps(formats.to_json(ledger, facts, __version__, ts,
                                         run=_run_record(out, facts["coverage"].get("execution_complete"))), indent=2))

    # 6. CI gate — the verdict was computed and RECORDED above, before artifacts were written. This
    # block only reports it and returns the exit code, so the artifact and the exit code cannot
    # disagree.
    if _gate["verdict"] == "incomplete":
        log(f"\n✗ requested security checks did not complete; partial artifacts saved "
            f"(exit {EXIT_INCOMPLETE} — toolchain/coverage, NOT a finding).")
        log("  Your build is not failing because of a vulnerability. See coverage.gaps in "
            "coverage.json for which check did not run.")
        return EXIT_INCOMPLETE
    if _gate["verdict"] == "no-analyzable-source":
        log(f"\n✗ --require-analyzed: source files are present but websec has no analyzer for any "
            f"of them (exit {EXIT_INCOMPLETE} — coverage, NOT a finding).")
        log("  An empty findings list here means NOT CHECKED, not secure. See "
            "coverage.files.unanalyzed_languages for which languages were skipped.")
        return EXIT_INCOMPLETE
    if _gate["verdict"] == "fail":
        log(f"\n✗ --fail-on {args.fail_on}: {_gate['count_at_or_above']} finding(s) at or above threshold"
            + (" (new since baseline)" if diff else "")
            + (f" (in files changed vs {_gate['diff_base']})" if _gate["diff_scoped"] else "")
            + f" — failing the build (exit {EXIT_FINDINGS}).")
        if _gate.get("incomplete"):
            # BOTH conditions hold. Exit 1 (the definite fact) but never let the incompleteness go
            # unsaid: the count above is a floor, and something else may still be hiding.
            log("  ⚠ ALSO incomplete: some requested checks did not run, so this count is a FLOOR, "
                "not a total. See coverage.gaps.")
        return EXIT_FINDINGS
    if _gate["verdict"] == "pass":
        log(f"\n✓ --fail-on {args.fail_on}: no findings at or above threshold"
            + (" (new since baseline)" if diff else "") + ".")
    return EXIT_OK


def cmd_dynamic(args) -> int:
    base = Path(args.out).expanduser().resolve() if args.out else Path.cwd() / "websec-out"
    # Resolve the previous complete run before reserving the dynamic run directory.
    facts_path = (Path(args.facts).expanduser() if args.facts else base / "latest" / "FACTS.json").resolve()
    if not facts_path.is_file():
        _usage_exit(f"error: FACTS.json not found at {facts_path} — run `websec run <repo>` first (or pass --facts)")
    # Validate every argument BEFORE reserving a run directory: a usage error scans nothing, so it
    # must leave nothing behind — an empty attempt under runs/ would read as a failed scan.
    cfg = None
    if args.unauth:
        if not args.target:
            _usage_exit("error: --unauth requires --target")
        if args.probe_writes and not dynamic.is_localhost(args.target):
            _usage_exit("error: --probe-writes is localhost-only (it sends write verbs) — point --target at your sandbox")
    elif args.config:
        cfg = Path(args.config).expanduser().resolve()
        if not cfg.is_file():
            _usage_exit(f"error: config not found: {cfg}")
        config = _json_input(cfg, "--config")
        missing = [k for k in ("target", "roles") if not (isinstance(config, dict) and config.get(k))]
        if missing:
            _usage_exit(f"error: --config {cfg} is missing required field(s): {', '.join(missing)} "
                        "(see dynamic-config.example.json)")
    else:
        _usage_exit("error: provide --config (authenticated cross-tenant) OR --unauth --target (read-only)")
    if not isinstance(_json_input(facts_path, "FACTS.json"), dict):
        _usage_exit(f"error: {facts_path} is not a FACTS.json object")
    try:
        out, ts = _new_run_dir(args.out)
    except (OSError, ValueError) as error:
        print(f"error: cannot reserve output run: {error}", file=sys.stderr)
        return EXIT_USAGE
    dyn: dict = {}

    if args.unauth:
        print(f"websec dynamic — STRICT read-only · UNAUTHENTICATED · GET-only  ·  run {ts}\n")
        dyn = dynamic.run_unauth(args.target, facts_path, out, probe_writes=args.probe_writes)
        u = dyn["unauth_reachability"]
        print(f"  target: {u['target']}  ·  → {u['summary']}")
        if u.get("warning"):
            print(f"\n  {u['warning']}\n")
        for r in u["results"]:
            mark = "🔓" if r["verdict"] == "OPEN-no-auth" else (" ·" if r["verdict"] == "protected" else "  ")
            print(f"    {mark} {str(r['status']):>4}  {r['verdict']:26} {r['path']}")
        ftb = dyn.get("forged_token_bypass", {})
        if ftb:
            print(f"\n  forged-token (unverified-signature) → {ftb['summary']}")
            for r in ftb.get("results", []):
                if r["verdict"] != "rejected":
                    print(f"    · {r['verdict']}  {r['baseline']}→{r['forged']}  {r['method']} {r['path']}  (via {r['via']})")
        if args.probe_writes:
            w = dyn["write_auth_enforcement"]
            print(f"\n  write-verb auth enforcement → {w['summary']}")
            if w.get("warning"):
                print(f"\n  {w['warning']}\n")
            for r in w["results"]:
                print(f"     · {str(r['status']):>4}  {r['verdict']:42} {r['method']} {r['path']}")
    else:
        print(f"websec dynamic — authenticated cross-tenant BOLA (read-only)  ·  run {ts}\n")
        dyn = dynamic.run_dynamic(cfg, facts_path, out)
        ct = dyn.get("cross_tenant_bola", {})
        if ct.get("error"):
            print("  ERROR:", ct["error"])
        else:
            print(f"  agentA {ct['agentA']['email']} (tenant {ct['agentA']['tenant']}) · "
                  f"agentB {ct['agentB']['email']} (tenant {ct['agentB']['tenant']})")
            print(f"  → {ct['summary']}")
        for lk in ct.get("leaks", []):
            print(f"     🚨 LEAK {lk['direction']} {lk['path']} → HTTP {lk['status']}")

    # merge dynamic evidence into the traceable ledger + write the immutable run report
    facts_dict = json.loads(facts_path.read_text(encoding="utf-8"))
    coverage.add_dynamic(facts_dict, dyn)
    # #255: artifacts carry a portable target (its directory name) plus `target_id`, so the recorded
    # target is often not a usable path. The run keeps that recorded identity. It reads a
    # .websec-ignore only from a checkout it can prove is the target: the recorded absolute path
    # (older artifacts), or the working directory when its digest matches `target_id`.
    recorded = str(facts_dict.get("target", "") or "")
    recorded_id = facts_dict.get("target_id") or (privacy.target_id(recorded) if Path(recorded).is_absolute() else "")
    _root = None
    if Path(recorded).is_absolute() and Path(recorded).is_dir():
        _root = Path(recorded)
    elif recorded_id and recorded_id == privacy.target_id(Path.cwd()):
        _root = Path.cwd()
    else:
        print(f"  ⚠ the target recorded in FACTS ({Path(recorded).name or '?'}) is not this working directory; "
              "no .websec-ignore is applied. Run `websec dynamic` from the target checkout to apply it.",
              file=sys.stderr)
    _safe = privacy.Scrubber(_root or recorded or ".", out)
    # The run directory never holds a .websec-ignore, so it stands in for "no ignore file".
    _ignore_root = _root or out
    ledger = findings.build_ledger(facts_dict, None, dyn,
                                   findings.load_suppressions(_ignore_root),
                                   findings.load_acknowledgements(_ignore_root))
    ledger["coverage"] = facts_dict["coverage"]
    ledger["target"] = str(_root) if _root else (Path(recorded).name or recorded)
    if recorded_id:
        ledger["target_id"] = recorded_id
    ledger["build_id"] = ts
    ledger["verification_context"] = {
        "application_id": recorded_id or privacy.target_id(_root or "."),
        "build_id": facts_dict["coverage"].get("analyzed_input_digest", ""),
        "source_digest": facts_dict["coverage"].get("analyzed_input_digest", ""),
    }
    # The dynamic verdict, recorded BEFORE any artifact is written (as `run` does). Its exit status
    # answers what the LIVE checks established. The merged ledger also carries every static finding
    # from FACTS.json, which `websec run` already gated; counting those here made a fully passing
    # dynamic run exit 1 on a static CRITICAL, so the code said "leak" when the probes said "none".
    # Ordering matches `run`: a definite finding outranks "some checks did not complete".
    _dynamic_rows = [f for f in ledger.get("findings", [])
                     if any(isinstance(e, dict) and e.get("layer") == "dynamic"
                            for e in f.get("evidence") or [])]
    _n = baseline.gate_count({"findings": _dynamic_rows}, "critical")
    _incomplete = not (facts_dict.get("coverage") or {}).get("execution_complete")
    _gate = {"command": "dynamic", "threshold": "critical", "scope": "dynamic-evidence",
             "count_at_or_above": _n, "incomplete": _incomplete,
             "static_findings_not_gated": baseline.gate_count(ledger, "critical") - _n,
             "note": ("only findings with dynamic evidence gate here; static findings are gated by "
                      "`websec run --fail-on`")}
    if _n:
        _gate.update(verdict="fail", exit_code=EXIT_FINDINGS,
                     failure_kind="findings+incomplete" if _incomplete else "findings")
    elif _incomplete:
        _gate.update(verdict="incomplete", exit_code=EXIT_INCOMPLETE, failure_kind="incomplete")
    else:
        _gate.update(verdict="pass", exit_code=EXIT_OK, failure_kind=None)
    ledger["gate"] = _gate
    (out / "findings-ledger.json").write_text(_safe.json(ledger), encoding="utf-8")
    (out / "CONSTITUTION.md").write_text(_safe.text(constitution.render(constitution.build(facts_dict, ledger))), encoding="utf-8")
    (out / "REPORT.md").write_text(
        report.render(facts_dict, {"available": [], "missing": []}, [], None, [], ts, ledger), encoding="utf-8")
    print(f"\n  ledger: {ledger['total']} finding(s) · {ledger['by_severity']} · confidence {ledger['by_confidence']}")

    # self-improving calibration: dynamic is an oracle — fold this run's CONFIRMED results
    # (executed-unauth / auth-enforced / cross-tenant leak) into the user-global local overlay
    samples = calibration.samples_from_dynamic(dyn)
    rec = calibration.record_samples(samples) if samples else None
    if rec:
        nr = sum(1 for s in samples if s["is_real"])
        print(f"  calibration: folded {len(samples)} confirmed sample(s) ({nr} real / {len(samples) - nr} FP) "
              f"into your local overlay → {rec['meta']['samples']} total; confidence now personalizes to your apps")

    recon.write_facts(_safe.obj(facts_dict), out / "FACTS.json")
    (out / "coverage.json").write_text(_safe.json(facts_dict.get("coverage", {})), encoding="utf-8")
    if (facts_dict.get("coverage") or {}).get("execution_complete"):
        _publish_run(out)
    else:
        _publish_run(out, "partial")
    print(f"  ✓ run {ts} saved (immutable): {out}")
    if _gate["static_findings_not_gated"]:
        print(f"  ⓘ {_gate['static_findings_not_gated']} static CRITICAL finding(s) are in the merged "
              "ledger but do not set this exit code; `websec run --fail-on critical` gates them.")
    if _gate["verdict"] == "fail":
        print(f"  ✗ {_n} CRITICAL finding(s) with dynamic evidence (exit {EXIT_FINDINGS}).")
        if _incomplete:
            print("  ⚠ ALSO incomplete: some requested checks did not complete, so this count is a "
                  "FLOOR, not a total; latest completed scan unchanged. See coverage.gaps.",
                  file=sys.stderr)
        return EXIT_FINDINGS
    if _incomplete:
        print(f"  Requested checks incomplete; latest completed scan unchanged "
              f"(exit {EXIT_INCOMPLETE} — toolchain/coverage, NOT a finding).")
        return EXIT_INCOMPLETE
    return EXIT_OK


def cmd_mcp(args) -> int:
    from . import mcp_server
    if getattr(args, "http", False):
        try:
            return mcp_server.serve_http(args.host, args.port, allowed_roots=getattr(args, "allow_root", None))
        except (ValueError, OSError) as error:
            print(f"error: {error}", file=sys.stderr)
            return EXIT_USAGE
    return mcp_server.serve()


def _load_json_artifact(path: str):
    from .extractors.base import read_artifact
    return json.loads(read_artifact(Path(path).expanduser()))


def cmd_repair_verify(args) -> int:
    """Validate supplied test evidence; never execute commands from artifacts."""
    from . import repairs
    try:
        plans = _load_json_artifact(args.plan)
        if isinstance(plans, list):
            selected = [p for p in plans if isinstance(p, dict) and p.get("plan_id") == args.plan_id]
            if args.plan_id is None and len(plans) == 1:
                selected = plans
            if len(selected) != 1:
                raise ValueError("select exactly one repair plan with --plan-id")
            plan = selected[0]
        else:
            plan = plans
        record = _load_json_artifact(args.record)
        rerun = _load_json_artifact(args.rerun)
        if not all(isinstance(data, dict) for data in (plan, record, rerun)):
            raise ValueError("plan, verification record and rerun must be JSON objects")
        result = repairs.validate_verification(plan, record, rerun, rerun.get("coverage") or {},
                                               evidence_root=Path(args.evidence_root).expanduser())
    except (OSError, ValueError, TypeError) as error:
        result = {"accepted": False, "state": "verification-rejected", "errors": [str(error)],
                  "tests_executed_by_websec": False}
    # The bound original/target repair evidence is the strongest thing websec produces, and it used
    # to exist only on stdout and as an exit code — nothing durable, nothing an assessor could read
    # later. `--out` persists it; _emit_json_result opens with "x", so a result can never overwrite
    # an input or prior evidence.
    result.setdefault("tests_executed_by_websec", False)
    result["verified_at"] = _now_stamp()
    try:
        _emit_json_result(result, getattr(args, "out", None))
    except FileExistsError:
        print(json.dumps(result, indent=2))
        print(f"\nrefusing to overwrite existing evidence at {args.out}", file=sys.stderr)
        return EXIT_USAGE
    return 0 if result.get("accepted") else 2


def _emit_json_result(result: dict, output: str | None = None) -> None:
    content = json.dumps(result, indent=2)
    if output:
        destination = Path(output).expanduser()
        destination.parent.mkdir(parents=True, exist_ok=True)
        # An explicit analysis result must never overwrite an input or prior evidence.
        with destination.open("x", encoding="utf-8") as stream:
            stream.write(content + "\n")
    print(content)


def cmd_gate(args) -> int:
    """Fast, scoped pass/fail for inside the agent loop. Writes nothing; never advances a baseline."""
    from . import gate as _gate
    target = Path(args.target).expanduser().resolve()
    if not target.is_dir():
        print(f"error: target is not a directory: {target}", file=sys.stderr)
        return EXIT_USAGE

    scope_source = "explicit"
    scope_truncated = False
    paths = list(getattr(args, "only", None) or [])
    if not paths:
        discovered = _gate.working_tree_paths(target)
        paths, scope_source = discovered["paths"], discovered["source"]
        scope_truncated = discovered.get("truncated", False)
        if _gate.scope_undetermined(discovered):
            # Not a pass: the gate could not determine what to analyze, so it never answered the
            # question. This is the INCOMPLETE class (the check did not run), not the usage class
            # (the invocation was fine) — so it is 3 under the split contract, where it used to
            # share 2 with genuine argument errors.
            print(f"error: {discovered.get('note', 'changed-file scope unavailable')}",
                  file=sys.stderr)
            return EXIT_INCOMPLETE
        if not paths:
            # Nothing changed is a PASS, but say which question was answered.
            clean_result = {
                "tool": "websec-validator",
                "command": "gate",
                "passed": True,
                "threshold": str(getattr(args, "fail_on", "medium") or "medium").lower(),
                "min_confidence": str(getattr(args, "min_confidence", "low") or "low").lower(),
                "execution_complete": True,
                "execution_errors": [],
                "blocking_count": 0,
                "total_findings": 0,
                "analyzed": [],
                "matched": [],
                "missed": [],
                "findings": [],
                "outside_scope_count": 0,
                "outside_scope": [],
                "acknowledged_count": 0,
                "acknowledged": [],
                "scope_source": scope_source,
                "scope_note": discovered.get("note", ""),
                "reason": "no changed files to analyze",
            }
            if getattr(args, "format", "text") == "json":
                print(_gate.to_json(clean_result))
            else:
                print(_gate.render_text(clean_result))
            return 0

    result = _gate.evaluate(target, paths, args.fail_on, version=__version__,
                            scope_source=scope_source,
                            min_confidence=getattr(args, "min_confidence", "low"),
                            excludes=getattr(args, "exclude", None), scope_truncated=scope_truncated)

    # --fail-on-missed is applied HERE, not inside verdict(): `verdict` answers "are there blocking
    # findings in what was analyzed", and a path that was never analyzed produced no finding to
    # judge. Folding it in would conflate "found nothing" with "looked at nothing" inside the very
    # function whose job is to keep them apart. The JSON `passed` value stays the verdict's.
    if getattr(args, "format", "text") == "json":
        print(_gate.to_json(result))
    else:
        print(_gate.render_text(result))
    if result.get("execution_complete") is False and not result.get("blocking_count"):
        return EXIT_INCOMPLETE
    if result["passed"] and result.get("missed") and getattr(args, "fail_on_missed", False):
        print(f"websec gate: --fail-on-missed — {len(result['missed'])} requested path(s) were never "
              "analyzed; refusing to report this as a pass.", file=sys.stderr)
        return EXIT_FINDINGS
    # 1 = blocking findings; 2 = usage/target error; 3 = the gate could not determine its scope.
    # A harness can tell a FAILED check from a BROKEN one and must never treat a crash as a pass.
    return EXIT_OK if result["passed"] else EXIT_FINDINGS


def cmd_attest(args) -> int:
    """Project EXISTING run artifacts into an evidence table. Computes nothing, asserts nothing."""
    from . import attest as _attest, _hooks_store as _hooks
    run_dir = Path(args.run).expanduser().resolve() if getattr(args, "run", None) else None
    if run_dir is None:
        # `_publish_run` points <out>/latest at the newest COMPLETED run; nothing else is a default.
        # This used to look for <out>/runs/latest (which never exists) and fall back to the
        # alphabetically-last run directory — possibly a partial attempt that `latest` exists
        # precisely to keep out of view. An explicit --run still attests any run, partial included.
        out_root = Path(getattr(args, "out", None) or "./websec-out").expanduser().resolve()
        latest = out_root / "latest"
        if latest.is_dir():
            run_dir = latest.resolve()
        elif (out_root / "runs").is_dir() and any((out_root / "runs").iterdir()):
            print(f"error: no completed run is published under {out_root} (no `latest` pointer); "
                  f"{out_root / 'runs'} holds only unpublished, possibly partial attempts. "
                  "Pass --run <dir> to attest one deliberately.", file=sys.stderr)
            return EXIT_INCOMPLETE
    if run_dir is None or not run_dir.is_dir():
        print("error: no run directory found; pass --run <dir> or run `websec run` first",
              file=sys.stderr)
        return EXIT_USAGE
    if not (run_dir / "findings-ledger.json").is_file():
        print(f"error: {run_dir} does not look like a websec run (no findings-ledger.json)",
              file=sys.stderr)
        return EXIT_USAGE

    repo_arg = getattr(args, "repo", None)
    if not repo_arg:
        try:
            _led = json.loads((run_dir / "findings-ledger.json").read_text(encoding="utf-8"))
            _rec_target = _led.get("target")
            if isinstance(_rec_target, str) and _rec_target and Path(_rec_target).is_dir():
                repo_arg = _rec_target
        except (OSError, ValueError):
            pass
    bypasses = _hooks.read_bypasses(Path(repo_arg or ".").expanduser())
    result = _attest.build(run_dir, bypasses=bypasses)
    fmt = getattr(args, "format", "text")
    if fmt == "json":
        print(json.dumps(result, indent=2))
    elif fmt == "in-toto":
        print(json.dumps(_attest.to_in_toto(result), indent=2))
    else:
        print(_attest.render_text(result))
    # Always 0. This command reports; it does not judge, so there is no failure to signal.
    return 0


def cmd_capabilities(args) -> int:
    from .extractors.profiles import capabilities
    from . import fixprompt as _fixprompt
    # The disposition policy ships here rather than only in code so it can be read, quoted and
    # ARGUED WITH: a consumer who disagrees that a class is agent-fixable can see the exact rule
    # and the verification that justified it, instead of inferring it from behavior.
    _emit_json_result({**capabilities(), "disposition_policy": _fixprompt.disposition_catalog()})
    return 0


def cmd_demo(args) -> int:
    """Run a real pass against a bundled sample so the output can be seen before adopting."""
    from . import demo as _demo
    return _demo.run()


def cmd_explain(args) -> int:
    """What an attack class means, how to confirm it, and what its number is worth."""
    from . import explain as _explain
    if getattr(args, "list", False):
        if getattr(args, "format", "text") == "json":
            _emit_json_result({"attack_classes": _explain.classes()})
        else:
            for name in _explain.classes():
                print(name)
        return 0
    if not getattr(args, "term", None):
        print("error: give an attack class or CWE id, or --list", file=sys.stderr)
        return EXIT_USAGE
    info = _explain.describe(args.term)
    if getattr(args, "format", "text") == "json":
        _emit_json_result(info)
        return 0 if info.get("ok") else 2
    print(_explain.render(info))
    return 0 if info.get("ok") else 2


def cmd_feedback(args) -> int:
    """Record an operator verdict on detector correctness. Local, offline, redacted."""
    import sys
    fb = feedback

    if args.verdict == "false-negative":
        # No fingerprint and no ledger: the report is that nothing was produced. Gating
        # this on a findings ledger would require the artifact whose absence is the point.
        if args.fingerprint:
            print("--fingerprint does not apply to --verdict false-negative", file=sys.stderr)
            return EXIT_USAGE
        try:
            record = fb.build_missed_record(
                attack_class=getattr(args, "attack_class", "") or "", reason=args.reason,
                file_extension=getattr(args, "file_extension", "") or "")
            destination = _default_out(Path.cwd(), args.out) / fb.FEEDBACK_FILENAME
            fb.append(destination, record)
        except (fb.FeedbackError, OSError) as exc:
            print(str(exc), file=sys.stderr)
            return 2
        url = fb.issue_url(record)
        if getattr(args, "format", None) == "json":
            _emit_json_result({"recorded": str(destination), "record": record, "issue_url": url})
        else:
            print(f"recorded false-negative for {record['missed']['attack_class']} → {destination}")
            print("\nnothing was sent. To report it upstream, open:")
            print(f"  {url}")
        return 0

    ledger_path = (Path(args.ledger).expanduser() if args.ledger
                   else Path(args.out or "websec-out") / "latest" / "findings-ledger.json").resolve()
    if not ledger_path.is_file():
        print(f"no ledger at {ledger_path}; run a scan first or pass --ledger", file=sys.stderr)
        return 2
    try:
        ledger = json.loads(ledger_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(f"cannot read {ledger_path}: {exc}", file=sys.stderr)
        return 2

    envelope = {}
    envelope_path = ledger_path.parent / "findings.envelope.json"
    if envelope_path.is_file():
        try:
            envelope = json.loads(envelope_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            envelope = {}
    run_id = envelope.get("generated") or ledger_path.parent.name

    try:
        finding = fb.find_finding(ledger, args.fingerprint)
        record = fb.build_record(
            finding, verdict=args.verdict, reason=args.reason, envelope=envelope,
            run_id=run_id, expected_severity=args.expected_severity or "",
            include_snippet=bool(args.include_snippet))
    except fb.FeedbackError as exc:
        print(str(exc), file=sys.stderr)
        return 2

    # --include-snippet can carry route, path and evidence prose out of the repository,
    # so it is never applied silently: the operator sees the exact record and confirms.
    # Fail closed when nobody can answer (CI), rather than defaulting to disclosure.
    if args.include_snippet and not args.yes:
        if not sys.stdin.isatty():
            print("--include-snippet needs --yes when stdin is not a terminal", file=sys.stderr)
            return 2
        print("This record will be written and included in the issue link:\n")
        print(json.dumps(record, indent=2, sort_keys=True))
        if input("\ninclude this context? [y/N] ").strip().lower() not in ("y", "yes"):
            print("aborted; nothing written", file=sys.stderr)
            return 2

    try:
        destination = _default_out(Path.cwd(), args.out) / fb.FEEDBACK_FILENAME
        fb.append(destination, record)
    except (fb.FeedbackError, OSError) as exc:
        print(f"cannot record feedback: {exc}", file=sys.stderr)
        return 2

    # A false-positive report is the ONE verdict that is also a calibration label (is_real=False).
    # It is stored as a PENDING CANDIDATE, never as a measured sample: an operator's verdict is
    # evidence, not proof, and a wrong label would lower P(real) for that bucket on every future
    # run of every project, permanently (bug-212). Promotion requires `calibrate --accept`.
    candidate = None
    if record.get("verdict") == "false-positive":
        _cov = {}
        _cov_path = ledger_path.parent / "coverage.json"
        if _cov_path.is_file():
            try:
                _cov = json.loads(_cov_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                _cov = {}
        candidate = calibration.record_candidate(
            record, detector_revision=_cov.get("detector_revision", ""),
            analyzed_input_digest=_cov.get("analyzed_input_digest", ""))

    url = fb.issue_url(record)
    if getattr(args, "format", None) == "json":
        _emit_json_result({"recorded": str(destination), "record": record, "issue_url": url,
                           **({"calibration_candidate": candidate} if candidate else {})})
    else:
        print(f"recorded {record['verdict']} for {record['finding'].get('fingerprint')} "
              f"({record['redaction']}) → {destination}")
        if candidate:
            print(f"\ncalibration candidate {candidate['candidate_id']} queued for review "
                  f"({candidate['attack_class']}|{candidate['confidence']}). No probability changed: "
                  "review it with `websec calibrate --review`, then\n"
                  f"  websec calibrate --accept {candidate['candidate_id']} --reason \"<why it is wrong>\"")
        print("\nnothing was sent. To report it upstream, open:")
        print(f"  {url}")
        print("\nTo silence this finding locally instead, add a `fingerprint:` line "
              "to .websec-ignore — feedback does not suppress.")
    return 0


def cmd_intel(args) -> int:
    from . import intel
    try:
        if args.action == "refresh":
            result = intel.refresh(args.cache_dir)
            code = 0 if (result.get("last_refresh") or {}).get("outcome") == "success" else 2
        elif args.action == "status":
            result, code = intel.status(args.cache_dir), 0
        else:
            ledger = _load_json_artifact(args.ledger)
            if (not isinstance(ledger, dict) or not isinstance(ledger.get("findings"), list)
                    or not all(isinstance(row, dict) for row in ledger["findings"])):
                raise ValueError("ledger must be a JSON object containing a findings list")
            result = intel.reassess(ledger, args.cache_dir)
            code = 0 if result["intel"].get("freshness") == "fresh" and not result.get("blocked_findings") else 2
        _emit_json_result(result, getattr(args, "out", None))
        return code
    except (OSError, ValueError, TypeError) as error:
        print(json.dumps({"error": str(error)}, indent=2))
        return 2


def cmd_research(args) -> int:
    from . import research
    try:
        if args.action == "example":
            result, code = research.example(), 0
        elif args.action == "catalog":
            result, code = research.catalog(), 0
        elif getattr(args, "suite", None):
            if args.cases is not None:
                raise ValueError("--cases requires --proposal and cannot be used with --suite")
            result = research.evaluate_suite(args.suite)
            code = 0 if result.get("promotion_eligible") else 2
        else:
            document = _load_json_artifact(args.proposal)
            if args.cases is not None:
                proposal, cases = document, _load_json_artifact(args.cases)
            elif isinstance(document, dict):
                proposal, cases = document.get("proposal"), document.get("cases")
            else:
                raise ValueError("supply a proposal/cases bundle or --cases JSON")
            if not isinstance(proposal, dict) or not isinstance(cases, list):
                raise ValueError("proposal must be an object and cases must be an array")
            result = research.evaluate(proposal, cases)
            code = 0 if result.get("promotion_eligible") else 2
        _emit_json_result(result, args.out)
        return code
    except (OSError, ValueError, TypeError) as error:
        print(json.dumps({"error": str(error)}, indent=2))
        return 2


def cmd_hooks(args) -> int:
    from . import _hooks_store as _hooks
    path = Path(args.path).expanduser() if getattr(args, "path", None) else Path(".")
    try:
        if getattr(args, "agent", False):
            # The AGENT-LOOP hook is a different animal from the git guardrail: it edits a
            # STRUCTURED settings.json rather than appending shell text, and it runs per edit
            # instead of per commit/push.
            if args.action == "install":
                result = _hooks.install_agent_hook(path)
                if not result.get("ok"):
                    print(f"error: {result.get('error')}", file=sys.stderr)
                    return 2
                from . import agenthook as _agenthook
                print(f"{result['action']} PostToolUse gate ({result['matcher']}) in {result['path']}")
                print("  runs `websec gate` on each file the agent writes; blocks the loop on a "
                      f"finding at or above {_agenthook.effective_fail_on().upper()} so the agent "
                      "can fix it immediately.")
                print("  threshold: WEBSEC_GATE_FAIL_ON as seen by the AGENT's environment at each "
                      f"run (default {_agenthook.DEFAULT_FAIL_ON}); the value above is this shell's.")
                print("  NOTE: this is developer ergonomics, not a compliance control. Settings "
                      "files are editable, so only managed policy settings are unbypassable.")
            elif args.action == "uninstall":
                result = _hooks.install_agent_hook(path, uninstall=True)
                if not result.get("ok"):
                    print(f"error: {result.get('error')}", file=sys.stderr)
                    return 2
                print(f"{result['action']} agent hook in {result['path']}")
            else:
                print(json.dumps(_hooks.agent_hook_status(path), indent=2))
            return 0
        if args.action == "install":
            print(_hooks.install(path, pre_push=args.pre_push))
        elif args.action == "uninstall":
            print(_hooks.uninstall(path))
        else:  # status
            print(_hooks.status(path))
    except RuntimeError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    return 0


def cmd_install(args) -> int:
    from . import install as _install
    project_dir = Path(args.project_dir).expanduser() if args.project_dir else Path(".")
    if not args.user and not project_dir.is_dir():
        print(f"error: project directory not found: {project_dir}", file=sys.stderr)
        return 2
    if args.host == "status":
        try:
            print(_install.status(project_dir=project_dir, user=args.user))
            return 0
        except (ValueError, OSError) as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
    try:
        msg = _install.install(args.host, project_dir=project_dir, user=args.user,
                               uninstall=args.uninstall)
    except (ValueError, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    print(msg)
    return 0


def cmd_proof(args) -> int:
    from importlib import resources
    corpus_path = (Path(args.corpus).expanduser().resolve() if args.corpus
                   else Path(str(resources.files("websec_validator").joinpath("corpus.json"))))
    workdir = (Path(args.workdir).expanduser().resolve() if args.workdir
               else Path.home() / ".cache" / "websec-corpus")
    print(f"websec proof — recon coverage vs vuln-app corpus\n  corpus:  {corpus_path}\n  workdir: {workdir}\n")
    try:
        res = proof.run_proof(corpus_path, workdir)
    except (OSError, ValueError, TypeError) as error:
        print(f"  Proof could not complete: {type(error).__name__}: {error}")
        return 2
    for row in res["results"]:
        revision = row.get("revision_status", "unreported")
        actual = row.get("actual_revision")
        print(f"  {row['name']:12} — {row.get('status', 'unknown')} · revision {revision}" + (f" ({actual})" if actual else ""))
        if row.get("status") == "analyzed":
            print(f"    execution: {'complete' if row.get('execution_complete') is True else 'incomplete'} · "
                  f"{row.get('passed', 0)}/{row.get('total', 0)} evaluated checks · "
                  f"{row.get('unknown_checks', 0)} unknown checks · {row.get('unknown_labels', 0)} unknown truth labels")
        for check in row.get("checks", []):
            marker = "?" if check.get("pass") is None else "✓" if check["pass"] else "✗"
            print(f"       {marker} {check['check']:22} got={check.get('got')}")
        for error in row.get("execution_errors", []):
            print(f"       incomplete: {error}")
    aggregate = res["aggregate"]
    analyzed = aggregate.get("analyzed_apps", 0)
    completed = aggregate.get("completed_apps", sum(row.get("status") == "analyzed" and row.get("execution_complete") is True for row in res["results"]))
    incomplete = aggregate.get("incomplete_apps", analyzed - completed)
    unavailable = aggregate.get("unavailable_apps", aggregate["apps"] - analyzed)
    print(f"\n  Evaluated recon-check coverage: {aggregate.get('overall_coverage')} "
          f"({aggregate['checks_passed']}/{aggregate['checks_total']} evaluated checks)")
    print(f"  Applications: {completed} completed · {incomplete} incomplete · {unavailable} unavailable "
          f"({analyzed} analyzed / {aggregate['apps']} requested)")
    print(f"  Unknown: {aggregate.get('unknown_checks', 0)} checks · {aggregate.get('unknown_labels', 0)} truth labels "
          "(excluded from calibration; not false labels)")
    print("  NOTE: Recon surface checks are a proxy, not vulnerability precision or agent-lift evidence.")
    if incomplete or unavailable or aggregate.get("unknown_checks", 0) or not aggregate["checks_total"]:
        return 2
    return 1 if aggregate.get("failed_checks", aggregate["checks_total"] - aggregate["checks_passed"]) else 0


def cmd_calibrate(args) -> int:
    """Fit confidence calibration: run the recon ledger against the labeled vuln corpus,
    measure how often each (attack_class, label) bucket is a real documented vuln, and
    write calibration.json (shipped + applied at runtime by findings.build_ledger)."""
    from importlib import resources

    # --review / --accept / --reject: the human gate between an operator's false-positive report and
    # a measured probability. Nothing else may promote a candidate; `record_samples`' evidence bar is
    # enforced on the far side of --accept, so there is no weaker second door into a cell.
    if getattr(args, "review", False) or getattr(args, "accept", None) or getattr(args, "reject", None):
        from . import coverage as _coverage
        revision = _coverage.detector_revision()
        if getattr(args, "review", False):
            rows = calibration.candidates(revision)
            if getattr(args, "format", None) == "json":
                _emit_json_result({"detector_revision": revision, "candidates": rows})
                return 0
            if not rows:
                print("no pending calibration candidates. `websec feedback --verdict false-positive` "
                      "queues one; nothing else changes a measured probability.")
                return 0
            table = calibration.load()
            print(f"{len(rows)} pending candidate(s) — none is counted until accepted:\n")
            for row in rows:
                est = calibration.apply(row["attack_class"], row["confidence"], table)
                flag = "  [STALE — detector changed since it was reported]" if row["stale"] else ""
                print(f"  {row['candidate_id']}  {row['attack_class']}|{row['confidence']}"
                      f"   bucket now p={est['p']} (n={est['n']}, {est['basis']}){flag}")
                print(f"      reported {row.get('recorded') or 'unknown date'}: {row.get('reason', '')[:100]}")
            print("\nAccepting records is_real=False for that bucket and is permanent across every "
                  "project on this machine:\n  websec calibrate --accept <id> --reason \"<why it is "
                  "wrong>\"\n  websec calibrate --reject <id>")
            return 0
        target = getattr(args, "accept", None) or getattr(args, "reject", None)
        result = calibration.review_candidate(
            target, accept=bool(getattr(args, "accept", None)),
            reason=getattr(args, "reason", "") or "", current_revision=revision)
        if not result["ok"]:
            print(f"error: {result['error']}", file=sys.stderr)
            return 2
        row = result["candidate"]
        if getattr(args, "format", None) == "json":
            _emit_json_result({"candidate": row, 'score': result.get('score')})
            return 0
        if row["state"] == "accepted":
            print(f"accepted {row['candidate_id']}: recorded one is_real=False sample for "
                  f"{row['attack_class']}|{row['confidence']} in {calibration.LOCAL_PATH}.")
            est = calibration.apply(row["attack_class"], row["confidence"], calibration.load())
            print(f"  bucket now p={est['p']} ci={est['ci']} n={est['n']} basis={est['basis']}")
            score = result.get('score')
            if score:
                print(f"  Local-evidence Brier {score['brier']} on {score['n']} label(s); reported, not optimized.")
        else:
            print(f"rejected {row['candidate_id']}: discarded, no probability changed.")
        return 0

    # --synthetic: score the authored paired fixtures. Written to its OWN file and never merged:
    # a pair measures whether a rule still handles what it was built to handle, which is regression
    # evidence, not the rate at which a finding in real code is a real vulnerability.
    if getattr(args, "synthetic", False):
        from . import synthetic as _syn
        pairs = _syn.load_pairs(getattr(args, "pairs", None))
        if not pairs:
            print("websec calibrate --synthetic: no pair manifest found.", file=sys.stderr)
            return 2
        res = _syn.evaluate(pairs)
        table = calibration.fit_synthetic(res["labels"])
        dest = calibration.write_synthetic(table)
        if getattr(args, "format", None) == "json":
            _emit_json_result({"written": str(dest), "table": table, "errors": res["errors"]})
            return 0
        agg = table["by_label"]
        print(f"websec calibrate --synthetic: scored {res['pairs']} pair(s) → {len(res['labels'])} "
              f"label(s), {len(res['errors'])} error(s) → {dest}")
        for key, cell in sorted(table["by_class_label"].items()):
            print(f"    {key:28} {cell['k']}/{cell['n']} correct · p={cell['p']} · 95% CI {cell['ci']}")
        for key, cell in sorted(agg.items()):
            print(f"    {key + ' (aggregate)':28} {cell['k']}/{cell['n']} · p={cell['p']} · 95% CI {cell['ci']}")
        for err in res["errors"]:
            print(f"    ! {err.get('pair')}: {err.get('error')}")
        score = table['meta'].get('score')
        if score:
            print(f"  Authored-pair Brier {score['brier']} on {score['n']} label(s); reported, not optimized.")
        print(f"\n  {calibration.SYNTHETIC_CAVEAT}")
        print("  This table is NOT merged into P(real); `websec explain <class>` reports it separately.")
        return 0

    # --claimspec: export the calibration the runtime actually uses (shipped table + your local
    # overlay, merged) as a claimspec v1 `calibration` document — the Guard-family shared format,
    # so another tool can read websec's P(real) table with its caveat, floor, backoff and
    # labeled fallback intact. Additive: the internal calibration.json shape is unchanged.
    if getattr(args, "claimspec", None):
        table = calibration.load()
        if not table:
            print("websec calibrate --claimspec: no calibration table is available (neither the shipped "
                  "table nor a local overlay loaded). Nothing to export.")
            return 2
        try:
            doc = calibration.to_claimspec(table)
        except ValueError as e:
            _usage_exit(f"error: --claimspec refused to export a non-reproducible table: {e}")
        text = json.dumps(doc, indent=2) + "\n"
        if args.claimspec == "-":
            sys.stdout.write(text)
            return 0
        dest = Path(args.claimspec).expanduser().resolve()
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf-8")
        cells = len(doc["buckets"])
        print(f"websec calibrate --claimspec: wrote {dest} — source.kind={doc['source']['kind']}, "
              f"evidenceStatus={doc['source']['evidenceStatus']}, {cells} primary cell(s), "
              f"minN={doc['minN']}.")
        return 0

    # --ingest-dast: close the loop with a REAL scan — ZAP alerts (numeric pluginid) confirm websec's
    # DAST-predictable findings (§4b); only explicit `checks[]` rows refute. Folds the verdicts into
    # your local overlay. Needs the ledger.
    if getattr(args, "ingest_dast", None):
        from . import dast_ingest
        rpt = Path(args.ingest_dast).expanduser().resolve()
        led_path = Path(args.ledger).expanduser().resolve() if getattr(args, "ledger", None) else None
        if not rpt.is_file():
            _usage_exit(f"error: --ingest-dast report not found: {rpt}")
        if not led_path or not led_path.is_file():
            _usage_exit("error: --ingest-dast needs --ledger <findings-ledger.json> to match against")
        report, ledger = _json_input(rpt, "--ingest-dast report"), _json_input(led_path, "--ledger")
        res = dast_ingest.derive_labels(ledger, report)
        if not res["labels"]:
            print("websec calibrate --ingest-dast: no DAST-predictable findings in the ledger matched "
                  f"the scan (blind-spot findings skipped: {res['skipped_blind']}). Nothing to fold.")
            return 2
        rec = calibration.record_samples(res["labels"])
        if not rec:
            _usage_exit("error: nothing ingested (local overlay not writable)")
        nc, nr, nu = len(res["confirmed"]), len(res["refuted"]), len(res.get("unjudged", []))
        print(f"websec calibrate --ingest-dast: the scan CONFIRMED {nc} finding(s) and REFUTED {nr} "
              f"(explicit location-scoped negative evidence); {nu} left UNJUDGED (this scan shows no "
              f"evidence it ran those rules — e.g. a passive-only baseline cannot test SQLi, so its "
              f"silence proves nothing); {res['skipped_blind']} blind-spot finding(s) unscored. "
              f"Folded {len(res['labels'])} sample(s) into {calibration.LOCAL_PATH} → "
              f"{rec['meta']['samples']} total; P(real) now personalizes to your app.")
        score = rec['meta'].get('score')
        if score:
            print(f"  Local-evidence Brier {score['brier']} on {score['n']} label(s); reported, not optimized.")
        return 0

    # --ingest: fold a hand-labeled findings file into your LOCAL overlay (the manual real-repo path)
    if getattr(args, "ingest", None):
        src = Path(args.ingest).expanduser().resolve()
        if not src.is_file():
            _usage_exit(f"error: --ingest file not found: {src}")
        data = _json_input(src, "--ingest file")
        rows = data.get("findings", data) if isinstance(data, dict) else data
        labeled = [{**r, "attack_class": r.get("attack_class", ""), "confidence": r.get("confidence", "MEDIUM"),
                    "is_real": r.get("is_real") if isinstance(r.get("is_real"), bool) else None}
                   for r in rows if isinstance(r, dict)]
        rec = calibration.record_samples(labeled)
        if not rec:
            _usage_exit("error: nothing ingested (empty file, or local overlay not writable)")
        verified = [s for s in labeled if s.get("evidence_verified") is True and s.get("sample_id")
                    and isinstance(s.get("provenance"), dict) and isinstance(s.get("is_real"), bool)]
        if not verified:
            print(f"websec calibrate --ingest: {len(labeled)} unverified/unknown rows retained for review; no measured samples added.")
            return 2
        nr = sum(1 for s in verified if s["is_real"] is True)
        print(f"websec calibrate --ingest: processed {len(verified)} evidence-backed sample(s) "
              f"({nr} real / {len(verified) - nr} FP) into {calibration.LOCAL_PATH} → {rec['meta']['samples']} total.")
        score = rec['meta'].get('score')
        if score:
            print(f"  Local-evidence Brier {score['brier']} on {score['n']} label(s); reported, not optimized.")
        return 0

    corpus_path = (Path(args.corpus).expanduser().resolve() if args.corpus
                   else Path(str(resources.files("websec_validator").joinpath("corpus.json"))))
    workdir = (Path(args.workdir).expanduser().resolve() if args.workdir
               else Path.home() / ".cache" / "websec-corpus")
    out_path = (Path(args.out).expanduser().resolve() if args.out
                else Path(calibration.__file__).resolve().parent / "calibration.json")
    corpus = json.loads(corpus_path.read_text(encoding="utf-8"))
    workdir.mkdir(parents=True, exist_ok=True)
    print("websec calibrate — fitting confidence against the labeled vuln corpus")
    print(f"  corpus:  {corpus_path}\n  workdir: {workdir}\n  out:     {out_path}\n")

    labeled, used = [], []
    for entry in corpus:
        truth = entry.get("truth")
        if not truth:
            print(f"  {entry['name']:12} — no truth block, skipped")
            continue
        repo = proof._ensure_repo(entry, workdir)
        if not repo:
            print(f"  {entry['name']:12} — unavailable (clone failed / no local_path)")
            continue
        try:
            facts = recon.build_facts(repo, __version__)
            ledger = findings.build_ledger(facts, None, None, [])
        except Exception as e:
            print(f"  {entry['name']:12} — recon/ledger error: {e}")
            continue
        n_real = 0
        for f in ledger["findings"]:
            real = calibration.is_real(f.get("attack_class", ""), f.get("location", ""), truth)
            labeled.append({"attack_class": f.get("attack_class", ""),
                            "confidence": f["confidence"], "is_real": real})
            n_real += int(real is True)
        used.append(entry["name"])
        print(f"  {entry['name']:12} {len(ledger['findings'])} findings · {n_real} matched a documented vuln")

    if not labeled:
        # Nothing was measured: the requested check did not complete. That is exit 3, not the
        # "findings" code 1 — a CI step must not read an uncloned corpus as a gate failure.
        print("\n  no labeled findings produced — is the corpus cloned? (needs network on first run)")
        return 3

    # A class is RESEARCHED only when EVERY truth entry has an explicit reviewed label. Appearing in
    # corpus.json is not research: the historical entries are class-level wildcards
    # (location_contains "*") with is_real null, which cannot separate a real vulnerability from a
    # false positive within the same class. Publishing a class-specific cell on that basis would
    # assert a precision the labels do not support; an unreviewed class falls back to the label
    # tier, which is wider and honest. See calibration.reviewed_classes.
    researched = calibration.reviewed_classes(corpus)
    unreviewed = ({t.get("class") for entry in corpus for t in (entry.get("truth") or [])}
                  - researched)
    if unreviewed:
        print(f"  unreviewed classes (fall back to the label tier, no class-specific cell): "
              f"{', '.join(sorted(c for c in unreviewed if c))}")
    table = calibration.fit(labeled, used, researched)
    print(f"  calibration labels: {table['meta']['n_total']} scored · {table['meta'].get('n_unknown', 0)} unknown")
    if not table["meta"]["n_total"]:
        print("No verified corpus labels matched; calibration was not replaced.")
        return 2
    out_path.write_text(json.dumps(table, indent=2) + "\n", encoding="utf-8")
    print(f"\n  fitted {table['meta']['n_total']} findings across {len(used)} app(s) → {out_path}")
    for k, v in table["by_label"].items():
        print(f"    {k:7} {v['k']}/{v['n']} real · p={v['p']} · 95% CI {v['ci']}")
    # Strictly proper scoring rule, reported not optimized (calibration.SCORING_RULE).
    score = calibration.brier(labeled, table)
    if score:
        print(f"\n  Brier {score['brier']} on {score['n']} label(s) "
              f"(lower better; a constant 0.5 scores {score['reference']['always_0.5']}).")
        print(f"  Fitting objective: {score['rule']}.")
    print(f"\n  NOTE: {table['meta']['caveat']}.")
    print("  Per-finding estimates carry n + basis; wide CI / basis=prior ⇒ trust the debate, not the number.")
    return 0


def _which(b):
    import shutil
    return shutil.which(b)


def _print_facts_summary(facts: dict, log=print) -> None:
    st = facts.get("stack", {})
    rt = facts.get("routes", {})
    tg = rt.get("targeting", {})
    log(f"  stack:    {', '.join(st.get('languages', [])) or '?'}  ·  "
        f"frameworks: {', '.join(st.get('frameworks', [])) or '?'}  ·  "
        f"datastores: {', '.join(st.get('datastores', [])) or '?'}")
    log(f"  auth:     {facts.get('auth', {}).get('scheme', '?')}")
    tc = facts.get("tenant", {}).get("candidates", [])
    log(f"  tenant?:  {', '.join(t['key'] for t in tc) or 'none detected'}"
        + ("   ← confirm THE boundary" if tc else ""))
    log(f"  routes:   {rt.get('count', 0)} endpoints via {rt.get('engine', '?').split(' ')[0]}")
    noir = rt.get("noir") or {}
    if noir.get("state") == "failed":
        log(f"            ⚠ OWASP Noir failed: {noir.get('reason', 'unknown')} — routes came from the "
            "regex fallback (run `websec doctor`)")
    if rt.get("fixture_excluded"):
        log(f"            {rt['fixture_excluded']} fixture/example endpoint(s) excluded "
            "(test/example code ≠ attack surface; --include-fixtures to analyze)")
    log(f"  targets:  IDOR={len(tg.get('idor_candidates', []))} "
        f"SSRF={len(tg.get('ssrf_candidates', []))} "
        f"upload={len(tg.get('upload_candidates', []))} "
        f"writes={len(tg.get('write_endpoints', []))}")


def cmd_baseline(args) -> int:
    """Project a findings ledger into a deterministic, committable compact baseline."""
    from .extractors import profiles
    known_classes = sorted(set(findings.STANDARDS) | set(findings.REMEDIATION))
    known_rules = sorted({cid for _name, _langs, checks in profiles._SPECS for cid in checks})
    try:
        doc = baseline.write_compact(
            Path(args.source).expanduser(),
            Path(args.out).expanduser(),
            tool_version=__version__,
            ruleset_digest=coverage.detector_revision(),
            known_attack_classes=known_classes,
            known_rule_ids=known_rules,
        )
    except (OSError, ValueError, TypeError) as error:
        print(f"error: {error}", file=sys.stderr)
        return EXIT_USAGE
    digest = str(doc.get("ruleset_digest") or "")[:19] or "?"
    print(f"wrote {args.out} ({len(doc['entries'])} entries, ruleset {digest})")
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="websec",
        description="Defensive, local-first security recon that briefs your AI coding agent — "
                    "read-only by default: it reads your own repo and writes a briefing, and never "
                    "touches a live app. Active probes are opt-in against a TEST instance you own.")
    p.add_argument("--version", action="version", version=f"websec-validator {__version__}")
    # metavar lists every user-facing command (every subparser registered with `help=`). recon,
    # proof and calibrate are left out of it on purpose and still work when invoked explicitly.
    sub = p.add_subparsers(dest="cmd", required=True,
                          metavar="{run,init,baseline,doctor,update-check,emit-context,dynamic,mcp,capabilities,demo,explain,feedback,intel,research,repair-verify,gate,attest,install,hooks}")

    uc = sub.add_parser("update-check", help="advisory release metadata; offline unless --online")
    uc.add_argument("--online", action="store_true",
                    help="explicitly check PyPI metadata (no installation); ask the human first")
    uc.add_argument("--format", choices=["text", "json"], default="text")
    uc.set_defaults(func=cmd_update_check)

    r = sub.add_parser("run", help="full pipeline → briefing + tailored probes")
    r.add_argument("target")
    r.add_argument("--scan", action="store_true", help="also execute available static scanners")
    r.add_argument("--sarif", action="append", metavar="REPORT", help="import an explicit offline SARIF 2.1.0 report (repeatable, maximum 8); source freshness unverified")
    r.add_argument("--out", help="output dir (default: ./websec-out)")
    r.add_argument("--exclude", action="append", metavar="PATH",
                   help="exclude a path/glob from recon + scanners (repeatable; e.g. --exclude 'docs/**')")
    r.add_argument("--max-source-bytes", metavar="SIZE", dest="max_source_bytes",
                   help="run-wide limit on source text read (default 512M; e.g. 1G). Also "
                        "WEBSEC_MAX_SOURCE_BYTES. Active limits are in coverage.json files.read_policy")
    r.add_argument("--max-data-bytes", metavar="SIZE", dest="max_data_bytes",
                   help="run-wide budget for lockfiles and .sql files (default 512M); also WEBSEC_MAX_DATA_BYTES")
    r.add_argument("--max-sql-files", metavar="N", type=int, dest="max_sql_files",
                   help="how many **/*.sql files the schema checks read (default 5000); also WEBSEC_MAX_SQL_FILES")
    r.add_argument("--include-fixtures", action="store_true", dest="include_fixtures",
                   help="treat test/example/fixture code as product code: fixture routes count as attack "
                        "surface and fixture secrets keep full severity (default: split out + demoted)")
    r.add_argument("--verify-secrets", action="store_true", dest="verify_secrets",
                   help="opt in to TruffleHog LIVE VERIFICATION of discovered secrets. ⚠ this sends "
                        "each candidate credential to its provider's API (a third party) to test if "
                        "it is live. Off by default; provider traffic is separate from public-feed refresh.")
    r.add_argument("--sbom", nargs="?", const="cyclonedx", choices=["cyclonedx", "spdx"], metavar="FMT",
                   help="also emit a Software Bill of Materials (default cyclonedx → sbom.cdx.json) via "
                        "Trivy — offline, for CI/compliance (SLSA, EO 14028)")
    r.add_argument("--scanners", metavar="A,B",
                   help="comma-separated scanners to REQUIRE and run with --scan (e.g. gitleaks,semgrep). "
                        "Selection is also a requirement: a selected scanner that is not installed is "
                        "recorded as unavailable, makes the run incomplete, and exits 3 under --fail-on "
                        "or --require-complete — a gate never reports green from a scanner that never ran.")
    r.add_argument("--format", choices=["briefing", "sarif", "json"], default="briefing",
                   help="stdout format: briefing (human, default) | sarif (SARIF 2.1.0) | json (envelope). "
                        "results.sarif is ALWAYS written to the run dir regardless.")
    r.add_argument("--fail-on", choices=["critical", "high", "medium", "low"], dest="fail_on",
                   help="exit 1 if any finding at/above this severity remains (CI gate). With --baseline, "
                        "new, changed and reopened findings count; incomplete execution exits 3, not 1.")
    r.add_argument("--require-complete", action="store_true",
                   help="exit 3 when requested checks cannot complete (3 = toolchain/coverage, "
                        "distinct from 1 = findings and 2 = usage/configuration error)")
    r.add_argument("--require-analyzed", action="store_true", dest="require_analyzed",
                   help="exit 3 when source files are present but NONE could be analyzed (no analyzer "
                        "for the language). Shares code 3 with --require-complete because both are "
                        "coverage outcomes, but the cause differs: nothing FAILED to run here, there "
                        "was nothing runnable — and an empty findings list means NOT CHECKED.")
    r.add_argument("--network", action="store_true",
                   help="opt in to checking whether declared dependencies EXIST on the public "
                        "registry (the AI-hallucinated-dependency / slopsquat class). ⚠ this sends "
                        "dependency NAMES — never versions, paths or repository identity — to "
                        "registry.npmjs.org and pypi.org. Names this repo publishes and scopes bound "
                        "to a private registry are suppressed OFFLINE first. Findings are "
                        "ledger-bound MEDIUM/LOW-confidence and are NOT --fail-on eligible: a 404 is "
                        "an observation, not a proof, and a 200 is not evidence of safety.")
    r.add_argument("--fail-on-network", dest="fail_on_network", action="store_true",
                   help="also let registry-existence findings fail --fail-on. Off by default on "
                        "purpose: registry availability would become a dependency of shipping.")
    r.add_argument("--network-dry-run", dest="network_dry_run", action="store_true",
                   help="print the exact names --network WOULD send and make zero requests")
    r.add_argument("--only", action="append", metavar="PATH",
                   help="narrow ANALYSIS to these files or directories, repo-relative (repeatable); a "
                        "directory selects every analyzable file below it. Unlike --diff, "
                        "which filters the report, this changes what is read and matched: ~13x faster "
                        "on a 320-file repo. The tree is still walked in full, so stack detection, "
                        "ignore policy and fixture classification are unchanged, and files are "
                        "analyzed IN PLACE. A requested path the walker never selected is reported as "
                        "MISSED, not as a clean result. Only findings of the selected files are "
                        "reported; guards and routes are still read from the whole tree.")
    r.add_argument("--only-changed", action="store_true", dest="only_changed",
                   help="narrow analysis to the files changed vs the --diff REF (the pull-request mode "
                        "for a large repository). Exits 2 when the changes cannot be listed; no changed "
                        "file means nothing is analyzed. Adds to --only when both are given")
    r.add_argument("--actor", metavar="WHO",
                   help="record who initiated this run (or $WEBSEC_ACTOR). SELF-ASSERTED: stored under "
                        "attribution.declared and labeled as not verified — a value the runner can set "
                        "to any string is a label, not audit evidence.")
    r.add_argument("--application-id", help="stable application identity for repair verification (default: target path)")
    r.add_argument("--build-id", help="reviewed build identity (default: analyzed input digest)")
    r.add_argument("--diff", metavar="REF",
                   help="scope to what changed vs REF (e.g. --diff main): tags findings "
                        "in-changed-file, emits exact hunk line ranges to diff-scope.json, and "
                        "narrows --fail-on to changed files (PR/CI review mode)")
    r.add_argument("--baseline", metavar="PATH",
                   help="prior findings-ledger.json or compact websec.baseline.json for new/unchanged/changed/reopened/no-longer-observed lifecycle")
    r.add_argument("--graph", metavar="GRAPH.json",
                   help="a graphify graph.json for blast-radius enrichment "
                        "(auto-detected at <target>/graphify-out/graph.json if present)")
    r.set_defaults(func=cmd_run)

    # recon/proof/calibrate are hidden from the main --help by OMISSION: they are registered
    # without `help=` (so argparse lists no row for them) and are absent from the metavar above.
    # recon is a subset of `run`, and proof/calibrate are for developing the tool itself. They
    # still work if invoked explicitly.
    rc = sub.add_parser("recon")
    rc.add_argument("target")
    rc.add_argument("--out", help="output dir (default: ./websec-out)")
    rc.set_defaults(func=cmd_recon)

    i = sub.add_parser("init", help="scaffold a .websec-ignore scoped to this repo")
    i.add_argument("target", nargs="?", default=".")
    i.add_argument("--dry-run", action="store_true", dest="dry_run",
                   help="print the proposed .websec-ignore without writing it")
    i.add_argument("--force", action="store_true",
                   help="replace an existing .websec-ignore (it may hold reviewed acknowledgements)")
    i.add_argument("--ledger", metavar="findings-ledger.json",
                   help="a prior run's ledger for this target (default: websec-out/latest/ under the "
                        "target, then the cwd); secret findings in test dirs become fingerprint acks")
    # Removed in 0.28.0; kept only so old scripts get a clear error from cmd_init.
    i.add_argument("--claimspec", metavar="PATH", help=argparse.SUPPRESS)
    i.set_defaults(func=cmd_init)

    bl = sub.add_parser("baseline", help="manage committable compact baseline files")
    bl_actions = bl.add_subparsers(dest="action", required=True)
    bl_write = bl_actions.add_parser("write", help="project a findings-ledger.json into a sorted compact baseline")
    bl_write.add_argument("--from", dest="source", required=True, metavar="LEDGER.json",
                          help="prior findings-ledger.json to compact")
    bl_write.add_argument("--out", default="websec.baseline.json", metavar="FILE",
                          help="output path for the compact baseline (default: websec.baseline.json)")
    bl_write.set_defaults(func=cmd_baseline)

    d = sub.add_parser("doctor", help="show which scanners are installed")
    d.add_argument("target", nargs="?", help="optional repo to scope scanner relevance")
    d.set_defaults(func=cmd_doctor)

    ec = sub.add_parser("emit-context",
                        help="emit recon as a Claude Code SessionStart additionalContext JSON "
                             "envelope (pipe into a session hook so any agent starts pre-scoped)")
    ec.add_argument("target")
    ec.add_argument("--markdown", action="store_true",
                    help="print the raw ## SECURITY CONTEXT block instead of the JSON envelope")
    ec.set_defaults(func=cmd_emit_context)

    pf = sub.add_parser("proof")
    pf.add_argument("--corpus", help="corpus JSON (default: bundled)")
    pf.add_argument("--workdir", help="where to clone corpus apps (default: ~/.cache/websec-corpus)")
    pf.set_defaults(func=cmd_proof)

    cal = sub.add_parser("calibrate")
    cal.add_argument("--corpus", help="corpus JSON with `truth` blocks (default: bundled)")
    cal.add_argument("--workdir", help="where corpus apps are cloned (default: ~/.cache/websec-corpus)")
    cal.add_argument("--out", help="where to write calibration.json (default: bundled, next to the package)")
    cal.add_argument("--ingest", help="fold a hand-labeled findings JSON ({attack_class,confidence,is_real}) into your LOCAL overlay")
    cal.add_argument("--ingest-dast", dest="ingest_dast", metavar="REPORT.json",
                     help="fold a ZAP JSON report into calibration (needs --ledger). An alert CONFIRMS "
                          "a DAST-predictable finding only when its numeric ZAP pluginid maps to the "
                          "finding's class at the exact application/build/identity/endpoint/method/"
                          "parameter; a finding is REFUTED only by an explicit `checks[]` row asserting "
                          "a completed, coverage-complete, auth-verified not-vulnerable result. Scanner "
                          "silence leaves findings unjudged. Nuclei output is not supported")
    cal.add_argument("--ledger", metavar="findings-ledger.json",
                     help="the websec ledger the --ingest-dast report is matched against")
    cal.add_argument("--claimspec", metavar="PATH",
                     help="export the calibration the runtime uses (shipped + local overlay) as a "
                          "claimspec v1 `calibration` document; `-` writes to stdout")
    cal.add_argument("--synthetic", action="store_true",
                     help="score the authored paired fixtures into a SEPARATE table "
                          "(calibration-synthetic.json). Never merged into P(real): pairs measure "
                          "regression precision on anticipated cases, not the rate in real code.")
    cal.add_argument("--pairs", metavar="PAIRS.json",
                     help="pair manifest to score with --synthetic (default: bundled pairs.json)")
    cal.add_argument("--review", action="store_true",
                     help="list pending calibration candidates from `websec feedback "
                          "--verdict false-positive`. They change no probability until accepted.")
    cal.add_argument("--accept", metavar="CANDIDATE_ID",
                     help="promote one candidate into a measured is_real=False sample. Requires "
                          "--reason; refuses a candidate reported against a different detector build.")
    cal.add_argument("--reject", metavar="CANDIDATE_ID", help="discard one pending candidate")
    cal.add_argument("--reason", help="why the finding is wrong (required with --accept): a label "
                                      "with no reviewer rationale is an assertion, not evidence")
    cal.add_argument("--format", choices=["text", "json"], default="text",
                     help="output format for --review/--accept/--reject")
    cal.set_defaults(func=cmd_calibrate)

    dyn = sub.add_parser("dynamic", help="dynamic probes vs a LIVE target (read-only): cross-tenant BOLA (--config) or unauth reachability (--unauth)")
    dyn.add_argument("--config", help="dynamic config JSON (target + role creds) for authenticated cross-tenant BOLA")
    dyn.add_argument("--unauth", action="store_true", help="STRICT read-only: GET each data-read endpoint with NO auth (needs --target)")
    dyn.add_argument("--probe-writes", action="store_true", help="also test write-verb auth enforcement (LOCALHOST-only, non-destructive)")
    dyn.add_argument("--target", help="target base URL (for --unauth)")
    dyn.add_argument("--facts", help="FACTS.json from a prior run (default: ./websec-out/latest/FACTS.json)")
    dyn.add_argument("--out", help="output dir (default: ./websec-out)")
    dyn.set_defaults(func=cmd_dynamic)

    mc = sub.add_parser("mcp", help="typed recon tools over stdio or authenticated loopback HTTP")
    mc.add_argument("--http", action="store_true",
                    help="serve authenticated loopback HTTP (JSON-RPC POST) instead of stdio")
    mc.add_argument("--host", default="127.0.0.1",
                    help="HTTP bind host (default 127.0.0.1; loopback only; WEBSEC_MCP_TOKEN required)")
    mc.add_argument("--port", type=int, default=8733, help="HTTP port (default 8733)")
    mc.add_argument("--allow-root", action="append", metavar="PATH",
                    help="allowed HTTP scan root (repeatable). REQUIRED with --http: there is no "
                         "default root, and the server refuses to start (exit 2) without one")
    mc.set_defaults(func=cmd_mcp)

    verify = sub.add_parser("repair-verify", help="validate offline repair evidence without executing tests")
    verify.add_argument("--plan", required=True, help="repair plan JSON or repair-plans.json")
    verify.add_argument("--plan-id", help="plan identifier when the artifact contains multiple plans")
    verify.add_argument("--record", required=True, help="operator-supplied verification record JSON")
    verify.add_argument("--rerun", required=True, help="findings ledger from the fixed build")
    verify.add_argument("--evidence-root", required=True, help="directory containing referenced test reports")
    verify.add_argument("--out", metavar="RESULT.json",
                        help="persist the verification result as a durable artifact (refuses to "
                             "overwrite an existing file)")
    verify.set_defaults(func=cmd_repair_verify)

    g = sub.add_parser("gate", help="fast scoped pass/fail on the files you just changed (agent-loop check)")
    g.add_argument("target", nargs="?", default=".")
    g.add_argument("--only", action="append", metavar="PATH",
                   help="analyze these files or directories instead of the working-tree changes (repeatable)")
    g.add_argument("--fail-on-missed", action="store_true", dest="fail_on_missed",
                   help="exit 1 when a requested path was never analyzed (unsupported language, "
                        "excluded or absent). OFF by default: in the agent loop a pass over an "
                        "unanalyzable file is a correct 'nothing to say', and the text output says "
                        "so. Turn this on at merge time, where silence must not read as approval.")
    g.add_argument("--fail-on", dest="fail_on", default="medium",
                   choices=["critical", "high", "medium", "low"],
                   help="block at or above this severity (default: medium — command injection and "
                        "SSRF on agent-written code are frequently MEDIUM, so a HIGH default would "
                        "miss the main case this check exists for)")
    g.add_argument("--min-confidence", dest="min_confidence", default="low",
                   choices=["low", "medium", "high"],
                   help="ignore findings below this calibrated confidence (default: low = no "
                        "filtering; in the loop a false block costs one turn, a miss ships)")
    g.add_argument("--format", choices=["text", "json"], default="text",
                   help="text (default) is what a harness feeds back to the model; json for tooling")
    g.add_argument("--exclude", action="append", metavar="PATH", help="exclude a path/glob")
    g.set_defaults(func=cmd_gate)

    at = sub.add_parser("attest",
                        help="project an existing run into an audit-evidence table (gaps first; no verdict)")
    at.add_argument("--run", metavar="DIR", help="run directory (default: the latest under --out)")
    at.add_argument("--out", metavar="DIR", help="output root to search for the latest run (default: ./websec-out)")
    at.add_argument("--repo", metavar="DIR", help="repository to read hook-bypass records from (default: .)")
    at.add_argument("--format", choices=["text", "json", "in-toto"], default="text",
                    help="text (default) | json | in-toto (an UNSIGNED Statement for you to sign "
                         "with your own key — a websec-signed one would attest only that websec ran)")
    at.set_defaults(func=cmd_attest)

    capabilities = sub.add_parser("capabilities", help="show offline named security checks and profile limitations")
    capabilities.set_defaults(func=cmd_capabilities)

    fb_parser = sub.add_parser(
        "feedback", help="record an offline verdict that a finding is wrong (metadata-only by default)")
    fb_parser.add_argument("--fingerprint", help="fingerprint of the finding, from the ledger "
                                                 "(not used by --verdict false-negative)")
    fb_parser.add_argument("--verdict", required=True, choices=list(_FEEDBACK_VERDICTS),
                           help="false-positive: not a real issue · severity-wrong: real but misrated")
    fb_parser.add_argument("--reason", required=True, help="why the detector is wrong (max 1000 chars)")
    fb_parser.add_argument("--expected-severity", dest="expected_severity",
                           choices=list(_FEEDBACK_SEVERITIES), help="required with --verdict severity-wrong")
    fb_parser.add_argument("--ledger", help="findings-ledger.json (default: <out>/latest/findings-ledger.json)")
    fb_parser.add_argument("--include-snippet", action="store_true",
                           help="also include title, route, file and evidence; prompts before writing")
    fb_parser.add_argument("--yes", action="store_true", help="skip the --include-snippet prompt (for scripts)")
    fb_parser.add_argument("--attack-class", dest="attack_class",
                           help="what was missed (required with --verdict false-negative)")
    fb_parser.add_argument("--file-extension", dest="file_extension",
                           help="optional language hint for a false negative; only the suffix is kept")
    fb_parser.add_argument("--out", help="output directory (default: websec-out)")
    fb_parser.add_argument("--format", choices=["text", "json"], default="text")
    fb_parser.set_defaults(func=cmd_feedback)

    dm = sub.add_parser("demo", help="scan a bundled sample app to see real output (writes nothing here)")
    dm.set_defaults(func=cmd_demo)

    ex = sub.add_parser("explain", help="what an attack class means and how to confirm it (offline)")
    ex.add_argument("term", nargs="?", help="attack class (e.g. bola) or CWE id (e.g. CWE-918)")
    ex.add_argument("--list", action="store_true", help="list every attack class this build cites")
    ex.add_argument("--format", choices=["text", "json"], default="text")
    ex.set_defaults(func=cmd_explain)

    intelligence = sub.add_parser("intel", help="explicit public threat-feed refresh and offline known-CVE reassessment")
    intel_actions = intelligence.add_subparsers(dest="action", required=True)
    for action in ("refresh", "status", "reassess"):
        item = intel_actions.add_parser(action)
        item.add_argument("--cache-dir", help="local intelligence snapshot directory")
        item.add_argument("--out", help="write JSON result to a new file (existing files refused)")
        if action == "reassess":
            item.add_argument("--ledger", required=True, help="existing findings ledger; input is never overwritten")
        item.set_defaults(func=cmd_intel)

    research = sub.add_parser("research", help="evaluate data-only proposals against shipped detectors offline")
    research_actions = research.add_subparsers(dest="action", required=True)
    for action in ("example", "catalog", "evaluate"):
        item = research_actions.add_parser(action)
        item.add_argument("--out", help="write JSON result to a new file (existing files refused)")
        if action == "evaluate":
            selection = item.add_mutually_exclusive_group(required=True)
            selection.add_argument("--proposal", help="proposal object or proposal/cases bundle JSON")
            from .research import SUITES
            selection.add_argument("--suite", choices=SUITES, help="evaluate every proposal in a shipped regression suite")
            item.add_argument("--cases", help="separate synthetic cases JSON when proposal is unbundled")
        item.set_defaults(func=cmd_research)

    from . import install as _install
    ins = sub.add_parser("install",
                         help="teach an AI coding agent to use websec (claude|codex|cursor|gemini|aider|generic)")
    ins.add_argument("host", choices=[*_install.HOSTS, "status"],
                     help="agent host to configure, or 'status' to list what's installed")
    ins.add_argument("--user", action="store_true",
                     help="install into your home dir (all repos) instead of this project")
    ins.add_argument("--project-dir", dest="project_dir",
                     help="project directory to install into (default: current dir)")
    ins.add_argument("--uninstall", action="store_true", help="remove the websec block/skill instead")
    ins.set_defaults(func=cmd_install)

    hk = sub.add_parser("hooks",
                        help="install a git guardrail hook (post-commit advisory or pre-push gate on NEW findings)")
    hk.add_argument("action", choices=["install", "uninstall", "status"])
    hk.add_argument("--agent", action="store_true",
                    help="install the AGENT-LOOP gate (PostToolUse on Write|Edit|MultiEdit) into "
                         ".claude/settings.json instead of a git hook: runs `websec gate` on each "
                         "file the agent writes and blocks the loop on a finding, so it becomes a "
                         "retry rather than a backlog item. Developer ergonomics, not a control.")
    hk.add_argument("--pre-push", dest="pre_push", action="store_true",
                    help="install a blocking pre-push gate (--fail-on new findings) instead of the advisory post-commit hook")
    hk.add_argument("--path", help="repo directory (default: current dir)")
    hk.set_defaults(func=cmd_hooks)
    return p


_COMMANDS = {"run", "recon", "init", "baseline", "doctor", "emit-context", "proof", "dynamic", "calibrate", "mcp", "install", "hooks", "repair-verify", "capabilities", "intel", "research", "feedback", "gate", "attest", "explain", "demo", "update-check"}


def main(argv=None) -> int:
    argv = list(argv if argv is not None else sys.argv[1:])
    parser = build_parser()
    if not argv:                      # bare `websec` → show help, don't error
        parser.print_help()
        return 0
    # bare `websec <path>` (no subcommand) ⇒ treat as `websec run <path>` — point-and-go.
    # Gate this on the path EXISTING. Without that check a mistyped or not-yet-released
    # subcommand is silently rewritten into a scan target: `websec atest .` scanned the
    # current directory, and `websec gate --help` on a build with no gate printed run's
    # help and exited 0, so a missing command was indistinguishable from a present one.
    if argv[0] not in _COMMANDS and not argv[0].startswith("-"):
        if not Path(argv[0]).expanduser().exists():
            near = difflib.get_close_matches(argv[0], sorted(_COMMANDS), n=1, cutoff=0.6)
            hint = f" Did you mean {near[0]!r}?" if near else ""
            parser.error(f"unknown command {argv[0]!r} (and no such path).{hint} "
                         f"Run `websec --help` for the command list.")
        argv = ["run"] + argv
    args = parser.parse_args(argv)
    # #245: read limits travel as environment so every RepoContext in this process (recon, scoped
    # re-reads, MCP) applies the same values. Validated here so a typo fails before any work starts.
    from .extractors.base import LIMIT_ENV, parse_size
    for name in ("max_source_bytes", "max_data_bytes", "max_sql_files"):
        value = getattr(args, name, None)
        if value is None:
            continue
        try:
            number = int(value) if name == "max_sql_files" else parse_size(value)
            if number <= 0:
                raise ValueError("must be positive")
        except ValueError as error:
            parser.error(f"--{name.replace('_', '-')}: {error}")
        os.environ[LIMIT_ENV[name]] = str(number)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
