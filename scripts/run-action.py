"""Trusted composite-action entry point; inputs are data and outputs name this attempt."""
from __future__ import annotations

import contextlib
import json
import os
from pathlib import Path
import sys
import tempfile


def render_summary_md(envelope: dict, exit_code: int, run_dir: Path) -> str:
    """Render a concise Markdown step summary from findings.envelope fields."""
    summary = envelope.get("summary") or {}
    by_sev = summary.get("by_severity") or {}
    coverage = envelope.get("coverage") or {}
    gate = envelope.get("gate") or {}
    baseline_diff = envelope.get("baseline")
    gaps = coverage.get("gaps") or []

    verdict = gate.get("verdict") or ("pass" if exit_code == 0 else "fail")
    lines = ["## websec-validator security summary", ""]
    threshold = gate.get("threshold") or "none"
    failure_kind = gate.get("failure_kind") or "none"
    lines.append(
        f"- **Gate verdict:** `{verdict}` (exit `{exit_code}`, threshold `{threshold}`, failure kind `{failure_kind}`)"
    )
    lines.append(f"- **Execution complete:** `{bool(coverage.get('execution_complete') is True)}`")
    lines.append(f"- **Run directory:** `{run_dir}`")
    lines.append("")
    lines.append("| CRITICAL | HIGH | MEDIUM | LOW | INFO | Total | Suppressed | Acknowledged |")
    lines.append("|---:|---:|---:|---:|---:|---:|---:|---:|")
    lines.append(
        f"| {int(by_sev.get('CRITICAL', 0))} | {int(by_sev.get('HIGH', 0))} "
        f"| {int(by_sev.get('MEDIUM', 0))} | {int(by_sev.get('LOW', 0))} "
        f"| {int(by_sev.get('INFO', 0))} | {int(summary.get('total', 0))} "
        f"| {int(summary.get('suppressed', 0))} | {int(summary.get('acknowledged', 0))} |"
    )
    if isinstance(baseline_diff, dict):
        lines.extend([
            "",
            "### Baseline delta",
            f"- New: **{int(baseline_diff.get('new_count', 0))}** · "
            f"Unchanged: {int(baseline_diff.get('unchanged_count', 0))} · "
            f"Changed: {int(baseline_diff.get('changed_count', 0))} · "
            f"Reopened: {int(baseline_diff.get('reopened_count', 0))} · "
            f"No longer observed: {int(baseline_diff.get('no_longer_observed_count', 0))}",
        ])
        if baseline_diff.get("not_evaluated_count"):
            lines.append(f"- Outside the selected files, not evaluated: {int(baseline_diff['not_evaluated_count'])}")
        if baseline_diff.get("ruleset_changed"):
            mm = baseline_diff.get("ruleset_mismatch") or {}
            lines.append(
                f"- **Ruleset changed:** `{mm.get('baseline_version') or '?'}` -> `{mm.get('current_version') or '?'}` "
                f"({int(baseline_diff.get('added_rule_findings_count', 0))} finding(s) from added rules/classes)"
            )
    if gaps:
        lines.extend(["", "### Coverage gaps"])
        for g in gaps[:20]:
            if isinstance(g, dict):
                kind = g.get("kind") or "gap"
                detail = g.get("detail") or g.get("message") or str(g)
                lines.append(f"- `{kind}`: {detail}")
            else:
                lines.append(f"- {g}")
    return "\n".join(lines) + "\n"


def run(main=None) -> int:
    if main is None:
        from websec_validator.cli import main
    values = {key: os.environ.get("WEBSEC_INPUT_" + key.upper().replace("-", "_"), default)
              for key, default in (("path", "."), ("out", "websec-out"), ("scan", "false"),
                                   ("fail-on", ""), ("baseline", ""), ("diff", ""),
                                   ("only-changed", "false"), ("only", ""), ("exclude", ""), ("max-source-bytes", ""),
                                   ("sbom", ""), ("sarif-import", ""),
                                   ("require-complete", "true"), ("scanners", ""))}
    if any(any(c in value for c in "\r\n\0") for value in values.values()):
        print("websec action: multiline/NUL inputs unsupported", file=sys.stderr)
        return 2
    if any(values[key] not in {"true", "false"} for key in ("scan", "require-complete", "only-changed")):
        print("websec action: scan, require-complete and only-changed must be true or false", file=sys.stderr)
        return 2
    if values["only-changed"] == "true" and not values["diff"]:
        print("websec action: only-changed needs the diff input (for example origin/main)", file=sys.stderr)
        return 2
    if values["sbom"] and values["sbom"] not in {"cyclonedx", "spdx"}:
        print("websec action: sbom must be cyclonedx or spdx", file=sys.stderr)
        return 2
    sarif_imports = [item.strip() for item in values["sarif-import"].split(",") if item.strip()] if values["sarif-import"] else []
    if len(sarif_imports) > 8:
        print("websec action: sarif-import supports at most 8 reports", file=sys.stderr)
        return 2
    args = ["run", values["path"], "--out", values["out"], "--format", "json"]
    for key in ("scan", "require-complete", "only-changed"):
        if values[key] == "true":
            args.append("--" + key)
    for key in ("fail-on", "baseline", "diff", "max-source-bytes", "sbom", "scanners"):
        if values[key]:
            args.extend(["--" + key, values[key]])
    for key in ("only", "exclude"):
        for item in values[key].split(","):
            if item.strip():
                args.extend(["--" + key, item.strip()])
    for item in sarif_imports:
        args.extend(["--sarif", item])
    with tempfile.TemporaryFile(mode="w+", encoding="utf-8") as capture:
        with contextlib.redirect_stdout(capture):
            rc = main(args)
        capture.seek(0)
        content = capture.read(64 * 1024 * 1024 + 1)
    try:
        if len(content) > 64 * 1024 * 1024:
            raise ValueError("machine envelope exceeds action limit")
        envelope = json.loads(content)
        name = envelope["generated"]
        if not isinstance(name, str) or Path(name).name != name or name in {".", ".."}:
            raise ValueError("invalid run identity")
        base = Path(values["out"]).expanduser().resolve()
        attempt = base / "runs" / name
        sarif = attempt / "results.sarif"
        if (attempt.is_symlink() or not attempt.resolve().is_relative_to(base)
                or not sarif.is_file() or sarif.is_symlink()):
            raise ValueError("current attempt SARIF unavailable")
        summary_path = attempt / "websec-summary.md"
        if summary_path.is_symlink() or not summary_path.parent.resolve().is_relative_to(base):
            raise ValueError("summary path invalid")
        summary_md = render_summary_md(envelope, rc, attempt)
        fd = os.open(summary_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o644)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(summary_md)
        complete = (envelope.get("coverage") or {}).get("execution_complete") is True
        outputs = {
            "run_directory": str(attempt),
            "sarif_file": str(sarif),
            "summary_markdown": str(summary_path),
            "execution_complete": str(complete).lower(),
            "exit_code": str(rc),
        }
        if any("\n" in value or "\r" in value for value in outputs.values()):
            raise ValueError("artifact path cannot be represented as an action output")
        if os.environ.get("GITHUB_OUTPUT"):
            with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as stream:
                for key, value in outputs.items():
                    stream.write(f"{key}={value}\n")
        step_summary = os.environ.get("GITHUB_STEP_SUMMARY", "")
        if step_summary and not Path(step_summary).is_symlink():
            sfd = None
            try:
                sfd = os.open(step_summary, os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0), 0o644)
                with os.fdopen(sfd, "w", encoding="utf-8") as sstream:
                    sfd = None
                    sstream.write(summary_md)
            except OSError as summary_error:
                if sfd is not None:
                    try:
                        os.close(sfd)
                    except OSError:
                        pass
                print(f"websec action: could not write GITHUB_STEP_SUMMARY: {summary_error}", file=sys.stderr)
        print(f"websec action: exit {rc}; current attempt {attempt}; execution_complete={complete}")
        return rc
    except (ValueError, KeyError, TypeError, OSError) as error:
        print(f"websec action: current artifact selection failed: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(run())
