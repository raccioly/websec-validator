"""Local advisory and pre-push security guardrails.

The launcher pins this explicitly installed package and uses isolated Python, so
repository-local modules and PYTHONPATH cannot replace the validator. Editable
installs deliberately trust their installed source path. Existing shell hooks are
preserved; non-shell hooks require explicit chaining rather than text insertion.

Post-commit scans are advisory. Pre-push gates compare with an atomically stored
ledger accepted by a previous successful gate under the same severity/scanner
policy. Failed or advisory scans never accept findings. With no matching accepted
baseline, all current findings are gated. These native hooks inspect the current
working tree, not snapshots of the pushed commits. WEBSEC_SKIP_HOOK is an explicit
operator override. The runner retains bounded recent artifacts and preserves the
latest completed attempt plus the independent accepted state.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

from . import _hooks_store as _store
from ._hooks_store import (
    AGENT_HOOK_COMMAND,
    AGENT_HOOK_EVENT,
    AGENT_HOOK_MATCHER,
    AGENT_HOOK_MODULE,
    BYPASS_LOG,
    MARKER_END,
    MARKER_START,
    _PATH_ALLOWED,
    _agent_hook_entry,
    _git_root,
    _hooks_dir,
    _is_ours,
    _remove_hook,
    _safe_pinned_python,
    _strip_section,
    _write_hook,
    agent_hook_command,
    agent_hook_status,
    install_agent_hook,
    read_bypasses,
    status,
    uninstall,
)


def _script(pre_push: bool = False) -> str:
    """Shell body that runs our pinned interpreter against this installed tree."""
    return _store._script(pre_push, pinned_fn=_safe_pinned_python)


# @implements websec.continuous-security-improvement#FR-005
def install(path: Path | None = None, *, pre_push: bool = False) -> str:
    return _store.install(path, pre_push=pre_push, script_fn=_script)


def _scan_mode(raw, pre_push: bool) -> str:
    """WEBSEC_HOOK_SCAN → "all" | "deps" | "off".

    Unset on the PRE-PUSH gate means "deps": vulnerable dependencies are the highest-volume true
    positive in any repository, and a blocking gate that never looked at them let a known-CVE
    lockfile reach the pipeline scanner first. The advisory post-commit hook stays recon-only by
    default (it runs on every commit, where a network SCA pass is too slow). `1` keeps its old
    meaning (every available scanner); `0`/anything else turns scanning off."""
    value = (raw or "").strip().lower()
    if value in ("1", "true", "yes", "all"):
        return "all"
    if value == "deps" or (not value and pre_push):
        return "deps"
    return "off"


def dependency_scanner() -> str:
    """The SCA scanner the default pre-push gate requires: osv-scanner, else trivy, else ""."""
    for name in ("osv-scanner", "trivy"):
        if shutil.which(name):
            return name
    return ""


def _invoke(root: Path, guard: Path, args: list[str]) -> tuple[int, Path | None, dict]:
    """Capture the exact invocation's output; latest may still name a previous run."""
    import contextlib
    import io
    from .cli import main
    capture = io.StringIO()
    with (guard / "hook.log").open("w", encoding="utf-8") as log:
        with contextlib.redirect_stdout(capture), contextlib.redirect_stderr(log):
            rc = main(["run", str(root), "--out", str(guard), "--format", "json", *args])
    try:
        envelope = json.loads(capture.getvalue())
        name = envelope["generated"]
        if not isinstance(name, str) or Path(name).name != name or name in {".", ".."}:
            raise ValueError("invalid run identity")
        attempt = guard / "runs" / name
        if not attempt.is_dir() or attempt.is_symlink():
            raise ValueError("run artifact unavailable")
        return rc, attempt, envelope
    except (ValueError, KeyError, TypeError):
        return 2, None, {}


def run_guardrail(*, pre_push: bool = False) -> int:
    """Gate the current checkout; only a successful gate accepts a policy-bound baseline.

    This checks the working tree, not an immutable snapshot of every pushed Git object.
    Advisory observations and failed/partial gates cannot approve existing findings.
    """
    import tempfile
    root = _git_root(Path.cwd())
    failure = 2 if pre_push else 0
    if root is None:
        print("[websec hook] repository unavailable; execution incomplete", file=sys.stderr)
        return failure
    try:
        res = subprocess.run(["git", "-C", str(root), "rev-parse", "--absolute-git-dir"],
                             capture_output=True, text=True, timeout=5, input="")
        if res.returncode or not res.stdout.strip():
            raise ValueError("Git metadata directory unavailable")
        git_dir = Path(res.stdout.strip())
        if not git_dir.is_absolute():
            raise ValueError("Git metadata path is not absolute")
        if any((git_dir / name).exists() for name in ("rebase-merge", "rebase-apply", "MERGE_HEAD", "CHERRY_PICK_HEAD")):
            print("[websec hook] operation in progress; check deferred", file=sys.stderr)
            return failure if pre_push else 0
        guard = git_dir / "websec-guardrail"
        guard.mkdir(parents=True, exist_ok=True)
        lock = guard / "running.lock"
        try:
            lock.mkdir()
        except FileExistsError:
            raise ValueError("another guardrail is running (or running.lock needs operator cleanup)")
        try:
            threshold = os.environ.get("WEBSEC_HOOK_FAIL_ON", "high")
            mode = _scan_mode(os.environ.get("WEBSEC_HOOK_SCAN"), pre_push)
            scan = mode in ("all", "deps")
            selected = os.environ.get("WEBSEC_HOOK_SCANNERS", "")
            if threshold not in {"critical", "high", "medium", "low"} or (selected and not scan):
                raise ValueError("invalid gate severity or scanners selected without WEBSEC_HOOK_SCAN=1")
            if mode == "deps" and not selected:
                selected = dependency_scanner()
                if not selected:
                    # Fail OPEN on missing tooling, loudly: blocking every push of a developer who has
                    # no SCA scanner would teach --no-verify. The policy records the state, so
                    # installing one later changes the policy and re-gates instead of reusing debt.
                    mode = "deps-unavailable"
                    scan = False
                    print("[websec hook] dependency scan SKIPPED: install osv-scanner (preferred) or "
                          "trivy so vulnerable dependencies block the push", file=sys.stderr)
            policy = {"fail_on": threshold, "scan": scan, "scan_mode": mode,
                      "scanners": sorted(filter(None, (s.strip() for s in selected.split(","))))}
            accepted = guard / "accepted-ledger.json"
            state_path = guard / "accepted-state.json"
            args = ["--require-complete"]
            if scan:
                args.append("--scan")
            if selected:
                args.extend(["--scanners", selected])
            if pre_push:
                args.extend(["--fail-on", threshold])
                if state_path.exists():
                    try:
                        state = json.loads(state_path.read_text(encoding="utf-8"))
                        if not isinstance(state, dict) or not isinstance(state.get("ledger"), dict):
                            raise ValueError("invalid accepted state")
                    except (ValueError, OSError):
                        raise ValueError("accepted gate policy is unreadable")
                    if state.get("policy") == policy:
                        accepted.write_text(json.dumps(state["ledger"]), encoding="utf-8")
                        args.extend(["--baseline", str(accepted)])
            rc, attempt, envelope = _invoke(root, guard, args)
            complete = (envelope.get("coverage") or {}).get("execution_complete") is True
            if rc == 0 and not complete:
                rc = 2
            if pre_push and rc == 0 and attempt:
                state = {"policy": policy, "ledger": json.loads((attempt / "findings-ledger.json").read_text(encoding="utf-8"))}
                fd, temporary = tempfile.mkstemp(prefix=".accept-", dir=guard)
                try:
                    with os.fdopen(fd, "w", encoding="utf-8") as stream:
                        json.dump(state, stream)
                    os.replace(temporary, state_path)
                finally:
                    Path(temporary).unlink(missing_ok=True)
            if attempt:
                print(f"[websec guardrail] exit {rc}; current attempt: {attempt}", file=sys.stderr)
            if rc:
                print("[websec guardrail] findings or incomplete execution; accepted baseline unchanged.", file=sys.stderr)
            runs = guard / "runs"
            if runs.is_dir():
                candidates = sorted((p for p in runs.iterdir() if p.is_dir() and not p.is_symlink()),
                                    key=lambda p: p.stat().st_mtime_ns, reverse=True)
                latest = (guard / "latest").resolve() if (guard / "latest").exists() else None
                for old in candidates[5:]:
                    if old != latest and old != attempt:
                        shutil.rmtree(old)
            return rc if pre_push else 0
        finally:
            lock.rmdir()
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"[websec hook] execution incomplete: {error}", file=sys.stderr)
        return failure
