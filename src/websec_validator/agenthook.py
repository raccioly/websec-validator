"""PostToolUse hook — run the security gate INSIDE the agent loop, on the file just written.

This is the piece the whole `gate` work exists for. Scanning at the merge request makes a finding a
backlog item; scanning on the edit that caused it makes it a retry the agent can act on immediately.

WHY PostToolUse AND NOT PreToolUse. PreToolUse is the only event that can cancel a write — but at
PreToolUse the file does not exist yet, so there is nothing to scan. Scanning the proposed content
would mean re-implementing every edit shape (Edit, MultiEdit, Write, notebook cells) and scanning a
tree state that never existed on disk. PostToolUse runs after the write, sees the real file in its
real place, and can still stop the loop before the next model call.

HOW IT BLOCKS. Exit code 2. The harness shows the hook's stderr to the model, which is exactly the
retry signal we want: the model reads the finding and its remediation and fixes it on the next turn.
Exit 0 means pass and stays silent.

FAIL OPEN, LOUDLY. If the gate itself errors — bad install, missing interpreter, unreadable repo —
the hook exits 0 and writes a warning to stderr. A security check that blocks every edit when it is
broken gets uninstalled within the hour, and then there is no check at all. This is a deliberate
trade and it is stated in the docs rather than hidden: a PASS from this hook means "nothing blocking
was found", never "this code was verified".

NO BYPASS ENV. Unlike the git guardrail, this hook deliberately does NOT honour WEBSEC_SKIP_HOOK.
The agent can set an environment variable in a Bash call, so an env-var escape hatch here would be
an escape hatch the agent can operate on its own.

NOT A COMPLIANCE CONTROL. Hooks configured in user or project settings are editable — by the user
and, in a repository the agent can write to, by the agent. They are genuinely unbypassable only via
managed policy settings deployed through device management. This hook is developer ergonomics: it
catches mistakes early. It cannot evidence that it ran for every change, and must never be
presented as though it could.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

# The gate measures ~0.3s on a one-file change. The hook runs it IN-PROCESS, so the outer bound is
# the harness's own hook timeout (30s in the shipped configuration) rather than one we impose here.
GIT_TIMEOUT_SECONDS = 10
_MAX_STDIN = 1_000_000

from ._filetypes import AGENT_HOOK_SUFFIXES, is_analyzable_path

# Only suffixes a detector actually reads. Anything else exits immediately — the common case is a
# markdown or JSON edit, and the hook must cost nothing there.
ANALYZABLE = AGENT_HOOK_SUFFIXES


# Mirrors gate.SEV_ORDER (a test pins the equality). Kept local so importing this module stays free:
# the gate import happens inside run()'s fail-open block.
_THRESHOLDS = ("low", "medium", "high", "critical")
DEFAULT_FAIL_ON = "medium"


def effective_fail_on(env=None) -> str:
    """The threshold the hook actually enforces: WEBSEC_GATE_FAIL_ON, else medium.

    An unrecognised value falls back to medium (as gate.verdict always did); returning the
    normalised value lets the install message and the gate output name the threshold in force
    instead of echoing a value that was ignored."""
    env = os.environ if env is None else env
    value = str(env.get("WEBSEC_GATE_FAIL_ON") or DEFAULT_FAIL_ON).lower()
    return value if value in _THRESHOLDS else DEFAULT_FAIL_ON


def effective_min_confidence(env=None) -> str:
    env = os.environ if env is None else env
    value = str(env.get("WEBSEC_GATE_MIN_CONFIDENCE") or "low").lower()
    return value if value in ("low", "medium", "high") else "low"


def _payload() -> dict:
    """PostToolUse sends its event as JSON on stdin. Malformed input is not our problem to fix."""
    try:
        raw = sys.stdin.read(_MAX_STDIN + 1)
    except Exception as error:
        print(f"[websec] could not read hook payload from stdin ({type(error).__name__}) — skipping check.",
              file=sys.stderr)
        return {}
    if len(raw) > _MAX_STDIN:
        print(f"[websec] hook payload exceeded {_MAX_STDIN} bytes — truncating input; skipping check.",
              file=sys.stderr)
        return {}
    try:
        data = json.loads(raw) if raw.strip() else {}
    except ValueError:
        print("[websec] malformed JSON hook payload on stdin — skipping check.", file=sys.stderr)
        return {}
    return data if isinstance(data, dict) else {}


def edited_paths(event: dict) -> list[str]:
    """Absolute paths this tool call wrote. Edit/Write/MultiEdit all carry `file_path`."""
    tool_input = event.get("tool_input")
    if not isinstance(tool_input, dict):
        return []
    out = []
    for key in ("file_path", "notebook_path"):
        value = tool_input.get(key)
        if isinstance(value, str) and value.strip():
            out.append(value)
    return out


def _repo_root(start: Path) -> Path | None:
    try:
        from .git_read import run
        proc = run(start, "rev-parse", "--show-toplevel", timeout=GIT_TIMEOUT_SECONDS)
    except Exception:
        return None
    if proc.returncode != 0:
        return None
    root = proc.stdout.strip()
    return Path(root) if root else None


def run(event: dict | None = None, *, env: dict | None = None) -> int:
    """Return the process exit code: 0 = pass or not applicable, 2 = blocking findings."""
    env = os.environ if env is None else env
    try:
        event = _payload() if event is None else event
        if not isinstance(event, dict):
            return 0

        paths = [p for p in edited_paths(event) if is_analyzable_path(p, include_json=False)]
        if not paths:
            return 0                                   # a docs or config edit costs nothing

        cwd = event.get("cwd") or env.get("CLAUDE_PROJECT_DIR") or os.getcwd()
        root = _repo_root(Path(cwd)) or Path(cwd)
        resolved_root = Path(root).resolve()

        relative = []
        for raw in paths:
            try:
                candidate = Path(raw)
                if not candidate.is_absolute():
                    candidate = Path(cwd) / candidate
                relative.append(candidate.resolve().relative_to(resolved_root).as_posix())
            except (ValueError, OSError):
                continue                               # written outside the repo: not ours to gate
        if not relative:
            return 0

        # IN-PROCESS, not a subprocess. Two reasons, both learned the hard way:
        #   * a subprocess exiting 1 for "module not found" is indistinguishable from the gate exiting 1
        #     for "blocking findings", so a BROKEN check read as a FINDING and blocked the loop;
        #   * it avoids a second interpreter start (~0.2s) on every edit.
        # The harness's own hook timeout is the outer guard.
        from . import gate as _gate
        from . import __version__ as _version
        result = _gate.evaluate(Path(root), relative, effective_fail_on(env),
                                version=_version, scope_source="agent-hook",
                                min_confidence=effective_min_confidence(env))
    except Exception as error:
        # FAIL OPEN, LOUDLY. A security check that blocks every edit when it is broken gets
        # uninstalled within the hour, and then there is no check at all.
        print(f"[websec] gate could not run ({type(error).__name__}: {error}) — NOT blocking. "
              "This edit was not security-checked.", file=sys.stderr)
        return 0

    if not result.get("passed"):
        # Exit 2 is what the harness shows to the model. This text IS the retry signal.
        sys.stderr.write(_gate.render_text(result).strip() + "\n")
        if result.get("blocking_count"):
            sys.stderr.write("\nThis check ran on the file you just edited. Fix the finding above, or "
                             "explain why it is a false positive.\n")
        return 2
    return 0


def main() -> int:
    return run()


if __name__ == "__main__":
    raise SystemExit(main())
