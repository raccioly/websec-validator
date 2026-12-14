"""Hook installation, status, and bypass-ledger management without CLI runner imports."""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

MARKER_START = "# >>> websec-validator guardrail >>>"
MARKER_END = "# <<< websec-validator guardrail <<<"

_PATH_ALLOWED = re.compile(r"[^a-zA-Z0-9/_.@:\\ -]")
BYPASS_LOG = "websec-guardrail/bypass.jsonl"

AGENT_HOOK_COMMAND = "websec-agent-hook"
AGENT_HOOK_MODULE = "websec_validator.agenthook"
AGENT_HOOK_MATCHER = "Write|Edit|MultiEdit"
AGENT_HOOK_EVENT = "PostToolUse"


def _safe_pinned_python() -> str:
    exe = sys.executable or ""
    return "" if _PATH_ALLOWED.search(exe) else exe


def _git_root(path: Path) -> Path | None:
    try:
        res = subprocess.run(["git", "-c", "core.fsmonitor=false", "-C", str(path), "rev-parse", "--show-toplevel"],
                             capture_output=True, text=True, timeout=20, stdin=subprocess.DEVNULL)
    except (OSError, FileNotFoundError, subprocess.SubprocessError):
        return None
    top = res.stdout.strip()
    return Path(top) if res.returncode == 0 and top else None


def _hooks_dir(root: Path) -> Path:
    """Resolve the git hooks dir (respects worktrees + core.hooksPath); fall back to .git/hooks."""
    try:
        res = subprocess.run(["git", "-c", "core.fsmonitor=false", "-C", str(root), "rev-parse", "--git-path", "hooks"],
                             capture_output=True, text=True, timeout=20, stdin=subprocess.DEVNULL)
        raw = res.stdout.strip()
        if res.returncode == 0 and raw and not any(c in raw for c in ("\n", "\r", "\x00")):
            d = (root / raw).resolve()
            if d.name == "_" and d.parent.name == ".husky":
                d = d.parent
            d.mkdir(parents=True, exist_ok=True)
            return d
    except (OSError, FileNotFoundError):
        pass
    d = (root / ".git" / "hooks").resolve()
    d.mkdir(parents=True, exist_ok=True)
    return d


def _agent_hook_entry(command: str) -> dict:
    return {"matcher": AGENT_HOOK_MATCHER,
            "hooks": [{"type": "command", "command": command, "timeout": 30}]}


def _is_ours(group: dict) -> bool:
    if not isinstance(group, dict):
        return False
    for hook in group.get("hooks") or []:
        command = str(hook.get("command", "")) if isinstance(hook, dict) else ""
        if AGENT_HOOK_COMMAND in command or AGENT_HOOK_MODULE in command:
            return True
    return False


def agent_hook_command() -> str:
    """Prefer the installed console script; fall back to the pinned interpreter."""
    if shutil.which(AGENT_HOOK_COMMAND):
        return AGENT_HOOK_COMMAND
    pinned = _safe_pinned_python()
    if pinned:
        return f"{shlex.quote(pinned)} -I -m websec_validator.agenthook"
    return f"{AGENT_HOOK_COMMAND}"


def install_agent_hook(project_dir, *, uninstall: bool = False, settings_path=None) -> dict:
    """Add (or remove) the PostToolUse gate in .claude/settings.json."""
    root = Path(project_dir).expanduser().resolve()
    path = Path(settings_path) if settings_path else root / ".claude" / "settings.json"
    if settings_path is None:
        from .output import checked_path
        try:
            path = checked_path(root, ".claude/settings.json")
        except OSError as error:
            return {"ok": False, "path": str(path), "error": str(error)}
    data: dict = {}
    if path.is_file():
        try:
            loaded = json.loads(path.read_text(encoding="utf-8") or "{}")
            data = loaded if isinstance(loaded, dict) else {}
        except ValueError as error:
            return {"ok": False, "path": str(path), "error": f"settings.json is not valid JSON: {error}"}

    hooks_block = data.get("hooks")
    if not isinstance(hooks_block, dict):
        hooks_block = {}
    raw_groups = hooks_block.get(AGENT_HOOK_EVENT)
    groups = [g for g in (raw_groups if isinstance(raw_groups, list) else []) if isinstance(g, dict)]
    kept = [g for g in groups if not _is_ours(g)]
    removed = len(groups) - len(kept)

    if uninstall:
        if kept:
            hooks_block[AGENT_HOOK_EVENT] = kept
        else:
            hooks_block.pop(AGENT_HOOK_EVENT, None)
        action = "removed" if removed else "not-installed"
    else:
        command = agent_hook_command()
        hooks_block[AGENT_HOOK_EVENT] = kept + [_agent_hook_entry(command)]
        action = "replaced" if removed else "installed"

    if hooks_block:
        data["hooks"] = hooks_block
    else:
        data.pop("hooks", None)
    content = json.dumps(data, indent=2) + "\n"
    if settings_path is None:
        from .output import write_text
        try:
            write_text(root, ".claude/settings.json", content)
        except OSError as error:
            return {"ok": False, "path": str(path), "error": str(error)}
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    return {"ok": True, "path": str(path), "action": action, "event": AGENT_HOOK_EVENT,
            "matcher": AGENT_HOOK_MATCHER}


def agent_hook_status(project_dir, settings_path=None) -> dict:
    root = Path(project_dir).expanduser().resolve()
    path = Path(settings_path) if settings_path else root / ".claude" / "settings.json"
    if settings_path is None:
        from .output import checked_path
        try:
            path = checked_path(root, ".claude/settings.json")
        except OSError as error:
            return {"installed": False, "path": str(path), "error": str(error)}
    if not path.is_file():
        return {"installed": False, "path": str(path)}
    try:
        data = json.loads(path.read_text(encoding="utf-8") or "{}")
    except ValueError:
        return {"installed": False, "path": str(path), "error": "settings.json is not valid JSON"}
    hooks_block = data.get("hooks") if isinstance(data, dict) else None
    raw_groups = hooks_block.get(AGENT_HOOK_EVENT) if isinstance(hooks_block, dict) else None
    groups = raw_groups if isinstance(raw_groups, list) else []
    return {"installed": any(_is_ours(g) for g in groups if isinstance(g, dict)), "path": str(path)}


def read_bypasses(repo, limit: int = 50) -> dict:
    """Honoured WEBSEC_SKIP_HOOK bypasses recorded by the installed hook."""
    out: dict = {"records": [], "count": 0,
                 "limitation": ("cannot observe --no-verify, an uninstalled hook or a deleted hook; "
                                "an empty list is not evidence that no bypass occurred")}
    try:
        from . import git_read
        git_dir = git_read.run(repo, "rev-parse", "--git-dir", timeout=10)
        if git_dir.returncode != 0:
            return out
        base = (Path(repo) / git_dir.stdout.strip()).resolve()
        log = base / BYPASS_LOG
        if log.is_symlink() or not log.is_file() or log.stat().st_size > 1024 * 1024:
            return out
        lines = log.read_text(encoding="utf-8", errors="replace").splitlines()[-limit:]
    except Exception:
        return out
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            out["records"].append(json.loads(line))
        except ValueError:
            out["records"].append({"event": "bypass", "unparsed": True})
    out["count"] = len(out["records"])
    return out


def _script(pre_push: bool = False, *, pinned_fn=None) -> str:
    package_parent = str(Path(__file__).resolve().parent.parent)
    entry = ("import sys\nsys.path.insert(0, " + repr(package_parent) + ")\n"
             "try:\n from websec_validator.hooks import run_guardrail\n"
             "except Exception as error:\n print('websec runtime unavailable: ' + str(error), file=sys.stderr); sys.exit(2)\n"
             f"sys.exit(run_guardrail(pre_push={pre_push!r}))")
    pinned = shlex.quote((pinned_fn or _safe_pinned_python)())
    missing_rc = 2 if pre_push else 0
    hook_kind = "pre-push" if pre_push else "post-commit"
    return f"""{MARKER_START}
(
if [ "${{WEBSEC_SKIP_HOOK:-0}}" = "1" ]; then
    _WS_GD=$(git rev-parse --git-dir 2>/dev/null || echo ".git")
    _WS_DIR="$_WS_GD/websec-guardrail"
    _WS_HEAD=$(git rev-parse HEAD 2>/dev/null || echo unknown)
    _WS_TS=$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo unknown)
    if mkdir -p "$_WS_DIR" 2>/dev/null; then
        printf '{{"event":"bypass","hook":"%s","head":"%s","at":"%s","scanned":false,"via":"WEBSEC_SKIP_HOOK","limitation":"websec cannot observe --no-verify or a removed hook; absence of a bypass record is NOT evidence that no bypass occurred"}}\\n' \
            "{hook_kind}" "$_WS_HEAD" "$_WS_TS" >> "$_WS_DIR/bypass.jsonl" 2>/dev/null || true
    fi
    echo "[websec hook] BYPASSED via WEBSEC_SKIP_HOOK — no scan ran; recorded in $_WS_DIR/bypass.jsonl" >&2
    exit 0
fi
_PINNED={pinned}
if [ -n "$_PINNED" ] && [ -x "$_PINNED" ]; then
    _PYTHON="$_PINNED"
elif command -v python3 >/dev/null 2>&1; then
    _PYTHON=$(command -v python3)
else
    echo "[websec hook] Python unavailable; security execution incomplete." >&2
    exit {missing_rc}
fi
# The trusted runner invokes websec_validator.cli using argument arrays.
# {"Blocking policy: --fail-on and --require-complete." if pre_push else "Advisory execution; accepted gate baseline is unchanged."}
"$_PYTHON" -I -c {shlex.quote(entry)}
_WEBSEC_RC=$?
if [ "$_WEBSEC_RC" -ne 0 ]; then
    echo "[websec hook] security check did not pass (exit $_WEBSEC_RC)." >&2
fi
{"exit $_WEBSEC_RC" if pre_push else "exit 0"}
)
_WEBSEC_RC=$?
if [ "$_WEBSEC_RC" -ne 0 ]; then exit "$_WEBSEC_RC"; fi
{MARKER_END}
"""


def _strip_section(content: str) -> str:
    return re.sub(rf"{re.escape(MARKER_START)}.*?{re.escape(MARKER_END)}\n?", "",
                  content, flags=re.DOTALL)


def _write_hook(hooks_dir: Path, name: str, script: str, *, shell_fragment: bool = False) -> str:
    from .output import checked_path, write_text
    hook_path = checked_path(hooks_dir, name)
    if hook_path.exists():
        try:
            content = hook_path.read_text(encoding="utf-8")
        except UnicodeDecodeError as error:
            raise RuntimeError(f"refusing to modify non-UTF-8 hook {hook_path}; chain websec explicitly") from error
        first = content.splitlines()[0] if content else ""
        shell = re.fullmatch(r"#!\s*(?:/bin/(?:ba)?sh|/usr/bin/(?:ba)?sh|/usr/bin/env (?:ba)?sh)", first)
        fragment = shell_fragment and not first.startswith("#!")
        if content.strip() and not shell and not fragment:
            raise RuntimeError(f"refusing to modify non-shell hook {hook_path}; chain websec explicitly")
        if MARKER_START in content:
            content = _strip_section(content)
        lines = content.splitlines(keepends=True)
        if fragment:
            merged = "#!/bin/sh\n" + script + content
        else:
            merged = lines[0].rstrip("\r\n") + "\n" + script + "".join(lines[1:]) if lines else "#!/bin/sh\n" + script
        write_text(hooks_dir, name, merged.replace("\r\n", "\n"))
        if hasattr(os, "chmod"):
            hook_path.chmod(0o755)
        return f"updated {name} hook at {hook_path}"
    write_text(hooks_dir, name, "#!/bin/sh\n" + script)
    if hasattr(os, "chmod"):
        hook_path.chmod(0o755)
    return f"installed {name} hook at {hook_path}"


def _remove_hook(hooks_dir: Path, name: str) -> str:
    hook_path = hooks_dir / name
    if not hook_path.exists():
        return f"no {name} hook — nothing to remove"
    if hook_path.is_symlink():
        return f"refusing to modify symlinked {name} hook at {hook_path}"
    try:
        content = hook_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as error:
        return f"could not read {name} hook at {hook_path}: {error}"
    if MARKER_START not in content:
        return f"websec section not in {name} — nothing to remove"
    stripped = _strip_section(content).strip()
    if not stripped or stripped in ("#!/bin/sh", "#!/bin/bash"):
        hook_path.unlink()
        return f"removed {name} hook at {hook_path}"
    hook_path.write_text(stripped + "\n", encoding="utf-8", newline="\n")
    return f"removed websec section from {name} at {hook_path} (other hook content preserved)"


def install(path: Path | None = None, *, pre_push: bool = False, script_fn=None) -> str:
    root = _git_root(path or Path("."))
    if root is None:
        raise RuntimeError(f"no git repository at or above {(path or Path('.')).resolve()}")
    hooks_dir = _hooks_dir(root)
    name = "pre-push" if pre_push else "post-commit"
    fn = script_fn or _script
    return _write_hook(hooks_dir, name, fn(pre_push), shell_fragment=hooks_dir.name == ".husky")


def uninstall(path: Path | None = None) -> str:
    root = _git_root(path or Path("."))
    if root is None:
        raise RuntimeError(f"no git repository at or above {(path or Path('.')).resolve()}")
    hooks_dir = _hooks_dir(root)
    return " · ".join(_remove_hook(hooks_dir, n) for n in ("post-commit", "pre-push"))


def status(path: Path | None = None) -> str:
    root = _git_root(path or Path("."))
    if root is None:
        return "not a git repository — nothing to report"
    hooks_dir = _hooks_dir(root)
    lines = [f"websec guardrail hooks in {hooks_dir}:"]
    for name in ("post-commit", "pre-push"):
        hook_path = hooks_dir / name
        present = hook_path.exists() and MARKER_START in hook_path.read_text(encoding="utf-8")
        lines.append(f"  {'✓' if present else '·'} {name}")
    return "\n".join(lines)
