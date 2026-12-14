"""Shared `.websec-ignore` pattern kind and path-component matcher."""

from __future__ import annotations

import fnmatch
import re

_PATTERN_EXT = re.compile(r"\.[A-Za-z0-9_-]{1,10}$")


def _pattern_kind(pattern: str) -> str:
    text = pattern.strip()
    if text.lower().startswith("category:"):
        return "category"
    if "/" in text or any(c in text for c in "*?[") or _PATTERN_EXT.search(text):
        return "path"
    return "word"


def _match_segments(pat_parts: list[str], path_parts: list[str]) -> bool:
    if not pat_parts:
        return not path_parts
    head = pat_parts[0]
    if head == "**":
        if len(pat_parts) == 1:
            return True
        return any(_match_segments(pat_parts[1:], path_parts[idx:]) for idx in range(len(path_parts) + 1))
    if not path_parts:
        return False
    if "*" in head or "?" in head or "[" in head:
        if not fnmatch.fnmatchcase(path_parts[0], head):
            return False
    elif path_parts[0] != head:
        return False
    return _match_segments(pat_parts[1:], path_parts[1:])


def _path_match(pattern: str, path: str) -> bool:
    pat = pattern.strip().replace("\\", "/").lower()
    anchored = pat.startswith("/")
    pat = pat.lstrip("/")
    while pat.startswith("**/"):
        pat, anchored = pat[3:], False
    dir_only = pat.endswith("/")
    pat = pat.rstrip("/")
    pat_parts = [part for part in pat.split("/") if part]
    parts = [part for part in path.lower().split("/") if part]
    if not pat_parts or not parts:
        return False
    for start in ([0] if anchored else range(len(parts))):
        for end in range(start + 1, len(parts) + 1):
            if dir_only and end == len(parts):
                continue
            if _match_segments(pat_parts, parts[start:end]):
                return True
    return False
