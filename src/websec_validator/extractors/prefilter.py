"""Skip a regular expression when the text cannot contain a match.

Most detector patterns match nothing in most files, but the engine still tries every position of
the text. Many patterns can only match text that holds one of a few literals (`jwt.verify`,
`crossDomain`), and a substring test for those is far cheaper. The literals come from the compiled
pattern itself, so a detector cannot drift from its filter, and a pattern with no such literals is
used as it is. This changes speed only: a skipped search is one that had no match.
"""
from __future__ import annotations

import re

try:
    from re import _constants as _op
    from re import _parser
except ImportError:                       # a different regex implementation: never filter
    _op = _parser = None

MIN_LITERAL = 3
MAX_LITERALS = 48
MIN_TEXT = 512                            # on a shorter text the search itself is as cheap


def _better(best, candidate):
    """The set whose shortest literal is longest, then the smaller set."""
    if not candidate or len(candidate) > MAX_LITERALS:
        return best
    if best is None:
        return candidate
    rank = lambda values: (min(map(len, values)), -len(values))   # noqa: E731
    return candidate if rank(candidate) > rank(best) else best


def _required(tokens) -> set[str] | None:
    """Literals of which every match of `tokens` contains at least one, or None if unknown."""
    best, run = None, ""
    for op, argument in tokens:
        if op is _op.LITERAL:
            run += chr(argument)
            continue
        if run:
            best, run = _better(best, {run}), ""
        inner = None
        if op is _op.SUBPATTERN:
            _group, added, removed, inside = argument
            inner = None if added or removed else _required(inside)
        elif op is _op.BRANCH:
            branches = [_required(branch) for branch in argument[1]]
            inner = None if any(branch is None for branch in branches) else set().union(*branches)
        elif op in (_op.MAX_REPEAT, _op.MIN_REPEAT) and argument[0] >= 1:
            inner = _required(argument[2])
        best = _better(best, inner)
    return _better(best, {run}) if run else best


def required_literals(pattern: re.Pattern) -> tuple[str, ...]:
    """The literals to test for (lowercase for a case-insensitive pattern); empty = do not filter."""
    if _parser is None or not isinstance(pattern.pattern, str):
        return ()
    try:
        literals = _required(_parser.parse(pattern.pattern, pattern.flags))
    except Exception:                     # an unexpected token layout only costs the speed-up
        return ()
    if not literals or min(map(len, literals)) < MIN_LITERAL:
        return ()
    if pattern.flags & re.IGNORECASE:
        if not all(literal.isascii() for literal in literals):
            return ()
        literals = {literal.lower() for literal in literals}
    # A literal that contains another one adds nothing.
    return tuple(sorted(value for value in literals
                        if not any(other != value and other in value for other in literals)))


_lowered: tuple[str, str] = ("", "")      # the last text and its lowercase form


def _lower(text: str) -> str:
    global _lowered
    if _lowered[0] is not text:
        _lowered = (text, text.lower())
    return _lowered[1]


class Prefiltered:
    """A compiled pattern with a literal test in front of each whole-text search."""

    __slots__ = ("_literals", "_fold", "_pattern", "match", "fullmatch")

    def __init__(self, pattern: re.Pattern, literals: tuple[str, ...]):
        self._pattern, self._literals = pattern, literals
        self._fold = bool(pattern.flags & re.IGNORECASE)
        self.match, self.fullmatch = pattern.match, pattern.fullmatch

    def __getattr__(self, name):          # everything else (`pattern`, `flags`, `split`) is unchanged
        return getattr(self._pattern, name)

    def possible(self, text: str) -> bool:
        if len(text) < MIN_TEXT:
            return True
        if self._fold:
            # Outside ASCII, case-insensitive matching has pairs that `lower()` does not produce.
            if not text.isascii():
                return True
            text = _lower(text)
        for literal in self._literals:
            if literal in text:
                return True
        return False

    def search(self, text, *bounds):
        return self._pattern.search(text, *bounds) if self.possible(text) else None

    def finditer(self, text, *bounds):
        return self._pattern.finditer(text, *bounds) if self.possible(text) else iter(())

    def findall(self, text, *bounds):
        return self._pattern.findall(text, *bounds) if self.possible(text) else []

    def sub(self, replacement, text, count=0):
        return self._pattern.sub(replacement, text, count) if self.possible(text) else text


def prefiltered(pattern: str, flags: int = 0) -> "re.Pattern | Prefiltered":
    """`re.compile`, with the literal test in front where the pattern allows one."""
    compiled = re.compile(pattern, flags)
    literals = required_literals(compiled)
    return Prefiltered(compiled, literals) if literals else compiled
