"""Skip a regular expression when the text cannot contain a match.

Most detector patterns match nothing in most files, but the engine still tries every position of
the text. Many patterns can only match text that holds one of a few literals (`jwt.verify`,
`crossDomain`), and a substring test for those is far cheaper. The literals come from the compiled
pattern itself, so a detector cannot drift from its filter, and a pattern with no such literals is
used as it is. In a pattern `a|b|c`, only the alternatives whose literals are in the text are tried.
This changes speed only: what is skipped had no match.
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
MAX_REDUCED = 8                           # reduced forms kept for each pattern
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


# The only characters outside ASCII that match an ASCII letter with IGNORECASE (i, i, s, k).
_FOLDS_TO_ASCII = "\u0130\u0131\u017f\u212a"
_lowered: tuple[str, "str | None"] = ("", "")      # the last text and its lowercase form


def _lower(text: str) -> str | None:
    """The text to look for lowercase ASCII literals in; None when that would not be exact."""
    global _lowered
    if _lowered[0] is not text:
        exact = text.isascii() or not any(char in text for char in _FOLDS_TO_ASCII)
        _lowered = (text, text.lower() if exact else None)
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
            text = _lower(text)
            if text is None:
                return True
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


def _alternatives(pattern: re.Pattern) -> list[str]:
    """The sources of the top-level alternatives; empty when they cannot be taken apart safely."""
    if pattern.groups or pattern.flags & re.VERBOSE:
        return []                         # a removed group would renumber the others
    source = re.sub(r"\A\(\?[aimsu]+\)", "", pattern.pattern)      # these flags are in `pattern.flags`
    parts, start, depth, index, in_class = [], 0, 0, 0, False
    while index < len(source):
        char = source[index]
        if char == "\\":
            index += 2
            continue
        if in_class:
            in_class = char != "]"
        elif char == "[":
            in_class = True
            if source[index + 1:index + 2] == "^":
                index += 1
            if source[index + 1:index + 2] == "]":
                index += 1                # a leading `]` is a member of the class
        elif char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
        elif char == "|" and depth == 0:
            parts.append(source[start:index])
            start = index + 1
        index += 1
    return [*parts, source[start:]] if parts else []


class Alternatives(Prefiltered):
    """`a|b|c` without groups: search with the alternatives that the text can contain.

    The first match and its alternative stay the same, because a removed alternative matches nowhere
    in the text and the others keep their order.
    """

    __slots__ = ("_parts", "_reduced")

    def __init__(self, pattern: re.Pattern, parts: list[tuple[str, tuple[str, ...]]]):
        super().__init__(pattern, ())
        self._parts, self._reduced = parts, {}

    def _select(self, text: str):
        if len(text) < MIN_TEXT:
            return self._pattern
        if self._fold:
            text = _lower(text)
            if text is None:
                return self._pattern
        kept = []
        for index, (_source, literals) in enumerate(self._parts):
            if not literals:
                kept.append(index)
                continue
            for literal in literals:
                if literal in text:
                    kept.append(index)
                    break
        if not kept:
            return None
        if len(kept) == len(self._parts):
            return self._pattern
        key = tuple(kept)
        found = self._reduced.get(key)
        if found is None:
            if len(self._reduced) >= MAX_REDUCED:
                return self._pattern
            found = re.compile("|".join(self._parts[index][0] for index in kept), self._pattern.flags)
            self._reduced[key] = found
        return found

    def possible(self, text: str) -> bool:
        return self._select(text) is not None

    def search(self, text, *bounds):
        chosen = self._select(text)
        return chosen.search(text, *bounds) if chosen else None

    def finditer(self, text, *bounds):
        chosen = self._select(text)
        return chosen.finditer(text, *bounds) if chosen else iter(())

    def findall(self, text, *bounds):
        chosen = self._select(text)
        return chosen.findall(text, *bounds) if chosen else []

    def sub(self, replacement, text, count=0):
        chosen = self._select(text)
        return chosen.sub(replacement, text, count) if chosen else text


def filtered(compiled: re.Pattern) -> "re.Pattern | Prefiltered":
    parts = []
    try:
        for source in _alternatives(compiled):
            parts.append((source, required_literals(re.compile(source, compiled.flags))))
    except re.error:
        parts = []
    if any(literals for _source, literals in parts):
        return Alternatives(compiled, parts)
    literals = required_literals(compiled)
    return Prefiltered(compiled, literals) if literals else compiled


class Deferred(Prefiltered):
    """A pattern whose filter is built on first use.

    The detectors define hundreds of patterns at import, and a short command (`gate`, a Git hook, `--help`)
    uses few of them. The first use of a search method builds the filter and stores its methods here.
    """

    __slots__ = _DEFERRED = ("search", "finditer", "findall", "sub", "possible")

    def __init__(self, pattern: re.Pattern):
        super().__init__(pattern, ())

    def __getattr__(self, name):          # reached only for a slot that is still empty
        if name not in self._DEFERRED:
            return getattr(self._pattern, name)
        chosen = filtered(self._pattern)
        for method in self._DEFERRED[:-1]:
            setattr(self, method, getattr(chosen, method))
        self.possible = chosen.possible if isinstance(chosen, Prefiltered) else _always
        return object.__getattribute__(self, name)


def _always(text: str) -> bool:
    return True


def prefiltered(pattern: str, flags: int = 0) -> Prefiltered:
    """`re.compile`, with the literal test in front where the pattern allows one."""
    return Deferred(re.compile(pattern, flags))
