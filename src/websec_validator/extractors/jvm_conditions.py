"""Spring `@Conditional…`/`@Profile`/`@Order` annotations and the string constants of JVM sources.

A security library usually ships two filter chains, one for production and an open one for local work,
and a property selects between them. Which one applies to a service depends on that property, so the
condition is evaluated against the service's own base configuration, never guessed from file order.
"""
# @implements websec.large-monorepo-scans#FR-008
from __future__ import annotations

import re

from .jvm import _operands, balanced_end, mask_literals, string_literals
from .syntax import without_comments

_CLASS = re.compile(r"\b(?:class|object|interface)\s+(\w+)")
_MODIFIER = re.compile(r"(?:public|protected|private|internal|static|final|abstract|open|override|sealed|data|fun)$")
_CONDITION = re.compile(r"@(ConditionalOnProperty|ConditionalOnBooleanProperty|Profile|ConditionalOnMissingBean"
                        r"|ConditionalOnDefaultWebSecurity)\b")
_DEV_PROFILE = re.compile(r"(?i)(?:local|dev|develop|development|test|tests|testing|it|e2e|mock|ci)(?:[-_]\w+)?$")
_PROD_PROFILE = re.compile(r"(?i)prod(?:uction)?$")
_CONSTANT = re.compile(r"\b(?:static\s+final|final\s+static)\s+String\s*(?:\[\s*\]\s*)?(\w+)\s*(?:\[\s*\])?\s*="
                       r"|\bconst\s+val\s+(\w+)\s*(?::\s*String\s*)?=")
_ARRAY = re.compile(r"(?:new\s+String\s*\[\s*\]\s*)?\{(.*)\}$|(?:arrayOf|List\s*\.\s*of|Set\s*\.\s*of|listOf|setOf)\s*\((.*)\)$", re.S)
_CONFIG_FILES = tuple(f"{folder}{name}.{suffix}" for folder in ("", "config/") for name in ("bootstrap", "application")
                      for suffix in ("properties", "yml", "yaml"))


def split_top_level(expression: str) -> list[str]:
    """The comma-separated parts of an argument list, literals and nested calls kept whole."""
    masked, depth, start, parts = mask_literals(expression), 0, 0, []
    for i, char in enumerate(masked):
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
        elif char == "," and depth == 0:
            parts.append(expression[start:i])
            start = i + 1
    return [part.strip() for part in [*parts, expression[start:]] if part.strip()]


def annotations_before(text: str, masked: str, position: int) -> tuple[str, int]:
    """(annotation text, its start) directly before a declaration, across modifiers."""
    start = i = position
    while True:
        while i and masked[i - 1].isspace():
            i -= 1
        end = i
        if i and masked[i - 1] == ")":
            depth = 0
            while i:
                i -= 1
                depth += (masked[i] == ")") - (masked[i] == "(")
                if depth == 0:
                    break
            while i and masked[i - 1].isspace():
                i -= 1
        word_end = i
        while i and (masked[i - 1].isalnum() or masked[i - 1] in "_.$"):
            i -= 1
        word = masked[i:word_end]
        if word and i and masked[i - 1] == "@":
            i -= 1
        elif not (word_end == end and (_MODIFIER.match(word) or word.endswith("."))):
            return text[start:position], start
        start = i


def conditions_at(text: str, masked: str, position: int) -> tuple[list[dict], str]:
    """Every condition on a bean method and on the classes around it, with the method's annotations."""
    own, _start = annotations_before(text, masked, position)
    blocks = [own]
    for declaration in _CLASS.finditer(masked, 0, position):
        opening = masked.find("{", declaration.end())
        if 0 <= opening < position < balanced_end(masked, opening):
            blocks.append(annotations_before(text, masked, declaration.start())[0])
    return [row for block in blocks for row in parse_conditions(block)], own


def parse_conditions(block: str) -> list[dict]:
    rows, masked = [], mask_literals(block)
    for match in _CONDITION.finditer(masked):
        opening = re.compile(r"\s*\(").match(masked, match.end())
        args = block[opening.end():balanced_end(masked, opening.end() - 1) - 1] if opening else ""
        named = {}
        for part in split_top_level(args):
            key = re.match(r"(\w+)\s*=\s*(?!=)", part)
            named[key[1] if key else "value"] = part[key.end():] if key else part
        values = string_literals(named.get("name") or named.get("value") or "")
        if match[1] == "Profile":
            rows.append({"kind": "profile", "names": values})
        elif match[1].startswith("ConditionalOnMissing") or match[1] == "ConditionalOnDefaultWebSecurity":
            if not args.strip() or "FilterChain" in args or match[1] == "ConditionalOnDefaultWebSecurity":
                rows.append({"kind": "fallback"})
        elif values:
            prefix = (string_literals(named.get("prefix", "")) or [""])[0].rstrip(".")
            boolean = match[1] == "ConditionalOnBooleanProperty"
            having = (string_literals(named.get("havingValue", "")) or [""])[0]
            if boolean:
                having = named.get("havingValue", "true").strip()
            rows.append({"kind": "property", "names": [f"{prefix}.{v}" if prefix else v for v in values],
                         "having": having, "if_missing": named.get("matchIfMissing", "").strip() == "true"})
    return rows


def order_of(block: str) -> int:
    """`@Order` of a bean. Without one Spring puts the chain last."""
    match = re.search(r"@Order\s*\(\s*(?:value\s*=\s*)?([^)]*)\)", block)
    if not match:
        return 2 ** 31 - 1
    total, known = 0, False
    for sign, term in re.findall(r"([+-]?)\s*([\w.]+)", match[1]):
        name = term.rsplit(".", 1)[-1]
        value = (-2 ** 31 if name == "HIGHEST_PRECEDENCE" else 2 ** 31 - 1 if name == "LOWEST_PRECEDENCE"
                 else int(term.replace("_", "")) if term.replace("_", "").isdigit() else None)
        if value is None:
            return 2 ** 31 - 1
        total, known = total + (-value if sign == "-" else value), True
    return total if known else 2 ** 31 - 1


def _relaxed(key: str) -> str:
    return re.sub(r"[-_]", "", key).lower()


def flatten_config(text: str, suffix: str) -> dict[str, str]:
    """Scalar settings of a base Spring configuration file; documents bound to a profile are left out."""
    out: dict[str, str] = {}
    documents = re.split(r"(?m)^---\s*$" if suffix != "properties" else r"(?m)^#---\s*$", text)
    for document in documents:
        rows: dict[str, str] = {}
        stack: list[tuple[int, str]] = []
        for line in document.splitlines():
            if not line.strip() or line.lstrip().startswith(("#", "!", "- ")):
                continue
            if suffix == "properties":
                key, _sep, value = line.partition("=") if "=" in line else line.partition(":")
                rows[_relaxed(key.strip())] = value.strip()
                continue
            match = re.match(r"(\s*)[\"']?([\w.\[\]-]+)[\"']?\s*:(?:\s+(.*))?$", line)
            if not match:
                continue
            indent = len(match[1])
            while stack and stack[-1][0] >= indent:
                stack.pop()
            stack.append((indent, match[2]))
            value = re.sub(r"\s+#.*$", "", match[3] or "").strip().strip("\"'")
            if value:
                rows[_relaxed(".".join(name for _i, name in stack))] = value
        if any(key.startswith(("spring.config.activate.onprofile", "spring.profiles")) and key != "spring.profiles.active"
               and not key.startswith(("spring.profiles.include", "spring.profiles.group", "spring.profiles.default"))
               for key in rows):
            continue
        out.update(rows)
    return out


class Conditions:
    """Evaluates chain conditions for a module, and resolves string constants on demand."""

    def __init__(self, ctx):
        self.ctx = ctx
        self._settings: dict[str, dict] = {}
        self._constants: dict[str, dict] = {}

    def settings(self, module: str) -> dict[str, str]:
        if module not in self._settings:
            merged: dict[str, str] = {}
            for name in _CONFIG_FILES:
                path = self.ctx.root / module / "src/main/resources" / name
                text = self.ctx.text(path)
                if text:
                    merged.update(flatten_config(text, name.rsplit(".", 1)[-1]))
            self._settings[module] = merged
        return self._settings[module]

    def inactive(self, conditions: list[dict], module: str) -> str:
        """Why this bean is off by default in `module`, or "" when it is on or cannot be decided."""
        for row in conditions:
            if row["kind"] == "profile":
                active = {name.strip() for name in self.settings(module).get("spring.profiles.active", "").split(",")}
                names = [name.strip() for name in row["names"]]
                if names and not active & set(names) and all(
                        _DEV_PROFILE.match(name) or (name.startswith("!") and _PROD_PROFILE.match(name[1:])) for name in names):
                    return "profile " + ", ".join(names)
            elif row["kind"] == "property":
                for name in row["names"]:
                    value = self.settings(module).get(_relaxed(name))
                    placeholder = re.fullmatch(r"\$\{[^:}]*(?::([^}]*))?\}", value or "")
                    if placeholder:
                        value = placeholder[1]
                    if value is None:
                        matches = row["if_missing"]
                    else:
                        value = value.strip().strip("\"'").lower()
                        matches = value == row["having"].lower() if row["having"] else value != "false"
                    if not matches:
                        return f"{name}={row['having'] or '(any value but false)'}"
        return ""

    # -- constants ---------------------------------------------------------------------------------
    def _file_constants(self, rel: str) -> dict[str, str]:
        if rel not in self._constants:
            path = self.ctx.root / rel
            text = without_comments(self.ctx.text(path), path.suffix.lower())
            masked, found = mask_literals(text), {}
            for match in _CONSTANT.finditer(masked):
                stop = re.compile(r";" if match[1] else r"\n").search(masked, match.end())
                found.setdefault(match[1] or match[2], text[match.end():stop.start() if stop else len(text)].strip())
            self._constants[rel] = found
        return self._constants[rel]

    def strings(self, expression: str, rel: str, _depth: int = 0) -> list[str] | None:
        """Values of a constant string (or string array) expression in file `rel`; None when unknown."""
        expression = expression.strip()
        if _depth > 8 or not expression:
            return None
        array = _ARRAY.match(expression)
        if array:
            values = [self.strings(part, rel, _depth + 1) for part in split_top_level(array[1] or array[2] or "")]
            return None if None in values else [value for row in values for value in row]
        operands = _operands(expression)
        if len(operands) > 1:
            text = ""
            for operand in operands:
                value = self.strings(operand, rel, _depth + 1)
                if value is None or len(value) != 1:
                    return None
                text += value[0]
            return [text]
        if expression[0] == '"':
            literals = string_literals(expression)
            return literals if len(literals) == 1 and "${" not in literals[0] and re.search(r"(?<!\\)\"$", expression) else None
        if re.fullmatch(r"\w+", expression):
            value = self._file_constants(rel).get(expression)
            return None if value is None else self.strings(value, rel, _depth + 1)
        qualified = re.fullmatch(r"(?:\w+\s*\.\s*)*?(\w+)\s*\.\s*(\w+)", expression)
        if qualified:
            files = [rel] if qualified[1] == re.sub(r"\.\w+$", "", rel.rsplit("/", 1)[-1]) else [
                self.ctx.rel(path) for suffix in ("java", "kt") for path in self.ctx.glob(f"**/{qualified[1]}.{suffix}", limit=50)]
            files.sort(key=lambda other: -len(_common(other, rel)))
            for other in files[:1] or [rel]:
                value = self._file_constants(other).get(qualified[2])
                if value is not None:
                    return self.strings(value, other, _depth + 1)
        return None


def _common(left: str, right: str) -> list[str]:
    out = []
    for a, b in zip(left.split("/"), right.split("/")):
        if a != b:
            break
        out.append(a)
    return out
