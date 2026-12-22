"""Small, bounded syntax helpers for evidence-local heuristics; not a dataflow engine.

Offsets remain in the original source. Unsupported or ambiguous expressions retain
security leads instead of being interpreted as proof that a control is effective.
"""
from __future__ import annotations

import ast
from bisect import bisect_right
import hashlib
import io
import re
import tokenize
import sys
from collections import OrderedDict
from contextlib import contextmanager
from contextvars import ContextVar
from functools import wraps
from pathlib import Path

MAX_EXPRESSION = 8192
# Large enough for every file of a large monorepo: a least-recently-used cache smaller than the
# tree gets no hit at all, because each extractor walks the files in the same order. These are
# ceilings; a small repository retains only its own text.
MAX_DERIVED_TEXT_BYTES = 512 * 1024 * 1024
MAX_DERIVED_TEXT_ENTRIES = 100_000
MAX_LITERAL_ENTRIES = 1024               # lists of offsets are much larger than the text they index


class _TextCache:
    """Bound retained strings separately from the reader's raw-source budget."""

    def __init__(self, max_bytes: int, max_entries: int):
        self.max_bytes = max(0, max_bytes)
        self.max_entries = max(0, max_entries)
        self.entries = OrderedDict()
        self.literal_entries = OrderedDict()
        self.derived_entries = OrderedDict()
        self.derived_bytes = 0
        self.retained_bytes = 0

    def transform(self, text: str, suffix: str) -> str:
        key = (text, suffix)
        cached = self.entries.get(key)
        if cached is not None:
            self.entries.move_to_end(key)
            return cached[0]
        result = _without_comments(text, suffix)
        # Conservatively count shared strings for every entry. Container overhead
        # is additionally bounded by max_entries; this is not a process RSS cap.
        size = sum(sys.getsizeof(value) for value in (text, suffix, result, key))
        if not self.max_entries or size > self.max_bytes:
            return result  # admission failure changes speed, never analysis
        while self.entries and (len(self.entries) >= self.max_entries
                                or self.retained_bytes + size > self.max_bytes):
            _, (_, removed_size) = self.entries.popitem(last=False)
            self.retained_bytes -= removed_size
        self.entries[key] = (result, size)
        self.retained_bytes += size
        return result

    def derived(self, kind: str, text: str, compute):
        """Reuse a pure function of one text. Callers must not modify the returned value."""
        key = (kind, text)
        cached = self.derived_entries.get(key)
        if cached is not None:
            self.derived_entries.move_to_end(key)
            return cached[0]
        result = compute(text)
        # A masked copy costs its length; a list of function spans is far smaller than its source.
        size = sys.getsizeof(text) + (sys.getsizeof(result) if isinstance(result, str) else 200 * len(result))
        if not self.max_entries or size > self.max_bytes:
            return result
        while self.derived_entries and (len(self.derived_entries) >= self.max_entries
                                        or self.derived_bytes + size > self.max_bytes):
            _, (_, removed_size) = self.derived_entries.popitem(last=False)
            self.derived_bytes -= removed_size
        self.derived_entries[key] = (result, size)
        self.derived_bytes += size
        return result

    def literal_ranges(self, text: str) -> tuple[list[int], list[int]]:
        cached = self.literal_entries.get(text)
        if cached is not None:
            self.literal_entries.move_to_end(text)
            return cached
        ranges = _compute_literal_ranges(text)
        if self.max_entries and len(text) <= self.max_bytes:
            while len(self.literal_entries) >= min(self.max_entries, MAX_LITERAL_ENTRIES):
                self.literal_entries.popitem(last=False)
            self.literal_entries[text] = ranges
        return ranges

    def clear(self) -> None:
        self.entries.clear()
        self.literal_entries.clear()
        self.derived_entries.clear()
        self.derived_bytes = 0
        self.retained_bytes = 0


_TEXT_CACHE: ContextVar[_TextCache | None] = ContextVar('websec_derived_text_cache', default=None)


@contextmanager
def derived_text_cache(*, max_bytes: int | None = None, max_entries: int | None = None):
    """Own pure text reuse for one scan; nested scans and threads get distinct caches."""
    cache = _TextCache(MAX_DERIVED_TEXT_BYTES if max_bytes is None else max_bytes,
                       MAX_DERIVED_TEXT_ENTRIES if max_entries is None else max_entries)
    token = _TEXT_CACHE.set(cache)
    try:
        yield cache
    finally:
        _TEXT_CACHE.reset(token)
        cache.clear()


_DERIVED_MIN_CHARS = 256                  # shorter expressions cost less to compute than to look up


def reuse_derived(function):
    """Compute a pure `function(text)` once for each text of a scan (no reuse outside a scan)."""
    @wraps(function)
    def reused(text: str):
        cache = _TEXT_CACHE.get()
        if cache is None or len(text) < _DERIVED_MIN_CHARS:
            return function(text)
        return cache.derived(function.__qualname__, text, function)
    return reused


def with_derived_text_cache(function):
    @wraps(function)
    def scan(*args, **kwargs):
        with derived_text_cache():
            return function(*args, **kwargs)
    return scan

# `<pre>` and `<code>` hold source that is DISPLAYED, not executed. A tutorial page that documents
# `eval(req.body.preTax)` under the caption "Insecure use of eval() to parse inputs" is teaching
# material, and reporting it is reporting the lesson rather than the bug: on NodeGoat these blocks
# produced 11 of 27 findings. Masked only for markup files, where the tags have this meaning —
# never for `.js`/`.ts`, where the same characters would be code.
_HTML_SUFFIXES = {".html", ".htm", ".jinja", ".jinja2", ".j2", ".vue", ".svelte"}
_TAG_OPEN = re.compile(r"<(pre|code)(?=[\s/>])[^>]{0,512}>", re.I)
_TAG_CLOSE_BY_TAG = {
    "pre": re.compile(r"</pre\s*>", re.I),
    "code": re.compile(r"</code\s*>", re.I),
}
_COMMENT_OR_QUOTE = re.compile(r'''["'`]|//|/\*|<!--''')
_HASH_COMMENT_OR_QUOTE = re.compile(r'''["'`]|//|/\*|#''')
_HASH_ONLY_OR_QUOTE = re.compile(r'''["']|#''')
_NONSPACE = re.compile(r"\S")
_LITERAL_RE = re.compile(r'''"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`''')

_NOT_NEWLINE = re.compile(r"[^\n]")
_STRING_BODY = {quote: re.compile(r"(?:[^\\" + quote + r"]++|\\.)*+", re.S) for quote in "\"'`"}
_JS_MARK = re.compile(r"""["'`()\[\]{}]""")

_LEXEME = re.compile(r'''["'`]|<!--|//|/\*|/''')
_STRING = {quote: re.compile(quote + r'(?:\\.|[^' + quote + r'\\])*' + quote, re.S) for quote in '"\'`'}
_REGEX_LITERAL = re.compile(r'/(?![*/])((?:\\[^\n]|\[(?:\\[^\n]|[^\]\\\n]){0,256}\]|[^/\\\[\n]){1,1024})/')
_REGEX_PRECEDERS = frozenset('(,=:[!&|?{};+-~^')
_REGEX_KEYWORDS = frozenset({'return', 'typeof', 'case', 'do', 'else', 'in', 'of', 'new', 'delete',
                             'void', 'throw', 'yield', 'await', 'instanceof'})
_TRAILING_WORD = re.compile(r'[\w$]+$')


def _regex_operand(source: str, slash: int) -> bool:
    before = source[max(0, slash - 256):slash].rstrip()
    if not before:
        return slash < 256
    last = before[-1]
    if last in '+-' and before.endswith(('++', '--')):
        return False
    if last in _REGEX_PRECEDERS:
        return True
    word = _TRAILING_WORD.search(before)
    return bool(word) and word[0] in _REGEX_KEYWORDS and before[word.start() - 1:word.start()] != '.'


def without_regex_bodies(source: str) -> str:
    """Blank JS regex literal bodies, preserving offsets."""
    if '/' not in source:
        return source
    chars, i = None, 0
    while True:
        match = _LEXEME.search(source, i)
        if match is None:
            break
        i, token = match.start(), match[0]
        if token in _STRING:
            literal = _STRING[token].match(source, i)
            if literal is None:
                break
            i = literal.end()
        elif token in ('//', '/*', '<!--'):
            closing = {'//': '\n', '/*': '*/', '<!--': '-->'}[token]
            end = source.find(closing, i + len(token))
            if end < 0:
                break
            i = end if token == '//' else end + len(closing)
        else:
            literal = _REGEX_LITERAL.match(source, i) if _regex_operand(source, i) else None
            if literal is None:
                i += 1
                continue
            chars = chars or list(source)
            chars[literal.start(1):literal.end(1)] = ' ' * (literal.end(1) - literal.start(1))
            i = literal.end()
    return source if chars is None else ''.join(chars)


def _mask_displayed_source(text: str) -> str:
    """Blank `<pre>`/`<code>` bodies in linear time, preserving newlines."""
    if "<" not in text:
        return text
    chars = None
    no_close: set[str] = set()
    pos = 0
    while True:
        opened = _TAG_OPEN.search(text, pos)
        if opened is None:
            break
        tag = opened.group(1).lower()
        if tag in no_close:
            pos = opened.end()
            continue
        closed = _TAG_CLOSE_BY_TAG[tag].search(text, opened.end())
        if closed is None:
            no_close.add(tag)
            pos = opened.end()
            continue
        chars = chars or list(text)
        for index in range(opened.start(), closed.end()):
            if chars[index] != "\n":
                chars[index] = " "
        pos = closed.end()
    return text if chars is None else "".join(chars)


def without_comments(text: str, suffix: str = "") -> str:
    cache = _TEXT_CACHE.get()
    return cache.transform(text, suffix) if cache is not None else _without_comments(text, suffix)


def _without_comments(text: str, suffix: str = "") -> str:
    if suffix in _HTML_SUFFIXES:
        text = _mask_displayed_source(text)
    if suffix == '.py':
        if '#' not in text:
            return text
    elif suffix in ('.rb', '.rake'):
        if '#' not in text:
            return text
    elif suffix == '.php':
        if not any(marker in text for marker in ('//', '/*', '#')):
            return text
    elif not any(marker in text for marker in ('//', '/*', '<!--')):
        return text
    if suffix == ".py":
        chars = list(text)
        offsets = [0]
        for line in text.splitlines(keepends=True):
            offsets.append(offsets[-1] + len(line))
        try:
            for token in tokenize.generate_tokens(io.StringIO(text).readline):
                if token.type == tokenize.COMMENT:
                    start = offsets[token.start[0] - 1] + token.start[1]
                    end = offsets[token.end[0] - 1] + token.end[1]
                    chars[start:end] = " " * (end - start)
        except (tokenize.TokenError, IndentationError):
            pass  # incomplete source remains a lead, never a control proof
        return "".join(chars)
    scan_text = without_regex_bodies(text) if suffix not in (".rb", ".rake", ".php") and suffix not in _HTML_SUFFIXES else text
    matcher = (_HASH_ONLY_OR_QUOTE if suffix in ('.rb', '.rake')
               else _HASH_COMMENT_OR_QUOTE if suffix == '.php'
               else _COMMENT_OR_QUOTE)
    pieces, done, i, size = [], 0, 0, len(scan_text)
    hash_comments = suffix in ('.rb', '.rake', '.php')
    while i < size:
        # The Ruby and PHP matchers leave out markers that still open a comment right here.
        if not (hash_comments and scan_text.startswith(("//", "/*", "<!--"), i)):
            marker = matcher.search(scan_text, i)
            if marker is None:
                break
            i = marker.start()
        if scan_text[i] in "\"'`":
            quote = scan_text[i]
            i = _STRING_BODY[quote].match(scan_text, i + 1).end()
            i = i + 1 if i < size and scan_text[i] == quote else size
            continue
        start = i
        if scan_text.startswith("//", i) or (hash_comments and scan_text[i] == '#'):
            end = scan_text.find("\n", i)
            i = size if end < 0 else end
        else:
            closing = "-->" if scan_text.startswith("<!--", i) else "*/"
            end = scan_text.find(closing, i + 2)
            i = size if end < 0 else end + len(closing)
        pieces += (text[done:start], _NOT_NEWLINE.sub(" ", text[start:i]))
        done = i
    if not pieces:
        return text
    pieces.append(text[done:])
    return "".join(pieces)


def expression_end(text: str, start: int, *, closing: str | None = None) -> int:
    """End of a balanced expression, or the cap if parsing is uncertain."""
    stack = []
    quote = None
    i = start
    while i < min(len(text), start + MAX_EXPRESSION):
        ch = text[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = None
        elif ch in "\"'`":
            quote = ch
        elif ch in "([{":
            stack.append({"(": ")", "[": "]", "{": "}"}[ch])
        elif ch in ")]}":
            if not stack:
                return i
            if stack.pop() != ch:
                return i
            if closing and not stack:
                return i + 1
        elif not stack and ch in ";\n":
            if ch == "\n":
                following = _NONSPACE.search(text, i + 1)
                if following is not None and text[following.start()] in "+?.[(" :
                    i = min(following.start(), min(len(text), start + MAX_EXPRESSION))
                    continue
            return i
        i += 1
    return i


def call_expression(text: str, start: int) -> str:
    opening = text.find("(", start, min(len(text), start + 180))
    if opening < 0:
        return text[start:expression_end(text, start)]
    return text[start:expression_end(text, opening, closing=")")]


def _compute_literal_ranges(text: str) -> tuple[list[int], list[int]]:
    safe_text = without_regex_bodies(text)
    starts, ends = [], []
    for match in _LITERAL_RE.finditer(safe_text):
        starts.append(match.start())
        ends.append(match.end())
    return starts, ends


def in_literal(text: str, position: int) -> bool:
    """Conservative ordinary-string/template boundary check for control declarations."""
    cache = _TEXT_CACHE.get()
    starts, ends = cache.literal_ranges(text) if cache is not None else _compute_literal_ranges(text)
    idx = bisect_right(starts, position) - 1
    return idx >= 0 and starts[idx] <= position < ends[idx]


def direct_call(expression: str, names: str, prefix: str = "", *, program: str = "") -> bool:
    """Recognize a whole-expression control call, excluding shadowing/reassignment."""
    expression = expression.strip()
    if len(expression) >= MAX_EXPRESSION or not expression.endswith(")"):
        return False
    match = re.match(r"(?:" + names + r")\s*\(", expression)
    if not match:
        return False
    opening = expression.find("(")
    if expression_end(expression, opening, closing=")") != len(expression):
        return False
    root = re.match(r"[\w$]+", expression)[0]
    # JS function declarations are hoisted. A same-named local implementation later
    # in the source cannot be treated as a known sanitizer/verification library.
    declarations = re.finditer(r"\b(?:function|def|class)\s+" + re.escape(root) + r"\b", program)
    if any(not in_literal(program, match.start()) for match in declarations):
        return False
    # An imported library is useful evidence; a reassigned or locally implemented
    # identically named helper is not. Aliases are deliberately unresolved.
    shadow = re.compile(r"(?:\b(?:function|def|class)\s+" + re.escape(root)
                        + r"\b|\b" + re.escape(root) + r"(?:\.[\w$]+)?\s*=(?!=)|"
                        r"\([^)]*\b" + re.escape(root) + r"\b[^)]*\)\s*(?:=>|\{))")
    source = program or prefix
    return not any(not in_literal(source, match.start()) for match in shadow.finditer(source))


def occurrence(text: str, start: int, expression: str, rel: str, kind: str,
               ordinal: int = 0, *, control: str = "none observed") -> dict:
    normalized = re.sub(r"\s+", "", expression)
    digest = hashlib.sha256(normalized.encode()).hexdigest()[:16]
    sink = re.match(r"[\w.$-]+", expression)
    return {"file": rel, "line": text.count("\n", 0, start) + 1,
            "attack_class": "sqli" if kind == "sql-injection" else kind,
            "sink_class": kind, "sink": sink[0] if sink else kind,
            "semantic_id": f"{kind}:{digest}:{ordinal}",
            "source": "dynamic expression; provenance requires review", "control_scope": control}


def _binop_leftmost_safe_echo(node: ast.expr) -> bool:
    while isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        node = node.left
    if not isinstance(node, (ast.List, ast.Tuple)):
        return True
    return (bool(node.elts)
            and isinstance(node.elts[0], ast.Constant)
            and node.elts[0].value in {'echo', '/bin/echo', '/usr/bin/echo'})


def python_shell_safe(expression: str) -> bool:
    try:
        node = ast.parse(expression, mode="eval").body
    except (SyntaxError, ValueError, RecursionError):
        return False
    return (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name) and node.func.value.id == "subprocess"
            and node.func.attr in {"run", "call", "check_output", "Popen"}
            and bool(node.args) and (isinstance(node.args[0], (ast.List, ast.Tuple))
                                    or (isinstance(node.args[0], ast.BinOp)
                                        and isinstance(node.args[0].op, ast.Add)
                                        and isinstance(node.args[0].right, (ast.List, ast.Tuple))))
            and any(k.arg == "shell" and isinstance(k.value, ast.Constant)
                    and k.value.value is False for k in node.keywords)
            and all(keyword.arg is not None for keyword in node.keywords)
            and _binop_leftmost_safe_echo(node.args[0]))


def server_file(rel: str, text: str, legacy_client: bool) -> bool:
    """TSX is not inherently browser code: explicit use-client wins; server evidence wins next."""
    if re.search(r"(?:^|\n)\s*['\"]use client['\"]", text[:400]):
        return False
    if Path(rel).suffix.lower() in {".tsx", ".jsx"}:
        if re.search(r"(?:^|/)app/.*(?:page|layout|route)\.[jt]sx$", rel):
            return True
        if re.search(r"['\"]use server['\"]|next/headers|server-only|"
                     r"export\s+(?:async\s+)?function\s+(?:GET|POST|PUT|DELETE|PATCH)\b", text):
            return True
    return not legacy_client


def split_arguments(text: str) -> list[str]:
    """Split only outer commas; nested objects, calls and string contents stay together."""
    parts, stack = [], []
    quote = None
    start = i = 0
    while i < len(text):
        ch = text[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = None
        elif ch in "\"'`":
            quote = ch
        elif ch in "([{":
            stack.append(ch)
        elif ch in ")]}":
            if stack:
                stack.pop()
        elif ch == "," and not stack:
            parts.append(text[start:i].strip())
            start = i + 1
        i += 1
    parts.append(text[start:].strip())
    return parts


def direct_options(expression: str) -> dict[str, str]:
    arguments = expression[expression.find("(") + 1:-1].strip()
    if arguments.startswith("{") and arguments.endswith("}"):
        arguments = arguments[1:-1]
    options = {}
    for field in split_arguments(arguments):
        if field.startswith(("...", "**")):
            return {}  # uncertain spread overrides are not control evidence
        match = re.match(r"(\w+)\s*[:=]\s*(.+)", field, re.S)
        if match:
            options[match[1]] = match[2]
    return options


def object_properties(value: str, *, header_names: bool = False) -> dict | None:
    """Read direct object fields only; ambiguous spreads/duplicates stay unknown."""
    value = value.strip()
    if not value.startswith('{') or not value.endswith('}'):
        return None
    properties = {}
    for field in split_arguments(value[1:-1]):
        if not field:
            continue
        match = re.fullmatch(r'''(?:([\w$]+)|"([^"\\]+)"|'([^'\\]+)')\s*:\s*(.+)''', field, re.S)
        if not match:
            return None
        key = match[1] or match[2] or match[3]
        key = key.lower() if header_names else key
        if key in properties:
            return None
        properties[key] = match[4].strip()
    return properties


@reuse_derived
def js_functions(text: str) -> list[dict]:
    """Locate ordinary JS scopes with one lexical pass and bounded header work.

    Literal contents are opaque, including templates. Unsupported/oversized scope
    bodies are returned with complete=False and no safety-creditable parameters;
    no function-count cap silently discards the tail. This is not a JS parser.
    """
    pairs, stack = {}, []
    pieces, done, i, size = [], 0, 0, len(text)
    while True:
        mark = _JS_MARK.search(text, i)
        if mark is None:
            break
        char, i = mark[0], mark.end()
        if char in "\"'`":
            start = i - 1
            i = _STRING_BODY[char].match(text, i).end()
            i = i + 1 if i < size and text[i] == char else size
            pieces += (text[done:start], " " * (i - start))
            done = i
        elif char in "([{":
            stack.append((char, i - 1))
        elif stack and stack[-1][0] == {")": "(", "]": "[", "}": "{"}[char]:
            _, opening = stack.pop()
            pairs[opening] = i - 1
        else:
            stack.clear()  # malformed nesting cannot establish a complete scope
    pieces.append(text[done:])
    masked = "".join(pieces)
    scopes = []
    # Bound aggregate body copies under pathological deep nesting as well as the
    # size of any one control proof. Incomplete records retain their full offsets.
    copy_budget = 8 * len(text) + MAX_EXPRESSION
    for opening in sorted(index for index in pairs if masked[index] == "("):
        closing = pairs[opening]
        if closing - opening > 502 or "(" in masked[opening+1:closing]:
            continue
        after = closing + 1
        while after < len(text) and masked[after].isspace():
            after += 1
        # Optional TypeScript return type annotation: `: Promise<T>` / `: { a: number }`
        if masked[after:after+1] == ":":
            pos = after + 1
            limit = min(len(text), pos + 512)
            angle = 0
            arrow = False
            ok = False
            while pos < limit:
                ch = masked[pos]
                if ch in "([":
                    if pos not in pairs:
                        break
                    pos = pairs[pos] + 1
                    continue
                if ch == "{":
                    if angle == 0:
                        if pos in pairs:
                            nxt = pairs[pos] + 1
                            while nxt < len(text) and masked[nxt].isspace():
                                nxt += 1
                            if masked.startswith("=>", nxt) or masked[nxt:nxt+1] in ("|", "&"):
                                pos = pairs[pos] + 1
                                continue
                        after = pos
                        ok = True
                        break
                    if pos not in pairs:
                        break
                    pos = pairs[pos] + 1
                    continue
                if ch == "<":
                    angle += 1
                elif ch == ">":
                    if pos > 0 and masked[pos - 1] == "=" and angle == 0:
                        arrow = True
                        after = pos + 1
                        while after < len(text) and masked[after].isspace():
                            after += 1
                        ok = True
                        break
                    if angle > 0:
                        angle -= 1
                elif ch == ";" and angle == 0:
                    break
                pos += 1
            if not ok:
                continue
        else:
            arrow = masked.startswith("=>", after)
            if arrow:
                after += 2
                while after < len(text) and masked[after].isspace():
                    after += 1
        if masked[after:after+1] != "{" or after not in pairs:
            continue
        prefix_start = max(0, opening - 128)
        prefix = masked[prefix_start:opening]
        declaration = re.search(r"\b(?:async\s+)?function(?:\s+([\w$]+))?\s*$", prefix)
        method = re.search(r"([\w$]+)\s*$", prefix)
        name, start = "", opening
        if declaration:
            name = declaration[1] or ""
            start = prefix_start + declaration.start()
        elif not arrow:
            if not method or method[1] in {"if", "for", "while", "switch", "catch", "with"}:
                continue
            name, start = method[1], prefix_start + method.start()
        else:
            if method and method[1] == "async":
                start = prefix_start + method.start()
            binding = re.search(r"\b(?:const|let|var)\s+([\w$]+)\s*=\s*(?:async\s*)?$", prefix)
            name = binding[1] if binding else ""
        # A truncated identifier/header is unresolved, never a different binding.
        if start == prefix_start and prefix_start and masked[prefix_start-1:prefix_start].isalnum():
            continue
        end = pairs[after] + 1
        raw_params = [part.strip() for part in split_arguments(text[opening+1:closing]) if part.strip()]
        size = end - after - 2
        complete = size <= MAX_EXPRESSION and size <= copy_budget
        body = text[after+1:end-1] if complete else ""
        copy_budget -= len(body)
        parsed_params = []
        simple = complete
        for param in raw_params:
            m_param = re.fullmatch(r"([A-Za-z_$][\w$]*)(?:\s*\??\s*:\s*[^=]+)?", param)
            if not m_param:
                simple = False
                break
            parsed_params.append(m_param[1])
        scopes.append({"start": start, "body_start": after + 1, "end": end, "name": name,
                       "params": parsed_params if simple else [], "simple_params": simple,
                       "complete": complete, "body": body})
    return scopes


def rejecting_statement(statement: str) -> bool:
    """Only a literal unsuccessful return or unconditional throw is a known stop."""
    statement = statement.strip()
    if statement.startswith("{") and statement.endswith("}"):
        statement = statement[1:-1].strip()
    return bool(re.fullmatch(r"return(?:\s+(?:null|false|undefined))?\s*;?", statement)
                or re.fullmatch(r"throw\s+new\s+Error\(\s*['\"][^'\"]*['\"]\s*\)\s*;?", statement))


def guarded_body(body: str, predicate) -> bool:
    """A first-statement rejecting guard, or a single positive guarded action.

    predicate(condition) returns +1 for a positive authorization test, -1 for
    rejection, 0 for unknown. No credit for logging, later checks, helper names,
    nested/sibling functions, else branches, or uncertain control flow.
    """
    body = body.strip()
    match = re.match(r"if\s*\(", body)
    if not match or js_functions(body):
        return False
    opening = body.find("(")
    cond_end = expression_end(body, opening, closing=")")
    if body[cond_end-1:cond_end] != ")":
        return False
    polarity = predicate(body[opening+1:cond_end-1].strip())
    if not polarity:
        return False
    start = cond_end
    while start < len(body) and body[start].isspace():
        start += 1
    if body[start:start+1] == "{":
        end = expression_end(body, start, closing="}")
        if body[end-1:end] != "}":
            return False
    else:
        end = expression_end(body, start)
        if body[end:end+1] == ";":
            end += 1
    statement, tail = body[start:end], body[end:].strip()
    if tail.startswith("else"):
        return False
    if polarity < 0:
        return rejecting_statement(statement) and bool(tail)
    return bool(statement.strip()) and (not tail or rejecting_statement(tail))
