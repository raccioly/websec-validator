"""Source-level security hygiene leads from the #261–#264, #267 and #268 field reports.

Six defect classes the other extractors cannot see because each one is a *shape* in source, not a
token: a shared HTTP client builder that carries a header into every client (#261), a stored URL
fetched with a stored credential (#262), an allowlist checked on a different string than the one
requested (#263), a tenant filter that only applies when its argument is present (#264), a
service-token filter that lets everything through when the token is unset (#267) and a secret
placeholder with a non-empty default (#268).

Each detector is a bounded, deterministic pass over comment-stripped source. They report REVIEW LEADS
with an honest confidence, never a proof: a lead names the file, the line and the evidence that
fired it, and each one carries the negative the rule honors (a `clone()`, an `else` that throws, a
re-check of the resolved host, a startup assertion) so the known-safe spelling does not fire.

Hosted by `SurfaceExtractor` (no new registered extractor), routed to the ledger as `hygiene`
findings. Server-side, test-excluded, offline.
"""
from __future__ import annotations

import posixpath
import re

from .base import is_doc_or_example, is_example_file, is_test_file
from .jvm import balanced_end, build_module, mask_literals, module_depends_on
from .prefilter import prefiltered
from .syntax import reuse_derived, split_arguments, without_comments

JVM = {".java", ".kt", ".kts"}
BRACE = JVM | {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
PYTHON = {".py"}
MAX_FILE_CHARS = 400_000
MAX_FINDINGS_PER_CLASS = 40
_KEYWORDS = {"if", "for", "while", "switch", "catch", "synchronized", "try", "else", "return", "new",
             "when", "do", "function", "super", "this", "throw", "assert", "in", "is", "and", "or"}


def _row(kind: str, cls: str, severity: str, confidence: str, rel: str, text: str, pos: int, detail: str,
         **extra) -> dict:
    return {"kind": kind, "attack_class": cls, "severity": severity, "confidence": confidence, "file": rel,
            "line": text.count("\n", 0, max(pos, 0)) + 1, "detail": detail, **extra}


def _source(ctx, path, rel: str, text: str):
    """(comment-free text, masked text) for a bounded file, or None."""
    if len(text) > MAX_FILE_CHARS:
        return None
    clean = without_comments(text, path.suffix.lower())
    return clean, mask_literals(clean)


# --------------------------------------------------------------------------- function bodies
@reuse_derived
def brace_functions(masked: str) -> list[tuple[str, int, int, int]]:
    """(name, start, body_open, body_end) for brace-language functions (Java, Kotlin, JS/TS)."""
    out = []
    for m in re.finditer(r"\b(\w+)\s*\(", masked):
        name = m[1]
        if name in _KEYWORDS:
            continue
        close = balanced_end(masked, m.end() - 1)
        tail = re.match(r"\s*(?:throws\s+[\w.,\s]+)?(?::\s*[\w.<>?,\s\[\]]+)?\s*(?:=>\s*)?\{", masked[close:close + 240])
        if not tail:
            continue
        opening = close + tail.end() - 1
        out.append((name, m.start(), opening, balanced_end(masked, opening)))
    return out


def python_functions(text: str) -> list[tuple[str, int, int]]:
    """(name, start, end) for `def` blocks, by indentation."""
    lines = text.split("\n")
    offsets, total = [], 0
    for line in lines:
        offsets.append(total)
        total += len(line) + 1
    out = []
    for i, line in enumerate(lines):
        m = re.match(r"(\s*)(?:async\s+)?def\s+(\w+)\s*\(", line)
        if not m:
            continue
        indent = len(m[1])
        j = i + 1
        while j < len(lines):
            current = lines[j]
            if current.strip() and len(current) - len(current.lstrip()) <= indent:
                break
            j += 1
        out.append((m[2], offsets[i], offsets[j - 1] + len(lines[j - 1]) if j > i + 1 else offsets[i] + len(line)))
    return out


def _scopes(suffix: str, clean: str, masked: str) -> list[tuple[str, int, int]]:
    if suffix in PYTHON:
        return python_functions(clean)
    return [(name, opening, end) for name, _s, opening, end in brace_functions(masked)]


# --------------------------------------------------------------------------- #261
_BUILDER = r"(?:RestClient|WebClient)\s*\.\s*Builder"
_BEAN = prefiltered(r"@Bean\b")
_SCOPE_PROTO = prefiltered(r"@(?:[\w.]*\.)?Scope\s*\([^)]*prototype", re.I)
_BUILDER_JAVA = prefiltered(r"\b" + _BUILDER + r"\s+(\w+)\s*(?=[,);])")
_BUILDER_KOTLIN = prefiltered(r"\b(\w+)\s*:\s*" + _BUILDER + r"\b(?!\s*=)")
_MUTATORS = ("defaultHeader", "defaultHeaders", "defaultRequest", "baseUrl", "requestInterceptor",
             "requestInterceptors", "defaultCookie", "defaultCookies")
_CREDENTIALISH = prefiltered(r"auth|token|secret|key|internal|password|bearer|credential|cookie", re.I)


def singleton_builder_beans(ctx, sources: list[tuple[str, str, str]]) -> dict[str, str]:
    """{build module: file} for every singleton `RestClient.Builder` / `WebClient.Builder` bean.

    Spring Boot's auto-configured builders are prototype-scoped, so mutating an injected one is
    safe. The defect needs a singleton that every consumer shares: a `@Bean` method returning the
    builder type without `@Scope("prototype")`.
    """
    found: dict[str, str] = {}
    for rel, clean, masked in sources:
        for bean in _BEAN.finditer(masked):
            body = masked.find("{", bean.end())
            semi = masked.find(";", bean.end())
            end = min(x for x in (body, semi) if x >= 0) if (body >= 0 or semi >= 0) else -1
            if end < 0:
                continue
            segment = masked[bean.start():end]
            if re.search(_BUILDER + r"\s+\w+\s*\(", segment) or re.search(r"\)\s*:\s*" + _BUILDER, segment):
                lead = max(masked.rfind(c, 0, bean.start()) for c in ";{}") + 1   # annotations above @Bean
                if not _SCOPE_PROTO.search(clean[lead:end]):
                    found.setdefault(build_module(ctx, rel), rel)
    return found


def _module_singleton(ctx, rel: str, beans: dict[str, str]) -> str | None:
    """The bean file that governs `rel`: its own build module's, or one it depends on (one hop)."""
    module = build_module(ctx, rel)
    if module in beans:
        return beans[module]
    return next((bean for other, bean in beans.items() if module_depends_on(ctx, module, other)), None)


def shared_builder_mutation(rel: str, clean: str, masked: str, singleton: str | None) -> list[dict]:
    """`singleton`: the bean file that governs this module (see `_module_singleton`)."""
    if not singleton:
        return []
    names = set(_BUILDER_JAVA.findall(masked)) | set(_BUILDER_KOTLIN.findall(masked))
    rows = []
    chain_call = re.compile(r"\s*\.\s*(\w+)\s*\(")
    for name in sorted(names):
        pattern = re.compile(r"(?<![\w.])" + re.escape(name) + r"\s*\.\s*(" + "|".join(_MUTATORS) + r")\s*\(")
        for call in pattern.finditer(masked):
            # Walk the fluent chain (`builder.baseUrl(..).defaultHeader(..).build()`): one lead per chain.
            mutations, position, nxt = [], call.start(), call
            while nxt and nxt[1] in _MUTATORS:
                close = balanced_end(masked, nxt.end() - 1)
                mutations.append((nxt[1], clean[nxt.end():close - 1]))
                position = close
                nxt = chain_call.match(masked, position)
            credential = any(kind != "baseUrl" and _CREDENTIALISH.search(args) for kind, args in mutations)
            kinds = [kind for kind, _args in mutations]
            if credential:
                severity = "HIGH"
            elif any(k in ("baseUrl", "defaultRequest", "requestInterceptor", "requestInterceptors") for k in kinds):
                severity = "MEDIUM"
            else:
                severity = "LOW"
            rows.append(_row(
                "shared-http-builder-mutated", "shared-client-state", severity, "MEDIUM", rel, clean, call.start(),
                f"`{name}` is an injected HTTP client builder mutated in place ({', '.join(sorted(set(kinds)))}), "
                f"and {singleton} declares a singleton builder bean. Every client built from that bean "
                "afterwards carries this "
                + ("header/interceptor, including clients that call third-party hosts, so the credential "
                   "reaches hosts that must never see it " if credential else "setting, so requests can reach the wrong host ")
                + "(CWE-201/CWE-522/CWE-668). Call `builder.clone()` (or `mutate()`) first, or declare "
                "the bean with `@Scope(\"prototype\")`.",
                bean=singleton))
    return rows


# --------------------------------------------------------------------------- #263
_PARSED = prefiltered(r"(?:URI\s*\.\s*create|new\s+URI|new\s+URL|\bURI|\bURL|urlparse|urlsplit|"
                     r"UriComponentsBuilder\s*\.\s*fromUriString|fromHttpUrl|Uri\s*\.\s*parse)\s*\(\s*(\w+)\s*\)")
_HOST_READ = prefiltered(r"get(?:Host|Authority)\s*\(\s*\)|\.hostname\b|\.netloc\b|\.host\b|\.getHostName\s*\(")
_ALLOW_TEST = prefiltered(r"\.\s*contains\s*\(|\bin\s+[\w.]+|\.\s*has\s*\(|\.\s*includes\s*\(|\.\s*endsWith\s*\(|"
                         r"\.\s*equals(?:IgnoreCase)?\s*\(|allow|whitelist|permit|trusted", re.I)
_OUTBOUND = prefiltered(
    r"\.\s*uri\s*\(|\bgetForObject\s*\(|\bgetForEntity\s*\(|\bpostForObject\s*\(|\bpostForEntity\s*\(|"
    r"\bpostForLocation\s*\(|\bexchange\s*\(|\bnew\s+URL\s*\(|HttpRequest\s*\.\s*newBuilder\s*\(|"
    r"\brequests\s*\.\s*(?:get|post|put|patch|delete|head|request)\s*\(|\bhttpx\s*\.\s*(?:get|post|put|patch|delete|head|request)\s*\(|"
    r"\burlopen\s*\(|\bfetch\s*\(|\baxios(?:\s*\.\s*(?:get|post|put|patch|delete|request))?\s*\(|\bgot\s*\(")
_JOIN = prefiltered(r"\.\s*resolve\s*\(|\burljoin\s*\(|\bnew\s+URL\s*\([^,()]+,")


def _first_arg(clean: str, masked: str, opening: int) -> str:
    close = balanced_end(masked, opening)
    parts = split_arguments(clean[opening + 1:close - 1])
    return parts[0].strip() if parts else ""


def _concatenated(expr: str) -> bool:
    flat = mask_literals(expr)
    depth = 0
    for ch in flat:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "+" and depth == 0:
            return True
    return bool(re.search(r"\bf['\"][^'\"]*\{[^}]*\}[^'\"]*\{|`[^`]*\$\{[^`]*\$\{|\.format\s*\(|String\s*\.\s*format\s*\(", expr))


def _unsafe_url_expr(expr: str) -> bool:
    return bool(_JOIN.search(expr)) or _concatenated(expr)


def allowlist_bypass(rel: str, clean: str, masked: str, suffix: str) -> list[dict]:
    rows = []
    for name, start, end in [(n, s, e) for n, s, e in _scopes(suffix, clean, masked)]:
        body, mbody = clean[start:end], masked[start:end]
        if not (_HOST_READ.search(mbody) and _ALLOW_TEST.search(mbody) and _OUTBOUND.search(mbody)):
            continue
        parsed = set(_PARSED.findall(mbody))
        if not parsed:
            continue
        if re.search(r"""["']//["']""", body):   # the path is checked for a network-path reference
            continue
        for call in _OUTBOUND.finditer(mbody):
            if mbody[call.end() - 1] != "(":
                continue
            arg = _first_arg(body, mbody, call.end() - 1)
            if not arg or arg in parsed:
                continue
            candidate, var = arg, None
            if re.fullmatch(r"[A-Za-z_]\w*", arg):
                var = arg
                assigned = re.search(r"(?<![\w.])" + re.escape(arg) + r"\s*=(?!=)\s*([^;\n]+)", body)
                candidate = assigned[1] if assigned else ""
            if not candidate or not _unsafe_url_expr(candidate):
                continue
            checked = var or arg
            if re.fullmatch(r"[A-Za-z_]\w*", checked) and re.search(
                    r"(?:\b" + re.escape(checked) + r"\s*\.\s*(?:getHost|hostname|netloc|host)\b|"
                    r"(?:URI\s*\.\s*create|new\s+URI|new\s+URL|urlparse|urlsplit)\s*\(\s*" + re.escape(checked)
                    + r"\s*\)\s*\.\s*(?:getHost|hostname|netloc|host))", mbody):
                continue   # the resolved URI's own host is checked again
            rows.append(_row(
                "allowlist-checked-on-other-string", "ssrf", "HIGH", "MEDIUM", rel, clean, start + call.start(),
                f"`{name}` validates the host of one string ({', '.join(sorted(parsed))}) against an allowlist, "
                "but the request is built from another (`" + re.sub(r"\s+", " ", candidate).strip()[:90] + "`). "
                "A path such as `//attacker.example/x` is a network-path reference, so `URI.resolve`, "
                "`urljoin` and several clients send it to the attacker host; `base + path` with an `@` in the "
                "path changes the authority too (CWE-918/CWE-183). Parse once, validate the resolved URI's "
                "scheme and host, then send exactly that URI. Reject paths starting with `//` or containing "
                "`@`, `\\`, or `#`."))
            break
    return rows


# --------------------------------------------------------------------------- #264
_TENANT_WORDS = r"(?:tenant|org|organization|workspace|client|company|account|group|team)"
_TENANT_VAR = prefiltered(r"\b(\w*" + _TENANT_WORDS + r"(?:Id|_id|ID))\b")
_TENANT_COLUMN = prefiltered(r"(?i)\b\w*" + _TENANT_WORDS + r"_?id\b")
_PREDICATE_CALL = prefiltered(r"\.\s*(?:equal|eq|where|andWhere|and|is|in|filter|exclude|addCriteria)\s*\(|"
                             r"Criteria|Predicate|Specification|\bQ\s*\(")
_SQL_PREDICATE = prefiltered(
    r"(?i)(?:\b(?:and|where|or)\b[^\"'`]*\b\w*" + _TENANT_WORDS + r"_?id\b\s*(?:=|<>|!=|\bin\b|\blike\b)"
    r"|\b\w*" + _TENANT_WORDS + r"_?id\b\s*(?:=|<>|!=)\s*(?:\?|:\w+|\$\d+|@\w+|#\{)|"
    r"#\w*" + _TENANT_WORDS + r"_?id\s*=\s*:)")   # `clientId=` in a URL builder is not a predicate


def _presence_test(cond: str, var: str) -> bool:
    v = re.escape(var)
    c = re.sub(r"\s+", " ", cond.strip())
    patterns = (
        r"(?:!!\s*)?" + v,
        v + r" !==? (?:null|undefined)",
        v + r" !=\s*null && !" + v + r"\s*\.\s*(?:isEmpty|isBlank)\s*\(\s*\)",
        v + r" !==? (?:null|undefined) && " + v + r" !==? ['\"]{2}",
        v + r"\s*\.\s*isPresent\s*\(\s*\)",
        r"!\s*" + v + r"\s*\.\s*isNullOr(?:Blank|Empty)\s*\(\s*\)",
        r"(?:StringUtils|Strings|Objects)\s*\.\s*(?:hasText|hasLength|isNotBlank|isNotEmpty|nonNull)\s*\(\s*" + v + r"\s*\)",
        r"!\s*(?:StringUtils|Strings)\s*\.\s*(?:isBlank|isEmpty)\s*\(\s*" + v + r"\s*\)",
    )
    return any(re.fullmatch(p, c) for p in patterns)


def _col_of(literal: str, var: str) -> bool:
    """Does this SQL literal filter the column spelled like `var` (camel or snake case)?"""
    snake = re.sub(r"(?<=[a-z])(?=[A-Z])", "_", var).lower()
    return snake in literal.lower() or var.lower() in literal.lower()


def _guarded_before(prefix: str, var: str) -> bool:
    v = re.escape(var)
    return bool(
        re.search(r"(?:requireNonNull|checkNotNull|requireNotNull|require)\s*\(\s*" + v + r"\b", prefix)
        or re.search(r"Assert\s*\.\s*\w+\s*\(\s*" + v + r"\b", prefix)
        or re.search(r"Preconditions\s*\.\s*\w+\s*\(\s*" + v + r"\b", prefix)
        or re.search(r"\b" + v + r"\s*(?:==|===)\s*(?:null|undefined)\s*(?:\|\|[^)]*)?\)\s*\{?\s*(?:throw|return|raise)\b", prefix)
        or re.search(r"\b" + v + r"\s*\.\s*isNullOr(?:Blank|Empty)\s*\(\s*\)[^;{}]{0,80}?(?:throw|return)\b", prefix)
        or re.search(r"!\s*" + v + r"\s*\)\s*(?:\{\s*)?(?:throw|return)\b", prefix))


def optional_tenant_filter(rel: str, clean: str, masked: str, suffix: str) -> list[dict]:
    rows = []
    if suffix in PYTHON:
        return _optional_tenant_filter_python(rel, clean)
    scopes = _scopes(suffix, clean, masked)
    for cond_match in re.finditer(r"\bif\s*\(", masked):
        opening = cond_match.end() - 1
        close = balanced_end(masked, opening)
        cond = clean[opening + 1:close - 1]
        var_match = _TENANT_VAR.search(cond)
        if not var_match or not _presence_test(cond, var_match[1]):
            continue
        var = var_match[1]
        brace = re.match(r"\s*\{", masked[close:close + 80])
        if not brace:
            continue
        block_open = close + brace.end() - 1
        block_end = balanced_end(masked, block_open)
        block = clean[block_open:block_end]
        has_column = any(_SQL_PREDICATE.search(lit) for lit in re.findall(r"\"([^\"\n]*)\"|'([^'\n]*)'|`([^`]*)`", block)
                         for lit in lit if lit)
        if not (re.search(r"\b" + re.escape(var) + r"\b", block) and (has_column or _PREDICATE_CALL.search(block))):
            continue
        if re.search(r"\b(?:throw|return|raise)\b", block):
            continue
        if re.match(r"\s*else\b", masked[block_end:block_end + 600]):
            continue   # an else branch decides the missing case: not an optional filter
        scope = next(((n, o, e) for n, o, e in scopes if o < cond_match.start() < e), None)
        prefix = clean[scope[1]:cond_match.start()] if scope else clean[max(0, cond_match.start() - 1500):cond_match.start()]
        if _guarded_before(prefix, var):
            continue
        outside = (clean[scope[1]:block_open] + clean[block_end:scope[2]]) if scope else ""
        if scope and any(_SQL_PREDICATE.search(lit) and not re.search(re.escape(var), lit, re.I)
                         and not _col_of(lit, var)
                         for lit in re.findall(r"\"([^\"\n]*)\"|'([^'\n]*)'|`([^`]*)`", outside)
                         for lit in lit if lit):
            continue   # another tenant key is applied unconditionally: this one only narrows within it
        if scope and re.search(r"(?:" + _PREDICATE_CALL.pattern + r")[^;]{0,120}\b" + re.escape(var) + r"\b|"
                               + r"(?i:\b\w*" + _TENANT_WORDS + r"_?id\b\s*=\s*\?)", outside[len(cond) + 8:]):
            continue   # the same method applies the key unconditionally elsewhere
        request_optional = bool(re.search(
            r"required\s*=\s*false[^)]*\)\s*(?:final\s+)?[\w<>?.]+\s+" + re.escape(var) + r"\b|"
            r"@RequestParam\s*\([^)]*\)\s*(?:final\s+)?Optional\b[^,)]*\b" + re.escape(var) + r"\b|"
            r"\breq(?:uest)?\s*\.\s*query\s*\.\s*" + re.escape(var) + r"\b", clean))
        rows.append(_row(
            "optional-tenant-filter", "bola", "CRITICAL" if request_optional else "HIGH", "MEDIUM", rel, clean,
            cond_match.start(),
            f"The `{var}` predicate is added only `if ({re.sub(chr(10), ' ', cond.strip())[:60]})`, so a caller "
            "that omits the parameter (or a session with no tenant claim) gets every tenant's rows: the "
            "tenant boundary is optional instead of mandatory (CWE-639/CWE-285/CWE-636)."
            + (" The value arrives as an optional request parameter, so this is reachable from a route." if request_optional else "")
            + " Make the parameter required and fail with 400/403, or take the tenant from the authenticated "
            "principal instead of the request.", variable=var))
    return rows


def _optional_tenant_filter_python(rel: str, clean: str) -> list[dict]:
    rows = []
    lines = clean.split("\n")
    offsets, total = [], 0
    for line in lines:
        offsets.append(total)
        total += len(line) + 1
    for i, line in enumerate(lines):
        m = re.match(r"(\s*)if\s+(?:\(\s*)?(\w*" + _TENANT_WORDS + r"_id)\s*(?:is\s+not\s+None\s*)?(?:\)\s*)?:\s*$", line)
        if not m:
            continue
        indent, var = len(m[1]), m[2]
        j = i + 1
        while j < len(lines) and (not lines[j].strip() or len(lines[j]) - len(lines[j].lstrip()) > indent):
            j += 1
        block = "\n".join(lines[i + 1:j])
        if not (re.search(r"\b" + re.escape(var) + r"\b", block) and re.search(
                r"\.\s*(?:filter|where|exclude|query|find)\s*\(|\bQ\s*\(|(?i:\bwhere\b)", block)):
            continue
        if re.search(r"\b(?:raise|return)\b", block):
            continue
        if j < len(lines) and re.match(r"\s{" + str(indent) + r"}else\s*:", lines[j]):
            continue
        prefix = "\n".join(lines[max(0, i - 40):i])
        if re.search(r"if\s+(?:not\s+" + re.escape(var) + r"|" + re.escape(var) + r"\s+is\s+None)\b[^\n]*:\s*\n?\s*(?:raise|return)|"
                     r"assert\s+" + re.escape(var) + r"\b", prefix):
            continue
        optional = bool(re.search(r"request\.(?:GET|query_params|args)\.get\(\s*['\"]" + re.escape(var), clean))
        rows.append(_row(
            "optional-tenant-filter", "bola", "CRITICAL" if optional else "HIGH", "MEDIUM", rel, clean, offsets[i],
            f"The `{var}` filter is applied only `if {var}`, so a missing value returns every tenant's rows "
            "(CWE-639/CWE-285/CWE-636). Make the value required and fail with 400/403, or take the tenant "
            "from the authenticated principal.", variable=var))
    return rows


# --------------------------------------------------------------------------- #267
_FILTER_CLASS = prefiltered(
    r"\b(?:class|object)\s+\w+[^{;=]*?(?:\bextends\b|\bimplements\b|:)[^{;=]*?\b(?:OncePerRequestFilter|GenericFilterBean|"
    r"HandlerInterceptor|AsyncHandlerInterceptor|HandlerInterceptorAdapter|WebFilter|GlobalFilter|Filter|"
    r"AbstractAuthenticationProcessingFilter|BasicAuthenticationFilter)\b")
_CONFIG_FIELD = prefiltered(r"@Value\s*\(|@ConfigurationProperties|getenv\s*\(|getProperty\s*\(|Environment\b")
_BLANK_TEST = (
    r"{v}\s*==\s*null\s*\|\|\s*{v}\s*\.\s*(?:isBlank|isEmpty|trim\s*\(\s*\)\s*\.\s*isEmpty)\s*\(\s*\)",
    r"{v}\s*==\s*null\b",
    r"{v}\s*\.\s*(?:isBlank|isEmpty|isNullOrBlank|isNullOrEmpty)\s*\(\s*\)",
    r"!\s*(?:StringUtils|Strings)\s*\.\s*(?:hasText|hasLength|isNotBlank|isNotEmpty)\s*\(\s*{v}\s*\)",
    r"(?:StringUtils|Strings)\s*\.\s*(?:isBlank|isEmpty)\s*\(\s*{v}\s*\)",
    r"{v}\s*\.\s*length\s*(?:\(\s*\))?\s*==\s*0",
)
_PASS_THROUGH = prefiltered(r"\bchain\s*\.\s*(?:doFilter|filter)\s*\(|\bfilterChain\s*\.\s*(?:doFilter|filter)\s*\(|"
                           r"\.\s*doFilter\s*\(|\breturn\s+true\b|\breturn\s+chain\s*\.\s*filter")
_TOKENISH = prefiltered(r"(?i)token|secret|key|password|credential|signature")


def fail_open_token_filter(rel: str, clean: str, masked: str) -> list[dict]:
    if not _FILTER_CLASS.search(masked) or "getHeader" not in clean:
        return []
    rows = []
    for cond_match in re.finditer(r"\bif\s*\(", masked):
        opening = cond_match.end() - 1
        close = balanced_end(masked, opening)
        cond = clean[opening + 1:close - 1]
        for var in dict.fromkeys(re.findall(r"\b([A-Za-z_]\w*)\b", cond)):
            if var in _KEYWORDS or var in ("null", "true", "false"):
                continue
            if not (re.search(r"@Value\s*\([^)]*\)\s*[^;{}]*?\b" + re.escape(var) + r"\b", clean)
                    or re.search(r"\b" + re.escape(var) + r"\s*=\s*[^;\n]*(?:getenv|getProperty|environment\s*\.|env\s*\.)", clean)):
                continue   # not read from configuration
            if not any(re.search(p.format(v=re.escape(var)), cond) for p in _BLANK_TEST):
                continue
            brace = re.match(r"\s*\{", masked[close:close + 80])
            if brace:
                block_open = close + brace.end() - 1
                block = clean[block_open:balanced_end(masked, block_open)]
            else:
                statement = re.match(r"\s*([^;\n]*;?)", masked[close:close + 200])
                block = clean[close:close + (statement.end() if statement else 0)]
            if not _PASS_THROUGH.search(block):
                continue
            if re.search(r"\b(?:throw|sendError|setStatus\s*\(\s*(?:401|403|500)|UNAUTHORIZED|FORBIDDEN)\b", block):
                continue
            if re.search(r"(?:^|[\s(;{])(?:val|var|String|final\s+String)\s+" + re.escape(var) + r"\s*(?::[^=]+)?=[^;\n]*"
                         r"(?:getHeader|getParameter|request\.|req\.)", clean):
                continue   # the variable is the request's own value, not the configured expectation
            compared = re.search(r"\b" + re.escape(var) + r"\s*\.\s*equals\s*\(|equals\s*\(\s*" + re.escape(var)
                                 + r"\b|isEqual\s*\([^)]*\b" + re.escape(var) + r"\b|\b" + re.escape(var)
                                 + r"\s*(?:==|!=)\s*(?!null)|(?:==|!=)\s*" + re.escape(var) + r"\b|compare\w*\([^)]*\b"
                                 + re.escape(var) + r"\b", clean)
            if not compared:
                continue
            if re.search(r"(?:@(?:[\w.]*\.)?PostConstruct|InitializingBean|afterPropertiesSet|\binit\s*\{)[\s\S]{0,400}?\b"
                         + re.escape(var) + r"\b[\s\S]{0,200}?throw", clean) \
                    or re.search(r"Assert\s*\.\s*(?:hasText|notNull|notEmpty)\s*\(\s*" + re.escape(var), clean):
                continue   # startup assertion: the app refuses to boot without the secret
            rows.append(_row(
                "fail-open-token-filter", "fail-open-auth", "HIGH", "MEDIUM", rel, clean, cond_match.start(),
                f"The filter lets the request through when the expected `{var}` is null or blank, while another "
                "branch compares a request header to it. If the secret is unset in an environment (a new "
                "deployment, a rotation gap, a typo in the variable name), authentication is silently disabled "
                "for every request (CWE-636/CWE-287/CWE-1188). Fail closed: refuse to start, or return 401/500, "
                "when the secret is not configured.", variable=var))
            break
    return rows


# --------------------------------------------------------------------------- #268
_PLACEHOLDER = prefiltered(r"\\?\$\{\s*([A-Za-z0-9_.\-]+)\s*:([^${}\n]*)\}")
_SECRETISH = prefiltered(r"(?i)secret|token|password|passwd|api[-_.]?key|signing|private[-_.]?key|credential|"
                        r"encryption[-_.]?key|hmac")
_SIGNING = prefiltered(r"(?i)secret|signing|jwt|token|private[-_.]?key|hmac|encryption")
_NAME_WORDS = {"pull", "ref", "reference", "namespace", "mount", "volume", "manager", "store", "vault"}
_BENIGN_LAST = {"url", "uri", "ttl", "expiry", "expiration", "expires", "timeout", "header", "headers", "name", "prefix",
                "suffix", "type", "path", "file", "enabled", "length", "size", "validity", "seconds", "minutes", "hours",
                "days", "endpoint", "issuer", "audience", "algorithm", "alg", "location", "param", "parameter", "field",
                "cookie", "id", "host", "port", "count", "max", "min", "ms", "millis", "format", "charset", "mode",
                "policy", "claim", "claims", "scope", "scopes", "role", "roles", "alias", "store", "provider", "key-id",
                "kid", "version", "label", "text", "message", "pattern", "regex", "attribute", "realm", "salt-length",
                "iterations", "rounds", "strength", "refresh", "lifetime", "age", "duration", "interval"}
_DEV_PROFILE = prefiltered(r"(?i)(?:^|[/\\])(?:application|bootstrap)[-_](?:local|dev|development|test|tests|testing|ci|docker|demo|sandbox)\.")


def secret_placeholder_defaults(rel: str, clean: str, comment_prefix: str | None) -> list[dict]:
    rows = []
    for m in _PLACEHOLDER.finditer(clean):
        line_start = clean.rfind("\n", 0, m.start()) + 1
        line = clean[line_start:clean.find("\n", m.start()) if clean.find("\n", m.start()) >= 0 else len(clean)]
        if comment_prefix and line.lstrip().startswith(comment_prefix):
            continue
        name, default = m[1], m[2].strip().strip("'\"")
        if not default or default.startswith("$"):
            continue
        words = [w for w in re.split(r"[-_.]", re.sub(r"(?<=[a-z])(?=[A-Z])", "-", name).lower()) if w]
        if not words or not _SECRETISH.search(name) or words[-1] in _BENIGN_LAST or _NAME_WORDS & set(words):
            continue   # `image-pull-secret` names a Kubernetes secret; it is not the secret value
        before = clean[m.start() - 1:m.start()] if m.start() else ""
        after = clean[m.end():m.end() + 1]
        if before not in ('"', ":", "'", "=", " ", "}", "") or (before in ('"', "'") and after not in ('"', "'", "}", "")):
            continue   # a placeholder inside a longer string is another template's syntax, not Spring's
        if before == " " and after not in ("", "\n", "\r", " ", "#"):
            continue
        if re.fullmatch(r"(?i)true|false|null|none|\d+(?:\.\d+)?|[a-z]+://\S*", default):
            continue
        example = is_example_file(rel) or is_doc_or_example(rel)
        profile = bool(_DEV_PROFILE.search(rel))
        severity = "INFO" if example else ("LOW" if profile else ("HIGH" if _SIGNING.search(name) else "MEDIUM"))
        rows.append(_row(
            "secret-placeholder-default", "insecure-secret-default", severity, "MEDIUM", rel, clean, m.start(),
            f"`${{{name}:...}}` gives a secret the non-empty default `{default[:24]}`. If the variable is missing, "
            "the application boots with a value that is public in the source, so anyone who reads the repository "
            "can authenticate, sign tokens or decrypt data (CWE-1188/CWE-798/CWE-547). Remove the default and "
            "fail at startup."
            + (" Reported at INFO: an example/template file." if example else
               (" Downgraded: a local/dev/test profile file." if profile else "")),
            property=name))
    return rows


# --------------------------------------------------------------------------- #262
_STORED_URL = prefiltered(r"(\w+)\s*\.\s*(?:get)?(\w*(?:[uU]rl|URL|[uU]ri|[eE]ndpoint|[hH]ost|[wW]ebhook|"
                         r"_url|_uri|_endpoint|_host)\w*)\s*(?:\(\s*\))?")
_REPO_READ = prefiltered(
    r"\b(?:findById|findOne\w*|findFirst\w*|findBy\w+|getById|getReferenceById|get\w*ById|findUnique\w*|findByPk|"
    r"find_one|find_by_\w+|get_object_or_404|first|objects\s*\.\s*(?:get|filter)|session\s*\.\s*get|query\s*\.\s*get|"
    r"filter_by|orElseThrow|selectOne)\b")
_CRED_FIELD = r"(?:get)?\w*(?:[tT]oken|[sS]ecret|[pP]assword|[aA]pi_?[kK]ey|[cC]redential|[kK]ey|_token|_secret|_password|_key)\w*"
_AUTH_SINK = prefiltered(r"Authorization|Bearer|X-Api-Key|X-API-KEY|api-key|setBearerAuth|setBasicAuth|\bauth\s*=|"
                        r"\bheaders?\b", re.I)
_VALIDATION = prefiltered(r"(?i)allow|valid|isSafe|ssrf|whitelist|blocklist|denylist|isPrivate|isInternal|guard|"
                         r"sanitiz|assertPublic|checkHost")
_WRITE_MARK = prefiltered(r"@(?:Put|Post|Patch)Mapping|@(?:app|router|bp|blueprint|api)\s*\.\s*(?:put|post|patch)\b|"
                         r"\b(?:router|app)\s*\.\s*(?:put|post|patch)\s*\(|methods\s*=\s*\[[^\]]*(?:PUT|POST|PATCH)|"
                         r"@api_view|def\s+(?:put|patch|post|update|create)\b|RequestMethod\.(?:POST|PUT|PATCH)")
_BODY_MARK = prefiltered(r"@RequestBody|request\.(?:json|data|POST)|req\.body|\bbody\b", re.I)
_SAVE_MARK = prefiltered(r"\.\s*(?:save|saveAndFlush|persist|update|insert|upsert|create|findOneAndUpdate|updateOne)\s*\(|"
                        r"\.save\b|objects\s*\.\s*(?:create|update)")


def write_route_index(sources: list[tuple[str, str, str]]) -> dict:
    """What request bodies are written somewhere: `types` bound by @RequestBody, `fields` squashed."""
    types: set[str] = set()
    squashed: list[str] = []
    for rel, clean, _masked in sources:
        if not (_WRITE_MARK.search(clean) and _BODY_MARK.search(clean)):
            continue
        for t in re.findall(r"@RequestBody\s+(?:@\w+(?:\([^)]*\))?\s+)*(?:final\s+)?(\w+)", clean):
            types.add(t)
        for t in re.findall(r"@RequestBody[^)]*\)?\s*(?:val|var)?\s*\w+\s*:\s*(\w+)", clean):
            types.add(t)
        if _SAVE_MARK.search(clean):
            squashed.append(re.sub(r"[_\-\s]", "", clean.lower()))
    return {"types": types, "squashed": squashed}


def stored_url_fetch(rel: str, clean: str, masked: str, suffix: str, writes: dict) -> list[dict]:
    rows = []
    for name, start, end in _scopes(suffix, clean, masked):
        body, mbody = clean[start:end], masked[start:end]
        if not _OUTBOUND.search(mbody) and not re.search(r"(?:RestClient|WebClient)\s*\.\s*create\s*\(|\.\s*baseUrl\s*\(", mbody):
            continue
        for stored in _STORED_URL.finditer(mbody):
            owner, field = stored[1], stored[2]
            if owner in ("this", "self", "request", "req", "response", "res", "URI", "URL", "System", "Environment"):
                continue
            decl = re.search(r"(?:(\w+(?:<[^>]*>)?)\s+)?(?<![\w.])" + re.escape(owner) + r"\s*=(?!=)\s*([^;\n]*)", mbody)
            if not decl or not _REPO_READ.search(mbody[decl.start():decl.start() + 400]):
                continue
            tracked = {re.escape(owner) + r"\s*\.\s*(?:get)?" + re.escape(field)}
            for assigned in re.finditer(r"(?<![\w.])(\w+)\s*=(?!=)\s*([^;\n]*)", mbody):
                if re.search(r"(?<![\w.])" + re.escape(owner) + r"\s*\.\s*(?:get)?" + re.escape(field), assigned[2]):
                    tracked.add(r"(?<![\w.])" + re.escape(assigned[1]) + r"(?![\w])")
            used = False
            for call in re.finditer(_OUTBOUND.pattern + r"|(?:RestClient|WebClient)\s*\.\s*create\s*\(|\.\s*baseUrl\s*\(", mbody):
                if mbody[call.end() - 1] != "(":
                    continue
                arg = _first_arg(body, mbody, call.end() - 1)
                if any(re.search(p, arg) for p in tracked):
                    used = True
                    break
            if not used:
                continue
            if _VALIDATION.search(mbody):
                continue
            entity = (decl[1] or "").split("<")[0]
            if suffix in JVM and entity and entity not in ("var", "val", "Optional", "final"):
                written = entity in writes["types"]
            else:
                key = re.sub(r"[_\-]", "", field.lower())
                written = any(key in text for text in writes["squashed"])
            if not written:
                continue
            credential = bool(re.search(r"(?<![\w.])" + re.escape(owner) + r"\s*\.\s*" + _CRED_FIELD, mbody)
                              and _AUTH_SINK.search(mbody))
            rows.append(_row(
                "stored-url-fetched-with-credential" if credential else "stored-url-fetched",
                "ssrf", "HIGH" if credential else "MEDIUM", "MEDIUM" if credential else "LOW", rel, clean,
                start + stored.start(),
                f"`{name}` reads `{owner}.{field}` (a stored value from a repository read) and fetches it "
                "server-side"
                + (", attaching a stored credential from the same record. A user who can edit that URL but is "
                   "not meant to read the credential can point it at a host they control and receive it. "
                   if credential else ". ")
                + "The URL is written by another route that accepts a request body, so it is user-editable "
                "(second-order SSRF: the source is a database read, the sink an HTTP client; CWE-918/CWE-522). "
                "Validate the URL against an allowlist at write time and again at fetch time, and never attach "
                "stored credentials to a user-supplied host.", field=field))
            break
    return rows


# --------------------------------------------------------------------------- driver
def scan(ctx, scoped, everything, config_files) -> list[dict]:
    """Run every source-hygiene detector. `scoped`/`everything` are [(rel, clean, masked, suffix)]."""
    rows: list[dict] = []
    beans = singleton_builder_beans(ctx, [(rel, clean, masked) for rel, clean, masked, _s in everything
                                          if _s in JVM])
    writes = write_route_index([(rel, clean, masked) for rel, clean, masked, _s in everything])
    for rel, clean, masked, suffix in scoped:
        if suffix in JVM:
            rows += shared_builder_mutation(rel, clean, masked, _module_singleton(ctx, rel, beans) if beans else None)
            rows += fail_open_token_filter(rel, clean, masked)
            rows += secret_placeholder_defaults(rel, clean, None)
        if suffix in BRACE or suffix in PYTHON:
            rows += allowlist_bypass(rel, clean, masked, suffix)
            rows += optional_tenant_filter(rel, clean, masked, suffix)
            rows += stored_url_fetch(rel, clean, masked, suffix, writes)
    for rel, text in config_files:
        rows += secret_placeholder_defaults(rel, text, "#" if not rel.endswith(".properties") else "#")
    seen, out, per_class = set(), [], {}
    for row in rows:
        key = (row["attack_class"], row["kind"], row["file"], row["line"])
        if key in seen:
            continue
        seen.add(key)
        per_class[row["kind"]] = per_class.get(row["kind"], 0) + 1
        if per_class[row["kind"]] <= MAX_FINDINGS_PER_CLASS:
            out.append(row)
    return out


def dev_or_test(rel: str, include_fixtures: bool) -> bool:
    return (not include_fixtures) and is_test_file(rel)


__all__ = ["scan", "dev_or_test", "posixpath"]
