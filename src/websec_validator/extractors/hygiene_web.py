"""Two repo-policy leads: analytics URL leaks (#266) and unaudited mutations (#265).

**Analytics URL leak (#266).** GA4 records the full page URL on every page view, and enhanced
measurement fires one for each SPA route change. A route that carries a credential in the URL
(`/reset/:token`, `?code=`, `#access_token=`) therefore ships that secret to Google, where many more
people can read it than can read the application's logs. The client-exposure check treats analytics
IDs as intended-public, so this URL path was uncovered. Fires only when BOTH halves are present in
the repo (the analytics tag and a token-bearing route) and nothing disables automatic page views or
rewrites `page_location`.

**Audit-sink coverage (#265).** A scanner cannot know which function is a project's audit log, so
the rule is configuration-driven: `.websec.json` names the sinks and the security-relevant entities,
and websec flags Spring handlers that mutate such an entity on a route with no path to a sink within
two hops. Without that block the rule stays silent and the coverage block says so — never a guess.
"""
from __future__ import annotations

import json
import re

from .jvm import balanced_end, handlers, mask_literals
from .prefilter import prefiltered
from .syntax import without_comments

CONFIG_NAME = ".websec.json"
MAX_CONFIG_BYTES = 64 * 1024

# --------------------------------------------------------------------------- #266
_GA4 = prefiltered(
    r"gtag\s*\(\s*['\"]config['\"]\s*,\s*['\"]G-[A-Z0-9]{4,}|googletagmanager\.com/gtag/js\?id=G-|react-ga4|"
    r"ReactGA\s*\.\s*initialize|vue-gtag|@next/third-parties/google|<GoogleAnalytics\b|ngx-google-analytics|"
    r"angular-google-tag-manager|gtag\s*\(\s*['\"]js['\"]")
_GTM = prefiltered(r"googletagmanager\.com/gtm\.js\?id=GTM-|['\"]GTM-[A-Z0-9]{5,}['\"]|<GoogleTagManager\b|react-gtm-module")
_PAGE_VIEWS_OFF = prefiltered(r"send_page_view['\"]?\s*[:=]\s*false", re.I)
_URL_REWRITE = prefiltered(r"page_location['\"]?\s*[:=][^;\n]{0,200}(?:pathname|split\s*\(|replace\s*\(|origin|URL\s*\()", re.I)
_TOKEN_NAMES = r"(?:token|resetToken|reset_token|inviteToken|invite_token|magicToken|magic_token|verificationToken|verification_token|otp|access_token|id_token)"
_ROUTE_PARAM = prefiltered(
    r"['\"`](/?[^'\"`\n]*[:\[<{](?:\w+:)?" + _TOKEN_NAMES + r"[\]>}]?[^'\"`\n]*)['\"`]")
_NEXT_DYNAMIC = prefiltered(r"\[(?:\.\.\.)?" + _TOKEN_NAMES.replace("(?:", "(?:code|inviteCode|") + r"\]")
_QUERY_READ = prefiltered(
    r"searchParams\s*\.\s*get\s*\(\s*['\"](" + _TOKEN_NAMES + r"|code)['\"]|"
    r"URLSearchParams\s*\([^)]*\)\s*\.\s*get\s*\(\s*['\"](" + _TOKEN_NAMES + r"|code)['\"]|"
    r"\b(?:route|router|\$route)\s*\.\s*query\s*\.\s*(" + _TOKEN_NAMES + r"|code)\b|"
    r"\bquery\s*\.\s*(" + _TOKEN_NAMES + r")\b|"
    r"\b(?:location|window\s*\.\s*location)\s*\.\s*hash\b[^;\n]{0,160}?(access_token|id_token)|"
    r"['\"`]#?(access_token|id_token)=")
_ACCOUNT_TAKEOVER = prefiltered(r"(?i)reset|magic|passwordless|recover|forgot|access_token|id_token|login|signin|sign-in")
_OAUTH_CONTEXT = prefiltered(r"(?i)oauth|callback|authorization_code|sso|openid|oidc")
_SERVER_FILE = prefiltered(r"(?:^|/)api/|(?:^|/)route\.[tj]sx?$|(?:^|/)(?:server|backend|functions|lambda)/|"
                          r"require\(['\"](?:express|fastify|koa)['\"]\)|from\s+['\"](?:express|fastify|koa)['\"]")
_TEMPLATE = prefiltered(r"\.(?:html?|jinja2?|j2|ejs|hbs|erb|twig|njk)$")


_BROWSER_SUFFIX = (".js", ".jsx", ".ts", ".tsx", ".vue", ".svelte", ".html", ".htm")


def analytics_url_leak(sources: list[tuple[str, str]], app_root=lambda rel: "") -> list[dict]:
    """`sources`: [(rel, comment-free text)] over the whole non-test tree.

    `app_root(rel)` is the directory of the web app a file belongs to; a token route only leaks
    through a tag loaded by the SAME app (a monorepo's CLI or extension is not a page view).
    """
    ga_file = gtm_file = None
    roots: set[str] = set()
    for rel, text in sources:
        if "gtag" not in text and "googletagmanager" not in text and "GoogleAnalytics" not in text \
                and "react-ga" not in text and "GTM-" not in text and "vue-gtag" not in text and "ngx-google" not in text:
            continue
        if _GA4.search(text):
            ga_file = ga_file or rel
            roots.add(app_root(rel))
        elif _GTM.search(text):
            gtm_file = gtm_file or rel
            roots.add(app_root(rel))
    analytics = ga_file or gtm_file
    if not analytics:
        return []
    sources = [(rel, text) for rel, text in sources
               if any(root == "" or rel == root or rel.startswith(root.rstrip("/") + "/") for root in roots)]
    if any(_PAGE_VIEWS_OFF.search(text) or _URL_REWRITE.search(text) for _rel, text in sources
           if "gtag" in text or "ReactGA" in text or "react-ga" in text or "page_location" in text):
        return []   # automatic page views are off, or the URL is rewritten before it is sent
    template_ga = bool(_TEMPLATE.search(analytics))
    rows, seen = [], set()
    for rel, text in sources:
        server = bool(_SERVER_FILE.search(rel) or _SERVER_FILE.search(text[:1500]))
        evidence = []
        if _NEXT_DYNAMIC.search(rel.replace("\\", "/")) and not re.search(r"(?:^|/)api/", rel) \
                and not re.search(r"route\.[tj]sx?$", rel):
            evidence.append((0, f"file-based route `{rel}`", "path"))
        for m in _ROUTE_PARAM.finditer(text):
            path = m[1]
            if re.search(r"(?:^|/)api(?:/|$)", path) or "/" not in path:
                continue
            if server and not template_ga:
                continue
            evidence.append((m.start(), f"route `{path[:80]}`", "path"))
        if not server and rel.lower().endswith(_BROWSER_SUFFIX):
            for m in _QUERY_READ.finditer(text):
                name = next((g for g in m.groups() if g), "")
                if name == "code" and not (_OAUTH_CONTEXT.search(rel) or _OAUTH_CONTEXT.search(text)):
                    continue
                evidence.append((m.start(), f"read of `{name}` from the URL", "query"))
        for pos, what, _kind in evidence[:2]:
            key = (rel, what)
            if key in seen:
                continue
            seen.add(key)
            high = bool(_ACCOUNT_TAKEOVER.search(rel) or _ACCOUNT_TAKEOVER.search(what)
                        or "access_token" in what or "id_token" in what)
            sure = bool(ga_file)
            rows.append({
                "kind": "analytics-url-leak", "attack_class": "analytics-url-leak",
                "severity": "HIGH" if high else "MEDIUM", "confidence": "MEDIUM" if sure else "LOW",
                "file": rel, "line": text.count("\n", 0, pos) + 1,
                "detail": f"{what} carries a credential in the URL, and {analytics} loads "
                          f"{'Google Analytics 4' if sure else 'Google Tag Manager'}. Analytics records the full "
                          "page URL on every page view (enhanced measurement adds one per SPA route change), so the "
                          "secret is sent to Google and stored in reports that many more people can read than the "
                          "application's logs (CWE-598/CWE-200/CWE-359). Disable automatic page views for this "
                          "route (`send_page_view: false`) or rewrite `page_location` to drop the query and "
                          "fragment, and move the secret out of the URL."})
            if len(rows) >= 8:
                return rows
    return rows


# --------------------------------------------------------------------------- #265
def load_audit_config(ctx) -> tuple[dict | None, str | None]:
    """(`audit` block or None, error). A missing file or block is not an error."""
    path = ctx.root / CONFIG_NAME
    try:
        if not path.is_file():
            return None, None
        raw = ctx.text(path, max_bytes=MAX_CONFIG_BYTES)
        data = json.loads(raw) if raw.strip() else {}
    except (OSError, ValueError) as exc:
        return None, f"{CONFIG_NAME} unreadable: {type(exc).__name__}"
    block = data.get("audit") if isinstance(data, dict) else None
    if block is None:
        return None, None
    if not isinstance(block, dict):
        return None, f"{CONFIG_NAME}: `audit` must be an object"
    sinks = [s.strip() for s in block.get("sinks", []) if isinstance(s, str) and s.strip()] \
        if isinstance(block.get("sinks"), list) else []
    entities = []
    for item in block.get("entities", []) if isinstance(block.get("entities"), list) else []:
        if isinstance(item, str) and re.fullmatch(r"[A-Za-z_]\w*", item.strip()):
            entities.append({"name": item.strip(), "severity": "MEDIUM"})
        elif isinstance(item, dict) and re.fullmatch(r"[A-Za-z_]\w*", str(item.get("name", ""))):
            severity = str(item.get("severity", "medium")).upper()
            entities.append({"name": item["name"], "severity": severity if severity in ("LOW", "MEDIUM", "HIGH") else "MEDIUM"})
    if not sinks or not entities:
        return None, f"{CONFIG_NAME}: `audit` needs a non-empty `sinks` list and `entities` list"
    destructive = str(block.get("destructive", "")).lower()
    if destructive not in ("", "any", "configured"):
        return None, f"{CONFIG_NAME}: `audit.destructive` must be \"any\" or \"configured\""
    return {"sinks": sinks[:50], "entities": entities[:100], "destructive": destructive or "configured"}, None


_MUTATING_VERBS = prefiltered(r"\.\s*(?:save|saveAll|saveAndFlush|persist|merge|delete\w*|remove\w*|update\w*|insert\w*|"
                             r"create\w*|add|put|set[A-Z]\w*|upsert|revoke\w*|grant\w*|assign\w*|rotate\w*)\s*\(")
_READ_ONLY = prefiltered(r"\.\s*(?:get|find|list|search|load|read|fetch|exists|count|query|select|stream|view)\w*\s*\(")
_TYPED_VAR = prefiltered(r"\b([A-Z]\w*)(?:<[^>]*>)?\s+(\w+)\s*(?=[,;)=])|\b(\w+)\s*:\s*([A-Z]\w*)\b")


def _class_span(masked: str, name: str) -> tuple[int, int] | None:
    m = re.search(r"\b(?:class|object|interface)\s+" + re.escape(name) + r"\b[^{;]*\{", masked)
    if not m:
        return None
    opening = m.end() - 1
    return opening, balanced_end(masked, opening)


def _typed_vars(text: str) -> dict[str, str]:
    out = {}
    for m in _TYPED_VAR.finditer(text):
        var, typ = (m[2], m[1]) if m[1] else (m[3], m[4])
        out.setdefault(var, typ)
    return out


def _method_body(clean: str, masked: str, class_range, name: str) -> str:
    lo, hi = class_range
    for m in re.finditer(r"\b" + re.escape(name) + r"\s*\(", masked[lo:hi]):
        close = balanced_end(masked, lo + m.end() - 1)
        tail = re.match(r"\s*(?:throws\s+[\w.,\s]+)?(?::\s*[\w.<>?,\s]+)?\s*\{", masked[close:close + 240])
        if tail:
            opening = close + tail.end() - 1
            return clean[opening:balanced_end(masked, opening)]
    return ""


def _sink_hit(body: str, sinks: list[str], variables: dict[str, str]) -> bool:
    for sink in sinks:
        if sink.startswith("@"):
            if re.search(re.escape(sink) + r"\b", body):
                return True
            continue
        if "." in sink:
            owner, method = sink.rsplit(".", 1)
            owner = owner.rsplit(".", 1)[-1]
            names = {owner, owner[:1].lower() + owner[1:]} | {v for v, t in variables.items() if t == owner}
            if any(re.search(r"(?<![\w.])" + re.escape(n) + r"\s*\.\s*" + re.escape(method) + r"\s*\(", body) for n in names):
                return True
            if re.search(r"\b" + re.escape(owner) + r"\s*\.\s*" + re.escape(method) + r"\s*\(", body):
                return True
        elif re.search(r"\b" + re.escape(sink) + r"\s*\(", body):
            return True
    return False


_HARD_DELETE = prefiltered(r"\.\s*(?:deleteById|deleteAllById|deleteAll\w*|deleteBy\w+|delete|remove|removeById|purge\w*)\s*\(|"
                          r"(?i:\bdelete\s+from\b)")
_SOFT_DELETE = prefiltered(r"(?i)@SQLDelete|@SoftDelete|@Where\s*\(\s*clause\s*=\s*\"[^\"]*delet|deleted_?at|"
                          r"\bis_?deleted\b|\barchived\b|\bdeletedFlag\b")
_CASCADE = prefiltered(r"CascadeType\s*\.\s*(?:REMOVE|ALL)\b|orphanRemoval\s*=\s*true|\bcascade\s*=\s*\{?[^)]*REMOVE")
_REPO_SUFFIX = r"(?:Repository|Repo|Service|Dao|Store|Manager|Mapper)"
_LEVELS = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]


def _snake(name: str) -> str:
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name).lower()


def _bump(severity: str) -> str:
    return _LEVELS[min(_LEVELS.index(severity) + 1, _LEVELS.index("HIGH"))] if severity in _LEVELS else severity


def audit_coverage(files: list[tuple[str, str, str]], config: dict,
                   all_files: list[tuple[str, str, str]] | None = None,
                   sql_text: str = "") -> tuple[list[dict], int]:
    """(findings, handlers_checked) over [(rel, clean, masked)] Java/Kotlin sources.

    `all_files` is the whole tree (entity classes may sit outside the analysis scope); `sql_text` is
    the lower-cased text of the repo's `.sql` files, searched for `ON DELETE CASCADE`.
    """
    sinks = config["sinks"]
    index = {}
    entity_text: dict[str, str] = {}
    for rel, clean, masked in (all_files or files):
        for m in re.finditer(r"\b(?:class|object)\s+(\w+)", masked):
            span = _class_span(masked, m[1])
            if span:   # include the annotations above the class (`@SQLDelete`, `@SoftDelete`)
                lead = max(masked.rfind(c, 0, m.start()) for c in ";{}") + 1
                entity_text.setdefault(m[1], clean[lead:span[1]])
    for rel, clean, masked in files:
        for m in re.finditer(r"\b(?:class|object)\s+(\w+)", masked):
            span = _class_span(masked, m[1])
            if span:
                index.setdefault(m[1], (rel, clean, masked, span))
    rows, checked = [], 0

    def reaches(body: str, variables: dict, own: tuple, depth: int) -> bool:
        if _sink_hit(body, sinks, variables):
            return True
        if depth <= 0:
            return False
        rel, clean, masked, span = own
        for call in re.finditer(r"(?<![\w.])(?:this\s*\.\s*)?(\w+)\s*\(", body):
            if call[1] in {"if", "for", "while", "switch", "catch", "return", "new", "super"}:
                continue
            inner = _method_body(clean, masked, span, call[1])
            if inner and inner is not body and reaches(inner, variables, own, depth - 1):
                return True
        for call in re.finditer(r"\b(\w+)\s*\.\s*(\w+)\s*\(", body):
            target = variables.get(call[1])
            entry = index.get(target) if target else None
            if not entry or entry is own:
                continue
            inner = _method_body(entry[1], entry[2], entry[3], call[2])
            if inner and reaches(inner, _typed_vars(entry[1][entry[3][0]:entry[3][1]]), entry, depth - 1):
                return True
        return False

    for rel, clean, masked in files:
        for handler in handlers(clean):
            if not any(m in ("POST", "PUT", "PATCH", "DELETE") for m in handler["methods"]):
                continue
            checked += 1
            own = index.get(handler["class"])
            variables = _typed_vars(clean[own[3][0]:own[3][1]]) if own else {}
            body = handler["body"]
            signature = handler["signature"]
            touched = None
            for entity in config["entities"]:
                name = re.escape(entity["name"])
                direct = re.search(r"\b" + name + r"\b", signature + body) and _MUTATING_VERBS.search(body)
                collaborator = any(
                    re.fullmatch(name + _REPO_SUFFIX, typ)
                    and re.search(r"(?<![\w.])" + re.escape(var) + r"\s*\.\s*\w+\s*\(", body)
                    and (_MUTATING_VERBS.search(body) or not _READ_ONLY.search(body))
                    for var, typ in variables.items())
                if direct or collaborator:
                    touched = dict(entity)
                    break
            hard = bool(_HARD_DELETE.search(body))
            if not touched and hard and config.get("destructive") == "any":
                # `destructive: any`: a delete on ANY entity is in scope; name it from the repository type.
                for var, typ in variables.items():
                    m = re.fullmatch(r"([A-Z]\w*?)" + _REPO_SUFFIX, typ)
                    if m and re.search(r"(?<![\w.])" + re.escape(var) + r"\s*\.\s*(?:delete|remove|purge)\w*\s*\(", body):
                        touched = {"name": m[1], "severity": "MEDIUM"}
                        break
                if not touched:
                    typed = re.search(r"@PathVariable[^)]*\)?\s*[\w<>]+\s+\w+|\b([A-Z]\w+)\s+\w+\s*\)", signature)
                    touched = {"name": (typed[1] if typed and typed[1] else handler["class"] or "entity"), "severity": "MEDIUM"}
            if not touched:
                continue
            if _sink_hit(handler["annotations"], sinks, variables) or reaches(body, variables, own or (rel, clean, masked, (0, 0)), 2):
                continue
            etext = entity_text.get(touched["name"], "")
            soft = bool(_SOFT_DELETE.search(etext))
            hard_delete = hard and not soft
            cascades = bool(_CASCADE.search(etext)) or bool(
                sql_text and re.search(r"references\s+\w*" + re.escape(_snake(touched["name"])) + r"\w*[^;]{0,200}on\s+delete\s+cascade", sql_text))
            severity = touched["severity"]
            if hard_delete:
                severity = max(severity, "MEDIUM", key=_LEVELS.index)   # the least recoverable mutation: never LOW
                if cascades:
                    severity = _bump(severity)
            verb = "/".join(handler["methods"])
            where = f"{verb} {(handler['paths'] or ['?'])[0]} (`{handler['name']}`)"
            if hard_delete:
                detail = (f"Hard delete on `{touched['name']}` {'cascades to child rows and ' if cascades else ''}writes no audit "
                          f"record: {where} never reaches a configured audit sink ({', '.join(sinks[:3])}) within two calls. "
                          + ("One unaudited call destroys data that no log can rebuild. " if cascades else "")
                          + ("" if soft else "No soft-delete path was found (`deleted_at`, `@SQLDelete`, an archived flag). ")
                          + "Record who deleted what, or switch to soft delete with a retention job (CWE-778/CWE-285). "
                            "If authorization checks only tenant membership, any member can do this.")
            else:
                detail = (f"Mutating route {where} changes `{touched['name']}` and never reaches a configured audit sink "
                          f"({', '.join(sinks[:3])}) within two calls. After an incident no one can tell who changed it "
                          "(CWE-778). Record the actor, the action and the target id on every mutation.")
            rows.append({"kind": "mutation-without-audit", "attack_class": "missing-audit-log",
                         "severity": severity, "confidence": "MEDIUM", "file": rel, "line": handler["line"],
                         "detail": detail, "entity": touched["name"], "hard_delete": hard_delete, "cascades": cascades})
    return rows, checked


def prepare(rel: str, text: str, suffix: str) -> tuple[str, str]:
    clean = without_comments(text, suffix)
    return clean, mask_literals(clean)
