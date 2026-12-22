"""Policy-shaped source leads from the #270–#275 field reports.

Six defects where a security decision and the thing it protects look at different values:
a gateway path block that runs on a different path than the one routed (#270), an authorization
interceptor whose wildcard exemption silently covers later routes (#271), a tenant header that wins
over the verified token claim (#272), an agent shell tool that runs with the server environment
(#273), a signature computed over serialized text that the runtime parses first (#274), and a
deactivation that never reaches the identity provider (#275).

Each is a bounded, deterministic review lead over comment-stripped source with its own negative.
Hosted by `SurfaceExtractor` through `hygiene.run`; no new registered extractor.
"""
from __future__ import annotations

import re

from .hygiene_code import (BRACE, JVM, PYTHON, _FILTER_CLASS, _TENANT_VAR, _first_arg, _row, brace_functions,
                           python_functions)
from .jvm import INERT_TYPES, balanced_end, build_module, handlers, module_depends_on, module_text
from .prefilter import prefiltered
from .spring_security import _route_sample, ant_regex


def functions(suffix: str, clean: str, masked: str) -> list[tuple[str, str, int, int]]:
    """[(name, signature, body_start, end)] for brace-language and Python functions."""
    if suffix in PYTHON:
        out = []
        for name, start, end in python_functions(clean):
            out.append((name, clean[start:clean.find(")", start) + 1], start, end))
        return out
    return [(name, clean[start + len(name):opening], opening, end) for name, start, opening, end in brace_functions(masked)]


# --------------------------------------------------------------------------- #270
_STRATEGY = prefiltered(r"(?i)forward[-_.]?headers[-_.]?strategy\s*[:=]\s*['\"]?(native|framework)\b")
_FORWARD_BEAN = prefiltered(r"new\s+ForwardedHeader(?:Transformer|Filter)\s*\(\s*\)|ForwardedHeaderTransformer\s*\(")
_REMOVE_ONLY = prefiltered(r"setRemoveOnly\s*\(\s*true\s*\)|remove-only\s*:\s*true")
_STRIP_FORWARDED = prefiltered(r"(?i)RemoveRequestHeader\s*=\s*(?:X-Forwarded|Forwarded)|removeRequestHeader\s*\(\s*\"(?:X-Forwarded|Forwarded)|"
                              r"headers?\s*\.\s*(?:remove|delete)\s*\(\s*['\"](?:X-Forwarded|Forwarded)|"
                              r"headers?\s*\.\s*(?:remove|delete)\s*\(\s*HttpHeaders\.\w*FORWARDED")
_GATEWAY_DEP = prefiltered(r"spring-cloud-starter-gateway|spring-cloud-gateway|spring-boot-starter-webflux|spring-webflux")
_PATH_DECISION = prefiltered(r"\.\s*startsWith\s*\(|\.\s*matches\s*\(|\.\s*match\s*\(|AntPathMatcher|PathPattern|\.\s*equals\s*\(|"
                            r"\.\s*contains\s*\(|\bRegex\b|Pattern\s*\.\s*compile")


def forwarded_prefix(ctx, scoped, everything, config_files, k8s_present: bool) -> list[dict]:
    rows = []
    strategy_modules, strip_modules, remove_only = set(), set(), set()
    for rel, text in config_files:
        module = build_module(ctx, rel)
        if _STRATEGY.search(text):
            strategy_modules.add(module)
        if _STRIP_FORWARDED.search(text):
            strip_modules.add(module)
    for rel, clean, _masked, suffix in everything:
        if suffix not in JVM:
            continue
        module = build_module(ctx, rel)
        if _FORWARD_BEAN.search(clean):
            (remove_only if _REMOVE_ONLY.search(clean) else strategy_modules).add(module)
        if _STRIP_FORWARDED.search(clean):
            strip_modules.add(module)
    for rel, clean, masked, suffix in scoped:
        if suffix not in JVM or "pathWithinApplication" not in clean or not _FILTER_CLASS.search(masked):
            continue
        module = build_module(ctx, rel)
        if not _GATEWAY_DEP.search(module_text(ctx, module)):
            continue
        if module in strip_modules:
            continue
        configured = module in strategy_modules or any(module_depends_on(ctx, module, other) for other in strategy_modules)
        if not configured and not k8s_present:
            continue
        for name, _sig, start, end in functions(suffix, clean, masked):
            body = clean[start:end]
            call = re.search(r"pathWithinApplication\s*\(\s*\)", body)
            if not call or not _PATH_DECISION.search(body[call.end():]):
                continue
            guarded = re.findall(r"startsWith\s*\(\s*\"(/[^\"]*)\"", body)
            rows.append(_row(
                "forwarded-prefix-path-check", "forwarded-header-trust", "HIGH" if configured else "MEDIUM",
                "MEDIUM" if configured else "LOW", rel, clean, start + call.start(),
                f"`{name}` decides on `pathWithinApplication()` (the path without the context path"
                + (f"; it blocks or allows `{guarded[0]}`" if guarded else "") + "), while "
                + ("`server.forward-headers-strategy` / a forwarded-header bean is enabled for this module. "
                   if configured else "Kubernetes manifests suggest the platform default forward-headers-strategy applies. ")
                + "A client-sent `X-Forwarded-Prefix` changes the routed path but not the path this filter checks, "
                  "so a block such as `/internal/**` sees `/x/y` while the upstream receives "
                  "`/api/svc/v1/internal/x/y` (CWE-290/CWE-863/CWE-348). Strip `X-Forwarded-*` and `Forwarded` at the edge "
                  "(or use removeOnly) and run path checks on the final routed URI.", function=name))
            break
    return rows


# --------------------------------------------------------------------------- #271
_AUTHZ_FILE = prefiltered(r"(?i)\b403\b|FORBIDDEN|sendError|AccessDenied|Unauthorized|\b401\b|may\s*access|hasAccess|authoriz|"
                         r"isAllowed|permission|scope")
_PUBLIC_PATH = prefiltered(r"(?i)^/?(?:error|health\w*|actuator|static|assets|css|js|img|images|favicon|webjars|swagger|"
                          r"v3/api-docs|api-docs|public|login|logout|oauth\w*|auth|\.well-known|ping|status|metrics|docs|openapi|"
                          r"robots|sitemap|manifest|index|home)\b")
_COLLECTION = prefiltered(r"(?:List|Set|Arrays)\s*\.\s*(?:of|asList)\s*\(|new\s+String\s*\[\s*\]\s*\{|\bsetOf\s*\(|\blistOf\s*\(|"
                         r"\barrayOf\s*\(|\bexcludePathPatterns\s*\(|\bpermitAll\w*\s*\(")
_PASS = prefiltered(r"\breturn\s+true\b|\.\s*doFilter\s*\(|\bnext\s*\(\s*\)|chain\s*\.\s*filter\s*\(")


def _wildcard_exemptions(clean: str, masked: str, suffix: str) -> list[str]:
    patterns: list[str] = []
    for m in _COLLECTION.finditer(masked):
        opening = masked.find("(", m.start()) if "(" in m[0] else masked.find("{", m.start())
        if opening < 0:
            continue
        close = balanced_end(masked, opening)
        for literal in re.findall(r"\"((?:\\.|[^\"\\\n])*)\"|'((?:\\.|[^'\\\n])*)'", clean[opening:close]):
            value = literal[0] or literal[1]
            if value.startswith("/") and ("*" in value):
                patterns.append(value)
    for m in re.finditer(r"startsWith\s*\(\s*['\"](/[^'\"]+)['\"]\s*\)", clean):
        tail = clean[m.end():m.end() + 140]
        if _PASS.search(tail):
            patterns.append(m[1].rstrip("/") + "/**")
    return [p for p in dict.fromkeys(patterns) if not _PUBLIC_PATH.match(p)]


def authorization_exemptions(ctx, scoped, everything, facts: dict) -> list[dict]:
    rows = []
    routes = []
    for rel, clean, _m, suffix in everything:
        if suffix in JVM:
            for handler in handlers(clean):
                routes.append((rel, handler))
    endpoints = getattr(ctx, "all_endpoints", None) or (facts.get("routes") or {}).get("endpoints", []) or []
    for rel, clean, masked, suffix in scoped:
        if suffix not in JVM and suffix not in BRACE:
            continue
        guard = _FILTER_CLASS.search(masked) or re.search(r"addInterceptor\s*\(", masked) or "next()" in masked
        if not guard or not _AUTHZ_FILE.search(clean):
            continue
        patterns = _wildcard_exemptions(clean, masked, suffix)
        if re.search(r"addInterceptor\s*\(\s*([\w.]+)", clean) and not _FILTER_CLASS.search(masked):
            if not re.search(r"(?i)addInterceptor\s*\([^)]*(?:auth|scope|tenant|client|access|permission|security|guard|role)", clean):
                continue
        hits = []
        for pattern in patterns:
            regex = ant_regex(pattern)
            for route_rel, handler in routes:
                for path in handler["paths"]:
                    if regex.match(_route_sample(path)):
                        scope = f"{handler['signature']} {handler['body']}"
                        keyed = bool(_TENANT_VAR.search(scope))
                        mutating = any(m in ("POST", "PUT", "PATCH", "DELETE") for m in handler["methods"])
                        hits.append((pattern, "/".join(handler["methods"]), path, mutating, keyed, route_rel))
            if suffix not in JVM:
                for endpoint in endpoints:
                    path = str(endpoint.get("path", ""))
                    if path and regex.match(_route_sample(path)):
                        method = str(endpoint.get("method", "ANY")).upper()
                        hits.append((pattern, method, path, method in ("POST", "PUT", "PATCH", "DELETE"), False,
                                     endpoint.get("code_path", "")))
        if not hits:
            continue
        risky = [h for h in hits if h[3] or h[4]]
        sample = (risky or hits)[0]
        names = "; ".join(f"{h[1]} {h[2]}" + (" (mutating)" if h[3] else "") + (" (takes a tenant key)" if h[4] else "")
                          for h in (risky or hits)[:3])
        rows.append(_row(
            "wildcard-authorization-exemption", "authz-allowlist-wildcard", "HIGH" if risky else "MEDIUM", "MEDIUM",
            rel, clean, clean.find(sample[0].split("/**")[0].rstrip("/")) if sample[0].split("/**")[0].strip("/") else 0,
            f"Authorization is skipped for `{sample[0]}`; {names} falls under the skip. The label (\"no client data\", "
            "\"tenant level\") is true on the day it is written; a route added later under the same prefix inherits the "
            "exemption and no test or review sees an authorization change (CWE-863/CWE-284). Use exact method+path "
            "entries with a per-route resolver, and add a test that enumerates registered routes and fails on "
            "unclassified ones.", pattern=sample[0]))
    return rows


# --------------------------------------------------------------------------- #272
_TENANT_HEADER = r"X-(?:Tenant|Org|Organization|Client|Account|Workspace)[\w-]*"
_HEADER_READ = prefiltered(
    r"(?i)(?:getHeader|getFirst|headers?\s*\.\s*get|header|get)\s*\(\s*['\"]" + _TENANT_HEADER + r"['\"]|"
    r"headers?\s*\[\s*['\"]" + _TENANT_HEADER + r"['\"]\s*\]|HTTP_X_(?:TENANT|ORG|CLIENT|ACCOUNT|WORKSPACE)\w*|"
    r"@RequestHeader\s*\(\s*(?:(?:name|value)\s*=\s*)?['\"]" + _TENANT_HEADER + r"['\"][^)]*\)")
_CLAIM_READ = prefiltered(
    r"(?i)(?:getClaim\w*|claims?\s*\.\s*get|token\s*\.\s*get|jwt\s*\.\s*get\w*|payload\s*\.\s*get|decoded\s*\.\s*get|"
    r"principal\s*\.\s*get\w*|getAttribute)\s*\(\s*['\"][\w:/.\-]*(?:tenant|org|client|account|workspace)[\w:/.\-]*['\"]|"
    r"(?:claims?|payload|decoded|token|jwt)\s*\[\s*['\"][\w:/.\-]*(?:tenant|org|client|account|workspace)[\w:/.\-]*['\"]\s*\]|"
    r"\bjwt\s*\.\s*get(?:Tenant|Org|Client|Account|Workspace)\w*\s*\(")


def header_first_tenant(rel: str, clean: str, masked: str, suffix: str) -> list[dict]:
    rows = []
    for name, sig, start, end in functions(suffix, clean, masked):
        body = clean[start:end]
        header = _HEADER_READ.search(body) or _HEADER_READ.search(sig)
        claim = _CLAIM_READ.search(body)
        if not header or not claim:
            continue
        in_sig = bool(_HEADER_READ.search(sig)) and not _HEADER_READ.search(body)
        if not in_sig and header.start() > claim.start():
            continue   # the verified claim is read first: the header can only fill a gap, not override it
        hvar = re.search(r"(\w+)\s*=\s*[^;\n]*?$", body[max(0, header.start() - 120):header.start()] + body[header.start():header.end()])
        cvar = re.search(r"(\w+)\s*=\s*[^;\n]*?$", body[max(0, claim.start() - 120):claim.start()] + body[claim.start():claim.end()])
        h = re.search(r"(?:^|[\s(,;{])(?:final\s+)?(?:String|UUID|Long|var|val|let|const)?\s*(\w+)\s*=\s*[^;\n]*$",
                      body[max(0, header.start() - 80):header.end()])
        c = re.search(r"(?:^|[\s(,;{])(?:final\s+)?(?:String|UUID|Long|var|val|let|const)?\s*(\w+)\s*=\s*[^;\n]*$",
                      body[max(0, claim.start() - 80):claim.end()])
        hname = (h[1] if h else None) or (hvar[1] if hvar else None)
        cname = (c[1] if c else None) or (cvar[1] if cvar else None)
        if in_sig:
            m = re.search(r"(?:String|UUID|Long)\s+(\w+)\s*[,)]", sig[header.end():]) or re.search(r"(\w+)\s*:\s*\w+", sig[header.end():])
            hname = m[1] if m else hname
        if hname and cname and re.search(
                r"\b" + re.escape(hname) + r"\s*\.\s*equals\w*\s*\(\s*" + re.escape(cname) + r"\b|\b" + re.escape(cname)
                + r"\s*\.\s*equals\w*\s*\(\s*" + re.escape(hname) + r"\b|Objects\s*\.\s*equals\s*\(\s*(?:" + re.escape(hname)
                + r"\s*,\s*" + re.escape(cname) + r"|" + re.escape(cname) + r"\s*,\s*" + re.escape(hname) + r")\s*\)|\b"
                + re.escape(hname) + r"\s*(?:!==?|===?)\s*" + re.escape(cname) + r"\b|\b" + re.escape(cname)
                + r"\s*(?:!==?|===?)\s*" + re.escape(hname) + r"\b", body):
            continue   # header and claim are compared: the header is only checked against the verified value
        rows.append(_row(
            "tenant-header-before-claim", "tenant-header-trust", "HIGH", "MEDIUM", rel, clean, start + header.start(),
            f"`{name}` reads the tenant from a request header and a verified token claim for the same concept is also "
            "available, but the header is read first and is never compared with the claim. A caller that reaches the "
            "service without the gateway (internal network, misrouted ingress, test tool) or can inject the header "
            "selects any tenant (CWE-639/CWE-807/CWE-290). Use the claim as the only source, or reject the request "
            "when the header and the claim differ.", function=name))
    return rows


# --------------------------------------------------------------------------- #273
_AGENT_FILE = prefiltered(r"(?i)\b(?:tool_?call|tool_?use|function_?call|mcp|langchain|spring[-_.]?ai|openai|anthropic|"
                         r"chat_?model|ToolCallback|FunctionCallback|ToolDefinition|StructuredTool|BaseTool|register_?tool|llm|"
                         r"model[- ]chosen|agent[-_ ]?(?:tool|loop|runtime))\b|@Tool\b|@mcp\.tool|@tool\b|tool_use")
_SHELLISH = prefiltered(r"(?i)shell|bash|terminal|run_?cmd|run_?command|exec_?command|execute_?command|\bexecute\b|\bsh\b|^run$|^exec$")
_AGENT_PATH = prefiltered(r"(?i)(?:^|[/_.-])(?:agents?|tools?|mcp)(?:[/_.-]|\b)|Tool\.\w+$")
_NOT_A_TOOL_CALL = prefiltered(r"(?i)exists|which|detect|probe|version|available|check|has_?command|find_?binary")
_SHELL_SITE = prefiltered(
    r"new\s+ProcessBuilder\s*\(|Runtime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec\s*\(|"
    r"\bchild_process\s*\.\s*(?:exec|execSync|spawn|spawnSync)\s*\(|(?<![\w.])(?:exec|execSync)\s*\(|\bexeca\s*\.\s*command\s*\(|"
    r"\bsubprocess\s*\.\s*(?:run|Popen|call|check_output|check_call)\s*\(|\bos\s*\.\s*(?:system|popen)\s*\(")
_ENV_CONTROL = prefiltered(r"environment\s*\(\s*\)\s*\.\s*clear\s*\(|\.\s*environment\s*\(\s*\)\s*\.\s*(?:keySet|entrySet)|"
                          r"(?<![\w])env\s*[:=]\s*[\{\w(]|clearenv|env_clear|\benv\s*=\s*\{")
_CRED_ENV = prefiltered(r"AWS_SECRET_ACCESS_KEY|AWS_ACCESS_KEY_ID|DATABASE_URL|DB_PASSWORD|SPRING_DATASOURCE_PASSWORD|"
                       r"AZURE_CLIENT_SECRET|GOOGLE_APPLICATION_CREDENTIALS|POSTGRES_PASSWORD|OPENAI_API_KEY|ANTHROPIC_API_KEY")


_INERT_DECLARATIONS = (
    re.compile(r"\b" + INERT_TYPES.pattern + r"\s+(\w+)\s*(?=[,)])"),                                  # Java, C#: `long pid`
    re.compile(r"\b(\w+)\s*:\s*(?:number|boolean|int|float|bool|Int|Long|Short|Byte|Double|Float|Boolean|UUID)\s*(?=[,)=])"),
)


def _inert_parameters(signature: str) -> set[str]:
    """Parameters whose declared type is a number, a boolean, a UUID or a date: no shell text fits in one."""
    return {match[1] for pattern in _INERT_DECLARATIONS for match in pattern.finditer(signature)}


def agent_shell_environment(rel: str, clean: str, masked: str, suffix: str, credentials_in_env: bool) -> list[dict]:
    rows = []
    if not (_AGENT_FILE.search(clean) or _AGENT_PATH.search(rel) or re.search(r"\bclass\s+\w*Tool\b", clean)):
        return rows
    for name, sig, start, end in functions(suffix, clean, masked):
        if not (_SHELLISH.search(name) or _SHELLISH.search(rel)) or _NOT_A_TOOL_CALL.search(name):
            continue
        body, mbody = clean[start:end], masked[start:end]
        params = set(re.findall(r"(\w+)\s*[,)=:]", sig + ")")) | set(re.findall(r"\b(\w+)\s*[,)]", sig))
        params -= {"String", "str", "string", "any", "Object", "throws", "Exception", "self"}
        # `kill -9 -<pgid>` with `long pgid` cannot carry a command: a number is not a model's text.
        params -= _inert_parameters(sig)
        if not params:
            continue
        for site in _SHELL_SITE.finditer(mbody):
            opening = mbody.find("(", site.start())
            if opening < 0:
                continue
            args = body[opening:balanced_end(mbody, opening)]
            idents = set(re.findall(r"[A-Za-z_]\w*", args))
            if not (idents & params):
                continue
            python_site = suffix in PYTHON
            shell_form = bool(re.search(r"\"-c\"|'-c'|shell\s*[:=]\s*(?:true|True)|\bsh\b|\bbash\b", args + body[opening:opening + 300])) \
                or bool(re.match(r"\s*(?:child_process\s*\.\s*)?(?:exec|execSync)\b", mbody[site.start():site.start() + 40])) \
                or "os.system" in site[0] or "os.popen" in site[0] or "getRuntime" in site[0] or "execa" in site[0] \
                or ("ProcessBuilder" in site[0] and re.search(r"\"-c\"|'-c'", args))
            if python_site and not re.search(r"shell\s*=\s*True", args + body[opening:opening + 300]) \
                    and "os.system" not in site[0] and "os.popen" not in site[0]:
                continue   # an argv list without a shell is not the shell-string defect
            if not shell_form:
                continue
            if _ENV_CONTROL.search(body):
                continue
            first_word = bool(re.search(r"split\s*\([^)]*\)\s*\[\s*0\s*\]|\.\s*split\s*\(\s*['\"]\s*['\"]?\s*\)\s*\[\s*0", body))
            weak_blocklist = bool(re.search(r"contains\s*\(\s*\"\$\(\"|contains\s*\(\s*'\$\('|\"\$\(\"|'\$\('", body)) \
                and not re.search(r"contains\s*\(\s*['\"]\$['\"]|\\\$\{|\"\$\{\"|startswith|/proc", body)
            notes = []
            if first_word:
                notes.append("the allowlist checks only the first word")
            if weak_blocklist:
                notes.append("the guard blocks `$(` but not `$VAR`, `${VAR}`, backticks, pipes or `/proc/self/environ`")
            rows.append(_row(
                "agent-shell-inherits-environment", "agent-shell-environment", "CRITICAL" if credentials_in_env else "HIGH",
                "MEDIUM", rel, clean, start + site.start(),
                f"`{name}` runs a model-chosen command through a shell with the full server environment (database "
                "passwords, API keys, cloud credentials)" + (f"; {', and '.join(notes)}" if notes else "")
                + ". A prompt injection can ask the tool to run `echo $DB_PASSWORD` or `cat /proc/self/environ` and the "
                  "secret returns to the model and then to the user (CWE-526/CWE-78/CWE-200/CWE-183). Pass an explicit "
                  "minimal environment, run in a confined directory, avoid `sh -c`, and parse arguments instead of "
                  "filtering strings.", function=name))
            break
    return rows


# --------------------------------------------------------------------------- #274
_SECURITY_NAME = prefiltered(r"(?i)sign|approv|validat|allow|hash|check|verify|digest|fingerprint|authori[sz]|attest")
_REGEX_SCAN = prefiltered(r"\.\s*matcher\s*\(\s*(\w+)\s*\)|\bre\s*\.\s*(?:findall|search|finditer|match|fullmatch|sub)\s*\([^,]+,\s*(\w+)|"
                         r"(\w+)\s*\.\s*(?:matches|match|matchAll|replaceAll)\s*\(|\.\s*test\s*\(\s*(\w+)\s*\)|"
                         r"(\w+)\s*\.\s*(?:findAll|containsMatchIn)\s*\(")
_PARSE = prefiltered(r"(?:readTree|readValue|json\s*\.\s*loads?|JSON\s*\.\s*parse|yaml\s*\.\s*(?:safe_)?load|fromJson|parseObject|"
                    r"JSONObject|Json\s*\.\s*parse|toml\s*\.\s*loads|xmltodict\s*\.\s*parse)\s*\(\s*(\w+)")
_CRED_REF = prefiltered(r"(?i)cred|secret|token|vault|\$\\\{|\\\$\\\{|\$\{|ref")


def canonicalization_mismatch(rel: str, clean: str, masked: str, suffix: str) -> list[dict]:
    rows = []
    funcs = functions(suffix, clean, masked)
    for name, sig, start, end in funcs:
        body = clean[start:end]
        params = set(re.findall(r"(\w+)\s*[,)=:]", sig + ")")) | set(re.findall(r"\b(\w+)\s*[,)]", sig))
        for scan in _REGEX_SCAN.finditer(body):
            var = next((g for g in scan.groups() if g), "")
            if var not in params:
                continue
            checker = _SECURITY_NAME.search(name)
            # (a) check and parse in the same function: the check runs first, the parse after it
            parse_here = next((p for p in _PARSE.finditer(body) if p[1] == var and p.start() > scan.start()), None)
            parse_in_caller = None
            if checker and not parse_here:
                for cname, csig, cstart, cend in funcs:
                    cbody = clean[cstart:cend]
                    call = re.search(r"\b" + re.escape(name) + r"\s*\(\s*(\w+)", cbody)
                    if call and cname != name:
                        parse_in_caller = next((p for p in _PARSE.finditer(cbody)
                                                if p[1] == call[1] and p.start() > call.start()), None)
                        if parse_in_caller:
                            break
            if not (parse_here or parse_in_caller) or not (checker or _SECURITY_NAME.search(rel)):
                continue
            high = bool(_CRED_REF.search(body))
            rows.append(_row(
                "regex-check-before-parse", "canonicalization-mismatch", "HIGH" if high else "MEDIUM", "LOW", rel, clean,
                start + scan.start(),
                f"`{name}` runs a regex over `{var}`, the serialized text, as part of a security decision, and the same "
                "text is parsed afterwards by the consumer. JSON escapes (`\\u007b`), entities and percent encoding "
                "change the bytes but not the meaning, so content can hide from the check and reappear after the parse "
                "(CWE-180/CWE-436/CWE-20). Parse once, then validate the parsed values the runtime will use.", function=name))
            break
    return rows


# --------------------------------------------------------------------------- #275
_DEACTIVATE_NAME = prefiltered(r"(?i)deactivat|disabl|suspend|\bblock|\bban\b|lockout|\block\w*|offboard|removemember|remove_member|deprovision|revokeaccess")
_LOCAL_FLAG = prefiltered(r"setActive\s*\(\s*false\s*\)|setEnabled\s*\(\s*false\s*\)|setStatus\s*\([^)]*(?:INACTIVE|DISABLED|SUSPENDED|BLOCKED|LOCKED)|"
                         r"\bactive\s*=\s*false|\benabled\s*=\s*false|\bis_active\s*=\s*False|\bstatus\s*=\s*['\"](?:INACTIVE|DISABLED|SUSPENDED|BLOCKED|inactive|disabled|suspended)['\"]|"
                         r"\.\s*(?:deleteById|delete)\s*\(|is_?active['\"]?\s*:\s*(?:false|False)|\.\s*update\s*\([^)]*(?:active|enabled)\s*[:=]\s*(?:false|False)")
_IDP_EVIDENCE = prefiltered(
    r"(?i)keycloak|\.\s*realm\s*\(|\.\s*users\s*\(\s*\)|openid-connect/logout|deactivateUser|clearUserSessions|blockUser|"
    r"revoke\w*|adminDisableUser|adminUserGlobalSignOut|signOut|invalidateSession|logout\w*|identityProvider|\bidp\b|okta|auth0|"
    r"cognito|endSession|disableUser|globalSignOut|terminateSessions|revokeRefresh|removeSessions|admin_disable_user")
_ACCOUNT_LIKE = prefiltered(r"(?i)user|account|member|tenant|employee|person|customer|identity|principal|subscriber|seat|login")
_FLAG_RECEIVER = prefiltered(r"(\w+)\s*\.\s*(?:set(?:Active|Enabled|Status)|active\b|enabled\b|is_active\b)|"
                            r"(\w+)\s*\.\s*(?:deleteById|delete|updateStatus|setStatus)\s*\(")
_FLAG_READ = prefiltered(r"\bisActive\s*\(\s*\)|\bisEnabled\s*\(\s*\)|\bgetActive\s*\(\s*\)|\.\s*active\b|\bis_active\b|"
                        r"\bisBlocked\s*\(|\bisDisabled\s*\(|\bgetEnabled\s*\(|\.\s*enabled\b|\bstatus\s*==\s*['\"]?ACTIVE")


def local_only_deactivation(rel: str, clean: str, masked: str, suffix: str, per_request_check: bool,
                            class_bodies: dict) -> list[dict]:
    rows = []
    funcs = functions(suffix, clean, masked)
    by_name = {n: clean[s:e] for n, _g, s, e in funcs}
    for name, sig, start, end in funcs:
        if not _DEACTIVATE_NAME.search(name):
            continue
        body = clean[start:end]
        flag = _LOCAL_FLAG.search(body)
        if not flag:
            continue
        if _IDP_EVIDENCE.search(body):
            continue
        receivers = [g for m in _FLAG_RECEIVER.finditer(body) for g in m.groups() if g]
        subjects = []
        for var in receivers:
            decl = re.search(r"\b([A-Z]\w*)\s+" + re.escape(var) + r"\b|\b" + re.escape(var) + r"\s*:\s*([A-Z]\w*)", body + " " + sig)
            subjects.append((decl[1] or decl[2]) if decl else var)
        typed = [x for x in subjects if x]
        if not any(_ACCOUNT_LIKE.search(x) for x in typed) and not _ACCOUNT_LIKE.search(name):
            continue   # the flag is on something other than an account (a template, a monitor, a rule)
        if not any(_ACCOUNT_LIKE.search(x) for x in typed) and typed and not re.search(r"(?i)user|account|member|tenant", name):
            continue
        hop = False
        for call in re.finditer(r"(?<![\w.])(?:this\s*\.\s*)?(\w+)\s*\(", body):
            inner = by_name.get(call[1])
            if inner and call[1] != name and _IDP_EVIDENCE.search(inner):
                hop = True
                break
        for call in re.finditer(r"\b(\w+)\s*\.\s*(\w+)\s*\(", body):
            target = class_bodies.get(call[1]) or class_bodies.get(call[1][:1].upper() + call[1][1:])
            if target and _IDP_EVIDENCE.search(target.get(call[2], "")):
                hop = True
                break
        if hop:
            continue
        rows.append(_row(
            "local-only-deactivation", "incomplete-deactivation", "MEDIUM" if per_request_check else "HIGH", "MEDIUM",
            rel, clean, start + flag.start(),
            f"`{name}` deactivates the account in the application database only; no identity-provider call (Keycloak, "
            "Okta, Auth0, Cognito, a session or refresh-token revoke) is in this method or one hop away. Access tokens "
            "already issued keep working until they expire, and the refresh token keeps minting new ones because the "
            "provider still considers the account active"
            + ("; a per-request check of the local flag exists, so the exposure is bounded by token lifetime"
               if per_request_check else "; no filter or interceptor reads the local flag on each request")
            + " (CWE-613/CWE-285/CWE-672). Disable the account and revoke sessions and refresh tokens at the provider in "
              "the same flow, or check the flag on every request.", function=name))
    return rows


def has_per_request_flag_check(sources) -> bool:
    for rel, clean, masked, suffix in sources:
        if (_FILTER_CLASS.search(masked) or re.search(r"UserDetailsService|loadUserByUsername|JwtAuthenticationConverter|"
                                                       r"AuthenticationProvider|middleware|before_request|authenticate\s*\(", clean)) \
                and _FLAG_READ.search(clean):
            return True
    return False


def class_method_bodies(sources) -> dict:
    """{ClassName: {method: body}} for one-hop lookups into collaborators."""
    out: dict = {}
    for rel, clean, masked, suffix in sources:
        if suffix not in JVM:
            continue
        funcs = functions(suffix, clean, masked)
        for m in re.finditer(r"\b(?:class|object)\s+(\w+)", masked):
            out.setdefault(m[1], {}).update({n: clean[s:e] for n, _g, s, e in funcs})
    return out


def scan(ctx, scoped, everything, config_files, facts: dict, k8s_present: bool) -> list[dict]:
    rows: list[dict] = []
    credentials_in_env = any(_CRED_ENV.search(text) for _rel, text in config_files) or any(
        _CRED_ENV.search(clean) for _rel, clean, _m, _s in everything)
    rows += forwarded_prefix(ctx, scoped, everything, config_files, k8s_present)
    rows += authorization_exemptions(ctx, scoped, everything, facts)
    per_request = has_per_request_flag_check(everything)
    bodies = class_method_bodies(everything)
    for rel, clean, masked, suffix in scoped:
        if suffix in BRACE or suffix in PYTHON:
            rows += header_first_tenant(rel, clean, masked, suffix)
            rows += agent_shell_environment(rel, clean, masked, suffix, credentials_in_env)
            rows += canonicalization_mismatch(rel, clean, masked, suffix)
            rows += local_only_deactivation(rel, clean, masked, suffix, per_request, bodies)
    return rows
