"""Auth model extractor — scheme, login surface, guards.

Uses framework + route signals (e.g. a NextAuth catch-all route is a dead
giveaway) before falling back to grep, so it doesn't coin-flip between bearer and
cookie the way naive signal-counting does.
"""

from __future__ import annotations

import re

from .base import Extractor, RepoContext, is_test_file, role_path
from .prefilter import prefiltered
from .syntax import direct_call, guarded_body, in_literal, js_functions, split_arguments, without_comments

JWT_LIBS = prefiltered(r"jsonwebtoken|\bjose\b|\bPyJWT\b|import\s+jwt\b|get_jwt_identity|"
                      r"jwt\.(?:sign|verify|encode|decode)|jwtVerify|flask_jwt|@?jwt_required|token_required", re.I)
# JWT_LIBS above is the legacy, permissive signal (it still feeds `signal_counts.jwt`, which stages the
# JWT probes and escalates forgeable-secret findings — narrowing it would drop real JWT leads). It also
# matches things that are NOT evidence an app uses JWTs: a comment that says "no jsonwebtoken here", an
# error code 'token_required' / TOKEN_REQUIRED, a person called "Jose" in seed data. On a hand-rolled
# router with HMAC signatures, cookie sessions and a Bearer API key that made the PRIMARY scheme read
# "jwt (bearer)" (#195). So a file's JWT_LIBS match is only promoted to JWT evidence when its
# comment-stripped source also shows a JWT library imported or called (JWT_CORE) or a JOSE `alg` / JWKS
# endpoint (JWT_CORROBORATION). Corroboration never creates a JWT reading on its own — an App Store
# Connect script signing an outbound ES256 token is not the app's auth scheme — it can only confirm a
# mention. A bare `Authorization: Bearer` header is never JWT evidence.
JWT_CORE = prefiltered(
    r"jsonwebtoken|\bPyJWT\b|\bimport\s+jwt\b|get_jwt_identity|flask_jwt|@?jwt_required"
    r"|jwt\.(?:sign|verify|encode|decode)|jwtVerify"
    # `jose` only as a module: an import/require source, a Python import, a namespace call, or the
    # Go/Java JOSE packages — never the bare word (a person's name in seed data matched it).
    r"""|(?:\bfrom|\bimport|\brequire\s*\(|\bimport\s*\()\s*['"]jose['"]|\b(?:from|import)\s+jose\b"""
    r"""|(?-i:\bjose)\.\w+\s*\(|go-jose|jose4j|nimbus-jose""", re.I)
JWT_CORROBORATION = prefiltered(
    r"""SignJWT|createRemoteJWKSet|jwks_?uri|jwksUri|\.well-known/jwks"""
    r"""|['"](?:express-jwt|@fastify/jwt|fastify-jwt|hono/jwt|jwt-decode|jwks-rsa|passport-jwt)['"]"""
    r"""|\balg\s*['"]?\s*[:=]\s*['"](?:HS|RS|ES|PS)(?:256|384|512)['"]"""
    r"""|\balgorithms\s*[:=]\s*\[\s*['"](?:HS|RS|ES|PS)(?:256|384|512)['"]""", re.I)
PASSPORT = prefiltered(r"\bpassport\b|passport-jwt|passport-local")
SESSION = prefiltered(r"express-session|cookie-session|iron-session|flask\.session|request\.session|getServerSession|getToken", re.I)
APIKEY = prefiltered(r"x-api-key|api[_-]?key|apikey", re.I)
# HMAC-signed session cookies / payloads — the app authenticates by VERIFYING an HMAC (common in
# Cloudflare Workers / edge via crypto.subtle.sign/verify), NOT a JWT. Without this the scheme
# misreads as "api-key" and JWT-specific probes get staged for a no-JWT app (P2).
HMAC_AUTH = prefiltered(r"crypto\.subtle\.(?:sign|verify)|createHmac|\bhmac\.new\b|compare_digest"
                       r"|timingSafeEqual|HMAC-SHA", re.I)
GUARDS = prefiltered(r"requireAuth|requirePermission|requireRole|isAuthenticated|@login_required|@require|ensureAuth|withAuth|getServerSession|verifyToken|authMiddleware|@roles_required|can\(|ability\.", re.I)
# Cookie READ sites — the names the app pulls a token/session from. The forged-token probe
# forges into these (not just Authorization: Bearer) so a cookie-ONLY session app isn't a
# false negative. Covers cookies.get('X') / cookies['X'] / getCookie('X') / req.cookies.X.
COOKIE_READ = prefiltered(
    r"""cookies\s*(?:\.get\(|\[)\s*['"]([A-Za-z0-9_.\-]{2,64})['"]"""      # cookies.get('X') / cookies['X']
    r"""|getCookie\(\s*['"]([A-Za-z0-9_.\-]{2,64})['"]"""                 # getCookie('X')
    r"""|\.cookies\.([A-Za-z_][A-Za-z0-9_]{1,63})\b(?!\s*\()""")          # req.cookies.X (not a .get()/.set() call)
_COOKIE_RESERVED = {"get", "set", "getall", "has", "delete", "clear", "tostring",
                    "foreach", "entries", "keys", "values", "size", "name", "value", "length"}
# Any cookie usage at all (set/read/header) — qualifies an HMAC app as cookie-SESSION vs webhook-only,
# even when the exact cookie name isn't captured by COOKIE_READ (e.g. a Worker parsing the Cookie header).
COOKIE_PRESENT = prefiltered(r"set-cookie|getCookie|setCookie|req\.cookies|\.cookies\b|c\.req\.cookie"
                            r"|headers\.get\(\s*['\"]cookie|document\.cookie", re.I)

# Insecure DEFAULT signing secret — a hard-coded fallback on a secret/key var (the forgeable-JWT
# class, REF-PENTEST #8). JS/TS: `process.env.JWT_SECRET || 'dev-secret-do-not-use-in-prod'`;
# Python: os.environ.get('JWT_SECRET', 'dev-secret'). A quoted fallback on a *SECRET/*KEY var is
# almost never benign — and if it's a dev-ish placeholder AND the repo actually signs JWTs, anyone
# who reads the source can forge tokens for any user/role.
_SECRET_VAR = (r"(?:JWT[_-]?SECRET|TOKEN[_-]?SECRET|REFRESH[_-]?SECRET|SIGNING[_-]?KEY"
               r"|SESSION[_-]?SECRET|COOKIE[_-]?SECRET|AUTH[_-]?SECRET|APP[_-]?SECRET"
               r"|HMAC[_-]?KEY|PRIVATE[_-]?KEY|SECRET[_-]?KEY|SECRET)")
SECRET_DEFAULT_JS = prefiltered(
    _SECRET_VAR + r"['\"\]\s]*\s*(?:\|\||\?\?)\s*[`'\"]([^`'\"]{3,80})[`'\"]", re.I)
SECRET_DEFAULT_PY = prefiltered(
    r"(?:os\.environ\.get|os\.getenv|getenv)\(\s*['\"][^'\"]*" + _SECRET_VAR
    + r"[^'\"]*['\"]\s*,\s*['\"]([^'\"]{3,80})['\"]", re.I)
# --- startup assertions that make a hard-coded fallback UNREACHABLE (field report #9) -----------
# `process.env.JWT_SECRET || 'dev-default'` is a real pattern and worth matching — but if the app
# asserts the variable at startup and refuses to boot without it, the literal is dead code kept for
# types and local dev. The assertion usually lives in a DIFFERENT file (config/env.ts, a zod schema,
# an assertEnv() bootstrap), so this is a whole-repo question, collected across the walk and applied
# once at the end. Demote, never drop: an assertion that is itself never invoked leaves the fallback
# live, and static analysis cannot prove invocation.
ENV_ASSERT_TEMPLATES = (
    r'''if\s*\(\s*!\s*(?:process\.env\.{v}|process\.env\[['"]{v}['"]\])[^)]*\)\s*\{{?[^}}]{{0,200}}?(?:throw|process\.exit|assert|fatal)''',
    r'''(?:invariant|assert|ok|required|requireEnv|assertEnv|mustGetEnv|getRequiredEnv)\s*\([^)]{{0,120}}{v}''',
    r'''['"]?{v}['"]?\s*:\s*(?:z|Joi|joi|yup|v|type|envalid|str|num)\b[^,\n]{{0,160}}''',
    r'''throw\s+new\s+\w*Error\s*\([^)]{{0,200}}{v}''',
    # Python: a raise/assert naming the variable, or an os.environ[...] (which raises KeyError)
    r'''(?:raise|assert)[^\n]{{0,160}}{v}''',
    r'''os\.environ\[\s*['"]{v}['"]\s*\]''',
)
# Which env var a fallback expression is about, recovered from the matched text.
ENV_VAR_IN_FALLBACK = prefiltered(
    r"""(?:process\.env(?:\.([A-Za-z0-9_]+)|\[['"]([A-Za-z0-9_]+)['"]\])"""
    r"""|(?:os\.environ\.get|os\.getenv|getenv)\(\s*['"]([A-Za-z0-9_]+)['"])""", re.I)


def _asserted_env_vars(texts: list, wanted: set) -> set:
    """Subset of `wanted` that some file in the repo asserts at startup."""
    found: set = set()
    if not wanted:
        return found
    patterns = {v: [re.compile(t.format(v=re.escape(v)), re.I) for t in ENV_ASSERT_TEMPLATES]
                for v in wanted}
    for text in texts:
        if len(found) == len(wanted):
            break
        for var, rxs in patterns.items():
            if var in found or var not in text:
                continue
            if any(rx.search(text) for rx in rxs):
                found.add(var)
    return found


# placeholder markers that make a fallback unambiguously a non-production dev secret
SECRET_DEVISH = prefiltered(r"dev|do[_-]?not[_-]?use|change[_-]?(?:me|it|this)|placeholder|secret|test"
                           r"|local|example|sample|default|your[_-]|xxx|todo|fixme|123456|password", re.I)
JWT_SIGN_VERIFY = prefiltered(r"jwt\.(?:sign|verify)|jsonwebtoken|\bjose\b|jwtVerify|SignJWT|jwt\.encode", re.I)

# --- Broken-authentication BACKDOORS (the highest-severity real bugs — a total auth bypass — that the
# route/guard model can't see because the endpoint IS "guarded", just guarded by something forgeable.
# Surfaced by the FP/FN audit: a real Fastify API accepts unsigned `dev-*` bearer tokens as dev-admin; the
# coach authorize() accepts any 8-char password; the pocket Stripe verify fails OPEN if the secret is unset).
# (1) a dev/hardcoded token accepted as a valid PRINCIPAL — `token.startsWith('dev-')` deriving a role/user.
# Every alternative needs a COMPARISON of credential material against the literal (#238): a `dev-user`
# literal passed as an argument (`requireNonNullElse(jwt.getSubject(), "dev-user")`) names a fallback
# principal, which no caller can send, so it is not a backdoor (see ANON_FALLBACK_PRINCIPAL below).
_DEV_CRED = r"(?:token|authHeader|auth|bearer|apiKey|header|credential|jwt|authorization|cookie|key)\w*"
_DEV_LIT = r"['\"]dev-(?:admin|user|token|superadmin|master)['\"]"
DEV_TOKEN_BACKDOOR = prefiltered(
    r"\b" + _DEV_CRED + r"\s*\.\s*startsWith\s*\(\s*['\"](?:dev-|dev_|debug|test-|local|bypass|admin-|master-)"
    r"|\b(?:token|authHeader|bearer|role|user|principal|apiKey)\w*\s*(?:===?\s*|\.\s*equals(?:IgnoreCase)?\s*\(\s*)"
    r"['\"](?:dev|dev-admin|debug|bypass|localdev|master|backdoor)['\"]"
    r"|\b" + _DEV_CRED + r"\s*(?:===?\s*|\.\s*equals(?:IgnoreCase)?\s*\(\s*)" + _DEV_LIT
    + r"|" + _DEV_LIT + r"\s*(?:===?\s*[\w.]|\.\s*(?:equals(?:IgnoreCase)?|startsWith)\s*\()"
    r"|\[\s*" + _DEV_LIT + r"[^\]\n]{0,120}\]\s*\.\s*(?:includes|indexOf|contains)\s*\(", re.I)
# A shared identity used when NO principal exists (`?? 'dev-user'`, `requireNonNullElse(..., "dev-user")`,
# `principal != null ? ... : "dev-user"`). Not forgeable, but a request that reaches the handler without a
# principal is attributed to a shared name instead of refused — LOW, and only when no backdoor matched.
ANON_FALLBACK_PRINCIPAL = prefiltered(
    r"(?:requireNonNullElse(?:Get)?\s*\([^;\n]{0,160}?,|\?\?|\|\||\borElse\s*\(|getOrDefault\s*\([^;\n]{0,80}?,|:)"
    r"\s*['\"]dev-(?:user|admin|superadmin|principal|owner|anonymous)['\"]", re.I)
_PRINCIPAL_CONTEXT = prefiltered(r"principal|getSubject|subject|jwt|authentication|currentUser|session\.user|req\.user"
                                r"|getName\s*\(|userId|owner", re.I)
# a NODE_ENV/production guard in the same file downgrades it (still risky, but not an all-envs backdoor).
_PROD_GUARD = prefiltered(r"NODE_ENV\s*[!=]==?\s*['\"]production|isProd|isProduction|process\.env\.PROD\b|env\s*!==?\s*['\"]prod", re.I)
# (2) accept-any-credential: an authorize()/login with an explicit accept-any / MVP / mock intent, or a
# password LENGTH check without a supported result guard in the login's own scope.
AUTHORIZE_FN = prefiltered(r"\bauthorize\s*\(|async\s+authorize|CredentialsProvider|export\s+(?:async\s+)?function\s+(?:login|authenticate|signIn)\b", re.I)
ACCEPT_ANY_CRED = prefiltered(
    r"accept\s+any|any\s+(?:valid[- ]?looking\s+)?(?:email|password|credential)|for\s+(?:now|mvp|demo|testing)[^.\n]{0,40}(?:auth|password|login|accept)"
    r"|mock\s+auth|skip\w*\s*(?:auth|password)|no\s+(?:real\s+)?password\s+check|TODO[^.\n]{0,30}(?:auth|password)", re.I)
PW_LEN_ONLY = prefiltered(r"password[\w.?]*\.length\s*(?:>=|>|===|==)\s*\d", re.I)
# (3) fail-open verification: a signature/secret check that only runs INSIDE `if (env.X_SECRET)` — when
# the secret is unset the whole verification is SKIPPED (webhook/auth accepted unverified).
FAILOPEN_VERIFY = prefiltered(
    r"if\s*\(\s*(?:process\.env\.|env\.|config\.|this\.\w*\.)?\w*(?:SECRET|SIGNING_KEY|WEBHOOK_KEY|HMAC)\w*\s*\)\s*\{[^{}]{0,240}?"
    r"(?:verif\w*[Ss]ignature|createHmac|constructEvent|checkSignature|validateSignature|compare_digest|timingSafeEqual|verifyStripe)", re.I)


def _looks_like_example(rel: str) -> bool:
    """Example/doc files are MEANT to hold placeholder secrets — don't cry forgeable-JWT on them."""
    r = role_path(rel).lower()  # #244: `com/example/` below src/main/java is a package, not an example
    return (".example" in r or ".sample" in r or ".dist" in r or ".template" in r
            or "/docs/" in r or "/doc/" in r or "/examples/" in r or r.endswith((".md", ".mdx")))


def _password_guard(scope: dict, password: str, program: str) -> bool:
    if not scope.get("complete", True) or not scope["simple_params"]:
        return False
    body = scope["body"]
    root = password.split(".")[0]
    mutations = re.finditer(r"\b" + re.escape(root) + r"(?:\.[\w$]+)?\s*(?:=(?!=)|\+\+|--)", body)
    if any(not in_literal(body, match.start()) for match in mutations):
        return False

    def compare(expression):
        expression = expression.strip()
        awaited = expression.startswith("await ")
        if awaited:
            expression = expression[6:].strip()
        if not direct_call(expression, r"bcrypt\.(?:compare|compareSync)|argon2\.verify", program=program):
            return False
        name = expression[:expression.find("(")].strip()
        # An unresolved Promise is truthy regardless of whether verification fails.
        if name != "bcrypt.compareSync" and not awaited:
            return False
        arguments = split_arguments(expression[expression.find("(")+1:-1])
        if len(arguments) != 2:
            return False
        supplied, stored = arguments if name.startswith("bcrypt.") else arguments[::-1]
        # A supplied credentials object cannot also establish the trusted stored
        # hash. Comparing its password with its own hash verifies attacker data.
        return (supplied == password and stored.split(".")[0] != root
                and bool(re.fullmatch(r"[\w$]+(?:\.[\w$]+)*", stored)))

    def predicate(condition):
        if condition.startswith("!(") and condition.endswith(")"):
            return -1 if compare(condition[2:-1]) else 0
        if condition.startswith("!"):
            return -1 if compare(condition[1:]) else 0
        # Only conjunction grants positive evidence; OR, ternaries and equality
        # inversions are unresolved instead of being treated as verification.
        if "||" in condition or "?" in condition:
            return 0
        return 1 if any(compare(part) for part in condition.split("&&")) else 0

    return guarded_body(body, predicate)


def _length_only_logins(text: str, suffix: str) -> list[tuple[int, str]]:
    if text.isascii():
        low = text.lower()
        if "password" not in low or "length" not in low:
            return []                     # every hit is a `password….length` comparison
    source = without_comments(text, suffix)
    scopes = js_functions(source)
    hits = []
    for scope in scopes:
        if scope["name"].lower() not in {"login", "authorize", "authenticate", "signin"}:
            continue
        if not scope.get("complete", True):
            body = source[scope["body_start"]:scope["end"]-1]
            match = PW_LEN_ONLY.search(body)
            if match:
                hits.append((scope["body_start"] + match.start(), scope["name"] + " (scope exceeds control-analysis limit)"))
            continue
        # Never let a nested function's comparison or length check stand in for
        # the enclosing login's control. Nested length checks are reviewed by their
        # own named scope if applicable.
        body = scope["body"]
        nested = [child for child in scopes if scope["body_start"] <= child["start"] < child["end"] < scope["end"]]
        for match in re.finditer(r"([\w$]+(?:\.[\w$]+)*)\.length\s*(?:>=|>|===|==)\s*\d", body):
            position = scope["body_start"] + match.start()
            if "password" not in match[1].lower() or in_literal(body, match.start()):
                continue
            if any(child["start"] <= position < child["end"] for child in nested):
                continue
            if not _password_guard(scope, match[1], source):
                hits.append((position, scope["name"]))
                break
    # Preserve a review lead when a recognizable login uses syntax this small JS
    # scope locator cannot represent (typed/default/destructured arrow signatures).
    for match in PW_LEN_ONLY.finditer(source):
        if in_literal(source, match.start()) or any(scope["start"] <= match.start() < scope["end"] for scope in scopes):
            continue
        prefix = source[max(0, match.start()-800):match.start()]
        marker = re.search(r"\b(?:function\s+(?:login|authorize|authenticate|signIn)\b|"
                           r"(?:const|let|var)\s+(?:login|authorize|authenticate|signIn)\s*=|authorize\s*\()", prefix)
        if marker and not in_literal(prefix, marker.start()):
            hits.append((match.start(), "unresolved login scope"))
    return hits


JWT_WEAK_LABEL = "jwt? (weak evidence: name-only mention, no JWT library/call)"


def _scheme_confidence(primary: str, *, jwt_strong: int, jwt: int, reliable: bool) -> tuple[str, str]:
    """(confidence, basis) for the PRIMARY scheme. `high` needs evidence that names the mechanism
    (NextAuth, a JWT library/call/alg/JWKS); grep-level signals are `medium`; a name-only JWT mention, an
    `api-key` read off variable names (an outbound client's OPENAI_API_KEY matches too) and `unknown` are
    `low`. With no mapped route the whole inference is `low` — the repo may not serve HTTP at all."""
    if primary.startswith("nextauth"):
        level, basis = "high", "NextAuth framework/route"
    elif primary == "jwt (bearer)":
        level, basis = "high", f"JWT library import/call in {jwt_strong} file(s)"
    elif primary.startswith("jwt?"):
        level, basis = "low", (f"{jwt} name-only JWT mention(s) (comment/identifier/error code); "
                               "no JWT library, call, alg or JWKS")
    elif primary == "hmac-signed-cookie":
        level, basis = "medium", "HMAC sign/verify + cookie use (grep-level)"
    elif primary == "session-cookie":
        level, basis = "medium", "session library/API reference (grep-level)"
    elif primary.startswith("passport"):
        level, basis = "medium", "passport reference (grep-level)"
    elif primary == "api-key":
        level, basis = "low", "api-key header/variable name only"
    else:
        level, basis = "low", "no auth mechanism recognized"
    if not reliable and level != "low":
        level, basis = "low", basis + "; no HTTP route mapped"
    return level, basis



MAX_EVIDENCE_FILES = 5


def _evidence(store: dict, signal: str, rel: str) -> None:
    files = store.setdefault(signal, [])
    if rel not in files and len(files) < MAX_EVIDENCE_FILES:
        files.append(rel)

class AuthExtractor(Extractor):
    name = "auth"
    category = "authn"
    reads_whole_tree = True

    def extract(self, ctx: RepoContext, facts: dict) -> dict:
        frameworks = set((facts.get("stack") or {}).get("frameworks", []))
        routes = facts.get("routes") or {}
        auth_eps = (routes.get("targeting") or {}).get("auth_endpoints", [])

        # scheme: framework/route signals first, then grep
        jwt = passport = session = apikey = hmac = 0
        jwt_strong = 0                      # files whose JWT mention is backed by JWT_CORE/JWT_CORROBORATION (<= jwt)
        guard_files = []
        cookie_names: list[str] = []
        secret_defaults: list = []          # (file, literal, matched-expression) fallback signing secrets
        all_texts: list = []                # every walked file's text, for the startup-assertion sweep
        jwt_sign_verify = False             # does the repo actually sign/verify JWTs?
        cookie_present = False              # any cookie usage (qualifies HMAC as cookie-session)
        scheme_evidence: dict = {}          # signal -> first files that produced it (explains the scheme)
        broken_auth: list = []              # total auth-bypass backdoors (CRITICAL) — see the regexes above
        for _p, rel, text in ctx.iter_code():
            # A narrowed run reports these only for a selected file; the rest of the loop is evidence.
            selected = ctx.in_scope(rel)
            if selected and not is_test_file(rel) and not _looks_like_example(rel):
                if DEV_TOKEN_BACKDOOR.search(text):
                    prod_gated = bool(_PROD_GUARD.search(text))
                    broken_auth.append({
                        "kind": "dev-token-backdoor", "attack_class": "auth-backdoor",
                        "severity": "HIGH" if prod_gated else "CRITICAL", "confidence": "HIGH", "file": rel,
                        "detail": f"{rel} appears to accept a hard-coded / `dev-`-prefixed token as a valid "
                        "principal (e.g. `token.startsWith('dev-')` → dev-admin). Anyone who sends that literal "
                        "token authenticates — a total auth bypass (CWE-798/CWE-288). "
                        + ("A NODE_ENV/production guard is present in the file — VERIFY the branch is truly "
                           "unreachable in production and cannot be toggled by a header/env." if prod_gated
                           else "No production guard is visible in this file, so it is reachable in prod. ")
                        + "Remove the dev shortcut or gate it behind a build-time flag that is impossible in production."})
                else:
                    fallback = next((m for m in ANON_FALLBACK_PRINCIPAL.finditer(text)
                                     if _PRINCIPAL_CONTEXT.search(
                                         text[text.rfind("\n", 0, m.start()) + 1:m.end()])), None)
                    if fallback:
                        line = text.count("\n", 0, fallback.start()) + 1
                        broken_auth.append({
                            "kind": "anonymous-fallback-principal", "attack_class": "auth-fallback",
                            "severity": "LOW", "confidence": "MEDIUM", "file": rel, "line": line,
                            "detail": f"{rel}:{line} uses a shared literal identity when no principal is "
                            "present (a `dev-` fallback name). No caller can send this value, so it is not a "
                            "token backdoor, but a request that reaches the handler without a principal is "
                            "attributed to that shared name instead of refused. Confirm the authentication "
                            "layer (filter chain / middleware) rejects such requests first, and prefer failing "
                            "closed (401) over a fallback identity."})
                if AUTHORIZE_FN.search(text) and ACCEPT_ANY_CRED.search(text):
                    broken_auth.append({
                        "kind": "accept-any-credential", "attack_class": "auth-backdoor",
                        "severity": "CRITICAL", "confidence": "HIGH", "file": rel,
                        "detail": f"{rel} has a login/authorize path with an explicit accept-any / MVP / mock "
                        "intent (a comment or code that admits any credential). This authenticates arbitrary "
                        "users (CWE-287/CWE-603). Replace with a real credential check against the datastore "
                        "(argon2id/bcrypt verify) before issuing a session."})
                else:
                    for position, scope_name in _length_only_logins(text, _p.suffix):
                        broken_auth.append({
                        "kind": "login-without-hash-compare", "attack_class": "auth-backdoor",
                        "severity": "HIGH", "confidence": "MEDIUM", "file": rel,
                        "line": text.count("\n", 0, position) + 1,
                        "control_scope": scope_name + "; named/complex controls unverified",
                        "detail": f"{rel} has a {scope_name} path with a password LENGTH check and no supported "
                        "hash-result guard in that function — verify it isn't accepting any sufficiently-long "
                        "password. Direct awaited bcrypt/argon2 or synchronous bcrypt comparisons must enforce "
                        "acceptance of the same supplied password. Aliases, delegated verification and complex "
                        "control flow remain unverified; confirm they run before issuing a session."})
                if FAILOPEN_VERIFY.search(text):
                    broken_auth.append({
                        "kind": "fail-open-verification", "attack_class": "fail-open-auth",
                        "severity": "HIGH", "confidence": "HIGH", "file": rel,
                        "detail": f"{rel} runs a signature/secret verification only INSIDE `if (env.*_SECRET)` — "
                        "when that secret is unset (a misconfig, a new environment, a rotation gap) the whole "
                        "verification is SKIPPED and the request is accepted UNVERIFIED (fail-open, CWE-636/CWE-325). "
                        "Fail CLOSED: if the secret is required and absent, reject (500/401), never bypass the check."})
            # Scheme evidence comes from the application, not its tests (#225): a test's cookie jar
            # or HMAC fixture says nothing about how the shipped app authenticates requests.
            scheme_file = not is_test_file(rel)
            if scheme_file and JWT_LIBS.search(text):
                jwt += 1
                # Promotion to JWT evidence is judged on comment-stripped source (see JWT_CORE).
                code = without_comments(text, _p.suffix)
                if JWT_CORE.search(code) or JWT_CORROBORATION.search(code):
                    jwt_strong += 1
            if scheme_file and PASSPORT.search(text):
                passport += 1
                _evidence(scheme_evidence, "passport", rel)
            if scheme_file and SESSION.search(text):
                session += 1
                _evidence(scheme_evidence, "session", rel)
            if scheme_file and APIKEY.search(text):
                apikey += 1
                _evidence(scheme_evidence, "apikey", rel)
            if scheme_file and HMAC_AUTH.search(text):
                hmac += 1
                _evidence(scheme_evidence, "hmac", rel)
            if len(guard_files) < 25 and GUARDS.search(text):
                guard_files.append(rel)
            if len(cookie_names) < 20:
                for m in COOKIE_READ.finditer(text):
                    name = m.group(1) or m.group(2) or m.group(3)
                    if name and name.lower() not in _COOKIE_RESERVED and name not in cookie_names:
                        cookie_names.append(name)
            if not jwt_sign_verify and JWT_SIGN_VERIFY.search(text):
                jwt_sign_verify = True
            if scheme_file and (COOKIE_PRESENT.search(text) or COOKIE_READ.search(text)):
                cookie_present = True
                _evidence(scheme_evidence, "cookie", rel)
            if selected and not _looks_like_example(rel):
                # Keep a window of the SOURCE around each match, not just the match: SECRET_DEFAULT_JS
                # starts at the variable NAME, so `process.env.` sits to its left and the env var
                # cannot be recovered from the match alone (which silently disabled the
                # startup-assertion check — the recon finding stayed HIGH while the semgrep one
                # correctly demoted).
                for rx in (SECRET_DEFAULT_JS, SECRET_DEFAULT_PY):
                    for mm in rx.finditer(text):
                        secret_defaults.append((rel, mm.group(1),
                                                text[max(0, mm.start() - 48):mm.end()]))
            all_texts.append(text)

        # Hard-coded fallback signing secret → forgeable-JWT lead (REF-PENTEST #8). De-dup by
        # (file, literal); mark dev-ish placeholders. findings.py escalates dev-ish + jwt-in-use to
        # CRITICAL; probes.stage seeds the literal into the hs256 brute-force candidate list.
        seen_sd: set = set()
        insecure_secret_defaults: list = []
        # Which env var does each fallback guard? Needed to ask "is THIS one asserted at startup?"
        pending: list = []
        for rel_, lit, expr in secret_defaults:
            if (rel_, lit) in seen_sd:
                continue
            seen_sd.add((rel_, lit))
            vm = ENV_VAR_IN_FALLBACK.search(expr or "")
            var = next((g for g in (vm.groups() if vm else ()) if g), "")
            pending.append({"file": rel_, "literal": lit, "env_var": var,
                            "dev_ish": bool(SECRET_DEVISH.search(lit))})
            if len(pending) >= 20:
                break
        asserted = _asserted_env_vars(all_texts, {e["env_var"] for e in pending if e["env_var"]})
        for entry in pending:
            if entry["env_var"] in asserted:
                # Reported, but NOT as a live forgeable-JWT lead: findings.py tiers a guarded
                # fallback down instead of escalating it to CRITICAL.
                entry["guarded_by_startup_assertion"] = True
                entry["dev_ish"] = False
            insecure_secret_defaults.append(entry)

        nextauth = "nextauth" in frameworks or any("nextauth" in e.lower() for e in auth_eps)

        # Detect ALL schemes present, then pick a primary by priority. A JWT app
        # that also wires Passport for SSO must read as primary=jwt, not passport
        # (Passport is often SSO-only). Priority: nextauth > jwt > session > passport > api-key.
        route_count = len(routes.get("endpoints", []))
        # an HMAC-signed cookie is a real session mechanism — rank it above api-key (an x-api-key may
        # just be a secondary admin header), but below JWT/nextauth.
        hmac_cookie = bool(hmac and (cookie_names or session or cookie_present))
        detected = []
        if nextauth:
            detected.append("nextauth (session JWT in cookie)")
        if jwt_strong:
            detected.append("jwt (bearer)")
        if hmac_cookie:
            detected.append("hmac-signed-cookie")
        if session:
            detected.append("session-cookie")
        if passport:
            detected.append("passport (often SSO/OAuth strategies)")
        if apikey:
            detected.append("api-key")
        if jwt and not jwt_strong:
            # Kept (never silently dropped), but ranked LAST: a name-only mention must not outrank real
            # evidence of another scheme, and on its own it is a guess, not a finding (#195).
            detected.append(JWT_WEAK_LABEL)
        primary = detected[0] if detected else "unknown"
        scheme_confidence, scheme_basis = _scheme_confidence(
            primary, jwt_strong=jwt_strong, jwt=jwt, reliable=route_count > 0 or bool(nextauth))
        basis_files = {"hmac-signed-cookie": ("hmac", "cookie"), "session-cookie": ("session",),
                       "api-key": ("apikey",)}.get(primary, ())
        named = "; ".join(f"{key}: {', '.join(scheme_evidence[key])}" for key in basis_files if scheme_evidence.get(key))
        if named:
            scheme_basis += f" [{named}]"
        token_location = ("cookie" if primary.startswith(("nextauth", "session", "hmac"))
                          else "bearer" if primary.startswith("jwt")
                          else "header" if primary.startswith("api-key")
                          else "cookie-or-bearer" if primary.startswith("passport") else "unknown")

        return {
            "scheme": primary,
            # How much the PRIMARY scheme can be trusted, and why (#195): consumers that state the scheme
            # to a reader (emit-context, briefing) must not present a `low` one as fact.
            "scheme_confidence": scheme_confidence,
            "scheme_basis": scheme_basis,
            "schemes_detected": detected,
            # Which files produced each grep-level signal, so a reader can check the classification.
            "scheme_evidence": scheme_evidence,
            "token_location": token_location,
            "login_endpoints": auth_eps,
            "cookie_names": cookie_names[:15],
            "guard_files": guard_files,
            "signal_counts": {"jwt": jwt, "passport": passport, "session": session, "api_key": apikey, "hmac": hmac,
                              "jwt_strong": jwt_strong},
            "insecure_secret_defaults": insecure_secret_defaults,   # CRITICAL-class (forgeable JWT #8)
            "broken_auth": broken_auth[:30],                        # total auth-bypass backdoors (CRITICAL/HIGH)
            "jwt_sign_verify_present": jwt_sign_verify,
            "route_count": route_count,
            "reliable_signal": route_count > 0 or bool(nextauth),
            "note": (("⚠ No HTTP routes detected — this auth scheme is LOW-CONFIDENCE (likely a "
                      "library/CLI/scanner that merely mentions auth, or routes weren't parsed). "
                      if not (route_count > 0 or nextauth) else "")
                     + "AGENT: confirm the PRIMARY auth flow + how a test token is minted before the "
                     "JWT/auth probes. Multiple schemes often mean primary bearer/session + secondary SSO."),
        }
