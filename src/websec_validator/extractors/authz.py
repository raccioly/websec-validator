"""Authorization extractor — the access-control map (who can reach what).

Per your methodology this is the highest-value test. For each endpoint we decide
whether a guard protects it, using several signals:
  1. a guard pattern in the handler's own file (incl. `router.use(authenticate)`)
     or a project-specific auth helper (a `getRequest*Auth`-style getter),
  2. coverage by a Next.js middleware matcher (incl. monorepo `proxy.ts`),
  3. a GLOBAL auth middleware (`app.use(authenticate)`) — when present, routes are
     protected by default and "no visible guard" becomes a *verify* signal,
  4. ROUTER-MOUNT auth: `app.use('/prefix', authMiddleware(...), createXRouter())` —
     resolve the mounted router factory to its file and BFS the local-import graph to
     mark every composed sub-router guarded (this is what inflated the count on the
     Express monorepo: auth lives at the mount, not in the handler file),
  5. a one-hop delegated guard for thin Next route handlers (`route.ts` → `./proxy`).

File-level heuristic → results are HINTS the agent confirms. The high-signal
output is write endpoints with no visible guard that also don't look public.
"""

from __future__ import annotations

import posixpath
import re
from pathlib import Path

from .base import Extractor, RepoContext, is_client_file, is_test_file
from .prefilter import prefiltered
from .profiles import service_for
from .syntax import without_comments, expression_end, in_literal, js_functions
from .framework_auth import fastapi_guards
from .jvm import JVM_SUFFIXES
from .spring_security import SpringSecurity


# --- Spec-first routes: find the code that actually implements the operation ------------------
_SPEC_FILE = prefiltered(r"\.(?:ya?ml|json)$", re.I)


def _is_spec_derived(code_path: str) -> bool:
    """A route whose 'handler' is an API description document rather than source."""
    from .routes import SPEC_PATH
    return bool(code_path) and bool(SPEC_PATH.search(code_path)) and bool(_SPEC_FILE.search(code_path))


def operation_body(text: str, function_name: str, suffix: str) -> str:
    """The source of ONE named function, or "" when it cannot be located exactly.

    Guard detection is otherwise file-level, which is the right trade for a handler file written
    one-route-per-file but wrong for a spec-first app: VAmPI puts nine operations in
    `api_views/users.py`, six of which validate a token inline and three of which deliberately do
    not. Crediting the file would mark `/users/v1/_debug` — an unauthenticated user dump — as
    guarded, converting three true positives into false negatives. A false negative is the
    dangerous direction for a security tool, so the guard decision is narrowed to the exact
    function the spec's `operationId` names.

    Python uses `ast`, which is exact. Returning "" on any doubt makes the caller fall back to
    file-level analysis rather than silently crediting or clearing a route.
    """
    if not (text and function_name):
        return ""
    if suffix == ".py":
        import ast as _ast
        import warnings as _warnings
        try:
            # Target source is data. A deprecation or invalid-escape warning in THEIR code must not
            # surface as output from OUR tool (VAmPI's users.py raises one), so parsing is silenced.
            with _warnings.catch_warnings():
                _warnings.simplefilter("ignore")
                tree = _ast.parse(text)
        except (SyntaxError, ValueError, RecursionError):
            return ""
        for node in _ast.walk(tree):
            if isinstance(node, (_ast.FunctionDef, _ast.AsyncFunctionDef)) and node.name == function_name:
                return _ast.get_source_segment(text, node) or ""
        return ""
    for scope in js_functions(text):
        if scope.get("name") == function_name and scope.get("complete"):
            return scope.get("body", "") or ""
    return ""


# --- Express per-route middleware: `app.get("/dashboard", isLoggedIn, handler)` ---------------
# The dominant Express guard form, and one the file-level check cannot use: `/` and `/dashboard`
# live in the same file and disagree, so crediting the FILE would clear the unguarded routes.
# `alias_call` does not see it either — it requires a CALL (`withAuth(`), and here the middleware is
# an argument REFERENCE. On NodeGoat this left all 20 routes reported unguarded when 14 are guarded.
#
# A name counts only when it reads as authentication, either directly (`requireAuth`) or through a
# local binding whose right-hand side does (`const isLoggedIn = sessionHandler.isLoggedInMiddleware`).
# Role-only names (`isAdmin`) are NOT credited on their own: a role check is not proof that identity
# was ever established, and over-crediting hides the finding this tool exists to produce.
_AUTHN_NAME = prefiltered(
    r"auth(?:enticat|oriz)?\w*|login|logged[_-]?in|session|token|jwt|passport|credential|verif\w*user",
    re.I)
_MW_BINDING = prefiltered(r"\b(?:const|let|var)\s+(\w+)\s*=\s*([^;\n]{1,200})")
_IDENTIFIER = prefiltered(r"^[\w.$]+$")


def _authn_middleware_names(text: str) -> set:
    """Local names that resolve to authentication middleware."""
    names = set()
    for name, rhs in _MW_BINDING.findall(text or ""):
        if _AUTHN_NAME.search(name) or _AUTHN_NAME.search(rhs):
            names.add(name)
    return names


def _route_path_pattern(path: str) -> str:
    """Match a normalized path against the source literal, tolerating `:id` vs `{id}` params."""
    parts = []
    for segment in (path or "").split("/"):
        if segment.startswith("{") and segment.endswith("}"):
            parts.append(r"(?::\w+|\{\w+\})")
        else:
            parts.append(re.escape(segment))
    return "/".join(parts) + r"/?"


def route_middleware_guarded(text: str, method: str, path: str) -> bool:
    """True when THIS route's registration passes an authentication middleware argument.

    Per-route by construction: the arguments between the path literal and the final handler are
    read for this registration only. Every registration of the same method+path must be guarded —
    one protected copy cannot vouch for an unprotected twin.
    """
    if not (text and method and path):
        return False
    names = _authn_middleware_names(text)
    registration = re.compile(
        r"\b[\w.]+\.(?:" + re.escape(method.lower()) + r")\s*\(\s*['\"]" + _route_path_pattern(path) + r"['\"]",
        re.I)
    found = False
    for match in registration.finditer(text):
        found = True
        end = expression_end(text, text.index("(", match.start()), closing=")")
        args = text[match.end():end]
        pieces = [piece.strip() for piece in args.split(",")]
        # Drop the trailing handler: only the middleware slots before it can be a guard.
        middlewares = [piece for piece in pieces[:-1] if piece and _IDENTIFIER.match(piece)]
        if not any(name in names or _AUTHN_NAME.search(name.split(".")[-1])
                   for name in middlewares):
            return False
    return found


def _spec_handler(ctx: RepoContext, spec: Path, endpoint: dict) -> tuple:
    """→ (implementing_file | "", declares_security | None, function_name) for one spec operation.

    The operation map is parsed once per spec and cached on the context. A miss returns
    ("", None, ""), which the caller must treat as UNANALYSED — never as unguarded.
    """
    if endpoint.get('source') == 'connexion-registration':
        # Exact registered document evidence, never the informational partial YAML walk.
        operation_id = endpoint.get('operation_id')
        if (not isinstance(operation_id, str)
                or not re.fullmatch(r'[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+', operation_id)):
            return '', None, ''
        from .. import openapi as _openapi
        resolved = _openapi.resolve_operation_file(operation_id, [ctx.rel(path) for path in ctx.code_files])
        return (str(ctx.root / resolved) if resolved else '', None,
                operation_id.split('.')[-1])
    cache = getattr(ctx, "_spec_operation_cache", None)
    if cache is None:
        cache = {}
        try:
            ctx._spec_operation_cache = cache
        except Exception:
            pass
    key = str(spec)
    if key not in cache:
        from .. import openapi as _openapi
        try:
            cache[key] = _openapi.operation_map(spec, context=ctx)
        except Exception:
            cache[key] = {}
    operations = cache[key]
    if not operations:
        return "", None, ""
    entry = operations.get((endpoint.get("path", ""), str(endpoint.get("method", "")).upper()))
    if entry is None:
        return "", None, ""
    resolved = ""
    if entry.get("operation_id"):
        from .. import openapi as _openapi
        try:
            resolved = _openapi.resolve_operation_file(
                entry["operation_id"], [ctx.rel(p) for p in ctx.code_files])
        except Exception:
            resolved = ""
    function_name = entry["operation_id"].replace("/", ".").split(".")[-1] if entry.get("operation_id") else ""
    return ((str(ctx.root / resolved) if resolved else ""), entry.get("declares_security"), function_name)



class _ServiceContext:
    """A view of the existing reader, not another filesystem walk or read policy."""
    def __init__(self, context, service, files, selected):
        self.context, self.service = context, service
        self.code_files = files                 # where guards are looked for
        self.selected_files = selected          # what is reported
        self.service_scoped = True

    def __getattr__(self, name):
        return getattr(self.context, name)

    def text(self, path):
        return without_comments(self.context.text(path), Path(path).suffix.lower())

    def iter_code(self):
        for path in self.code_files:
            yield path, self.rel(path), self.text(path)

    def manifest(self, name):
        prefix = "" if self.service["root"] == "." else self.service["root"] + "/"
        return self.context.manifest(prefix + name)


def _fastify_covers(text, endpoint, frameworks):
    # A hook is scoped to its Fastify instance and registration order. An unrelated
    # app, framework or file cannot inherit it from a matching helper name.
    if set(frameworks) - {"fastify"}:
        return False
    hooks = []
    for hook in re.finditer(r"\b(\w+)\.addHook\s*\(", text):
        if not FASTIFY_HOOK_AUTH.match(text, hook.start() + len(hook[1]) + 1):
            continue
        scope = _lexical_scope(text, hook.start())
        if scope is None:
            continue
        hooks.append((hook[1], hook.start(), scope))
    route = re.compile(r"\b(\w+)\." + re.escape(str(endpoint.get("method", "")).lower())
                       + r"\s*\(\s*['\"]" + re.escape(endpoint.get("path", "")) + r"['\"]")
    candidates = list(route.finditer(text))
    # A route row may aggregate multiple registrations of one path. Every visible
    # candidate needs coverage; one protected child cannot bless an unguarded twin.
    return bool(candidates) and all(any(receiver == match[1] and offset < match.start()
                                       and scope == _lexical_scope(text, match.start())
                                       for receiver, offset, scope in hooks) for match in candidates)


def _lexical_scope(text, position):
    """Conservative delimiter scope, not JavaScript name or Fastify plugin resolution."""
    stack, quote, escaped = [], None, False
    for offset, char in enumerate(text[:position]):
        if quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
        elif char in "\"'`":
            quote = char
        elif char in "([{":
            stack.append((char, offset))
        elif char in ")]}":
            if not stack or stack[-1][0] != {")": "(", "]": "[", "}": "{"}[char]:
                return None
            stack.pop()
    return None if quote else tuple(stack)


def _without_hooks(text):
    masked = list(text)
    for hook in re.finditer(r"\b\w+\.addHook\s*\(", text):
        end = expression_end(text, hook.end() - 1, closing=")")
        masked[hook.start():end] = ["\n" if char == "\n" else " " for char in text[hook.start():end]]
    return "".join(masked)

WRITE_VERBS = {"POST", "PUT", "PATCH", "DELETE"}

# endpoint_guards feeds the missing-auth ledger (findings.build_ledger), so capping it low was a
# silent coverage cliff: a big monorepo's unguarded write #401 never became a finding. Raised to
# cover realistic monorepos; truncation beyond this is DISCLOSED (endpoint_guards_truncated), never
# silent — mirrors constitution.py's "…and N more" pattern.
_MAX_ENDPOINT_GUARDS = 5000

GUARD = prefiltered(
    r"requireAuth|requirePermission|requireRole|requireGroupAccess|isAuthenticated|"
    r"@login_required|@jwt_required|@permission_required|@roles_required|ensureAuth|"
    r"withAuth|getServerSession|getToken\s*\(|verifyToken|authMiddleware|@UseGuards|"
    r"@Roles\b|Depends\s*\(\s*(?:get_current_user|oauth2_scheme|require_)|Security\s*\(|"
    r"PermissionRequired|LoginRequired|passport\.authenticate|"
    # Clerk's self-rejecting guard: v5 `auth().protect()`, v6 `await auth.protect()` (#188, hardened).
    # The bare imported `auth` binding only — `session.auth.protect(` / `protectOther(` do not credit.
    r"(?<![\w$.])auth\s*(?:\(\s*\))?\s*\.\s*protect\s*\(|"
    # `.use(authMw)` OR `.use('/prefix', authMw)` — the path-first form (Express-5 `router.use('/Users',
    # scimAuth)`) was uncredited, a real-repo FP on SCIM routes.
    r"\.use\s*\(\s*(?:['\"][^'\"]*['\"]\s*,\s*)?[\w.]*(?:[Aa]uth|[Vv]erifyToken|[Rr]equire|[Gg]uard|jwt)\w*", re.I)

# Inline/manual authn idioms a handler runs at its CALL-SITE (not a wrapper) — credited only when the
# auth call is paired with a REJECT (401/redirect), so importing an auth util without checking it does
# NOT credit (that over-credit hid a real Next.js app's unauthenticated /api/auth/seed backdoor).
INLINE_AUTHN = prefiltered(
    r"await\s+auth\s*\(\s*\)|getServerSession\s*\(|getToken\s*\(|\bauth\s*\(\)\s*;|"
    r"currentUser\s*\(|requireSession\s*\(|await\s+getSession\s*\(|"
    # Supabase `supabase.auth.getUser()` (#188, hardened). Scoped to the `.auth.` namespace: a bare
    # `getUser(` would credit `db.getUser(id); if (!user) return 403` — a record lookup — as authn.
    r"\.auth\.getUser\s*\(|"
    # A *validator* call naming a credential — `token_validator(request.headers.get(...))` is how
    # a connexion/Flask app authenticates without a decorator. Still only credited alongside an
    # AUTHN_REJECT, so calling a validator and ignoring its verdict does NOT count as a guard.
    r"\b\w*(?:token|auth|session|jwt)\w*valid\w*\s*\(|\bvalid\w*_?(?:token|auth|session|jwt)\w*\s*\(", re.I)
AUTHN_REJECT = prefiltered(
    r"\b401\b|Unauthorized|status:\s*40[13]\b|\.status\(\s*40[13]|redirect\([^)]*(?:login|signin|auth)"
    r"|throw\s+new\s+\w*(?:Auth|Unauthorized|Forbidden)|NextResponse\.redirect", re.I)

# a global, path-less auth middleware → everything downstream is protected by default
GLOBAL_AUTH = prefiltered(
    r"app\.use\s*\(\s*[\w.]*(?:authenticate|requireAuth|authMiddleware|verifyToken|"
    r"isAuthenticated|jwtMiddleware|ensureAuth)\w*\s*\)", re.I)

# App-specific HOF guard WRAPPERS — an export that COMPOSES a known guard (withDealAuth = withAuth(...),
# withSuperAdmin, requireUserRecord) is itself a guard. Real-repo FP: a real Next.js app flagged 92 handlers
# wrapped in withSuperAdmin/withDealAuth (both `return withAuth(...)`) as missing-auth, because only the
# literal `withAuth` was in GUARD. We collect guard-ish-NAMED definitions whose FILE carries a real auth
# signal, then credit any handler that CALLS one of them.
_GUARDISH_NAME = prefiltered(
    r"^(?:with|require|ensure|assert|protect|authorize)[A-Za-z]*"
    r"(?:Auth|Admin|Role|Guard|Session|Access|Owner|Member|Tenant|User|Login|Permission|Protected)", re.I)
_DEF_NAME = prefiltered(r"(?:export\s+)?(?:default\s+)?(?:async\s+)?(?:function\s+|const\s+|let\s+|var\s+)([A-Za-z_$][\w$]*)")
# a file that establishes auth (so a guard-ish name defined there is really a guard, not a benign util)
GUARD_BODY = prefiltered(
    r"withAuth\b|requireAuth\b|getServerSession\b|getToken\s*\(|\bauth\s*\(\)|verifyToken\b|jwt\.verify"
    r"|getRequest\w*(?:Auth|Session)|status:\s*40[13]\b|\.status\(\s*40[13]\s*\)|Unauthorized|Forbidden", re.I)
# Fastify guards: a global `addHook('onRequest', authenticate)`, or the hook with the auth call INSIDE
# an inline arrow body (`addHook('onRequest', async (req,reply)=>{ await verifyJwt(req) })`), or a
# per-route `{ preHandler: authFn }`.
FASTIFY_HOOK_AUTH = prefiltered(
    r"addHook\s*\(\s*['\"](?:onRequest|preHandler|preValidation)['\"]\s*,\s*(?:async\s*)?"
    r"(?:[\w.]*(?:auth|verify|require|guard|jwt|session|token)\w*"                       # named fn ref
    r"|\([^)]*\)\s*=>\s*\{[\s\S]{0,300}?(?:auth|verify|require|jwt|session|token|401|unauthor)\w*)", re.I)
PREHANDLER_AUTH = prefiltered(
    r"preHandler\s*:\s*(?:\[[^\]]*)?[\w.]*(?:auth|verify|require|guard|jwt|token|session)\w*", re.I)
# Secret-bearer guard — a handler that VERIFIES an INBOUND auth header/token against a server secret
# (`authHeader !== `Bearer ${process.env.CRON_SECRET}``) IS authenticated. Must be inbound: an incoming
# header READ + a COMPARISON against a secret. Deliberately NOT a bare `Bearer ${x}` (that also matches
# an OUTBOUND header the handler BUILDS to call a downstream service — the real-repo FN where
# a real Next.js app's unauthenticated /api/auth/seed backdoor was wrongly credited by `Bearer ${apiKey}`).
SECRET_BEARER_GUARD = prefiltered(
    r"(?:req(?:uest)?\.headers?|headers?\.get\s*\(|get\s*\(\s*['\"]authorization|\bauthHeader\b|"
    r"['\"](?:authorization|x-api-key|x-webhook-secret|x-cron-secret)['\"])"
    r"[\s\S]{0,140}?(?:===|!==|==|!=|\.startsWith\s*\(|compare|timingSafeEqual)"
    r"[\s\S]{0,80}?(?:process\.env\.\w*(?:SECRET|CRON|WEBHOOK|REVALIDATE)|`?Bearer\s+\$\{[^}]*(?:SECRET|CRON|TOKEN))"
    r"|\bCRON_SECRET\b\s*[\s\S]{0,40}?(?:===|!==|headers)|(?:===|!==)\s*process\.env\.CRON_SECRET", re.I)


def _collect_guard_aliases(ctx: RepoContext) -> set:
    """Names of app-specific HOF/middleware guards that compose a known guard (or return 401), so a
    handler wrapped in them is credited. Conservative: the name must READ as a guard AND its defining
    file must carry a real auth signal — a benign `withRetry`/`requireEnv` never qualifies."""
    names: set = set()
    for _p, rel, text in ctx.iter_code():
        if is_test_file(rel) or not GUARD_BODY.search(text):
            continue
        for m in _DEF_NAME.finditer(text):
            nm = m.group(1)
            if nm and nm != "withAuth" and _GUARDISH_NAME.search(nm):
                names.add(nm)
    return names

# Does a Next.js middleware/proxy file actually enforce AUTH (vs. i18n/headers only)?
# `auth((req)=>…)` / `withAuth` / `req.auth` / getToken / getServerSession / redirect-to-login /
# a 401 / Clerk / Supabase updateSession all signal a global auth gate.
MW_AUTH = prefiltered(
    r"\bauth\s*\(|withAuth\b|req\.auth\b|getToken\s*\(|getServerSession\s*\(|clerkMiddleware|"
    r"updateSession\s*\(|NextResponse\.redirect\([^)]*(?:login|signin)|status:\s*401|"
    r"['\"]Authentication required['\"]", re.I)

PUBLIC_HINT = prefiltered(
    r"/(login|logout|register|signup|signin|health|healthz|ping|status|webhooks?|"
    r"public|\.well-known|robots|favicon|sitemap|callback|refresh|csrf|metrics|"
    # intended-public by convention (real-repo FP audit): waitlist/newsletter signup, OAuth
    # authorization-INITIATION (must be unauthenticated), and SCIM 2.0 discovery (spec-mandated no-auth)
    r"waitlist|newsletter|subscribe|authorize|oauth|ServiceProviderConfig|ResourceTypes|forgot[_-]?password|reset[_-]?password|verify[_-]?email)\b", re.I)

ROLE = prefiltered(
    r"@Roles\s*\(([^)]*)\)|allowedRoles\s*=\s*\[([^\]]*)\]|"
    r"\b(?:role|roles)\b\s*[!=]==?\s*['\"]([\w:.-]+)['\"]|"
    r"has_?[Rr]ole\s*\(\s*['\"]([\w:.-]+)['\"]|"
    r"authorizeRoles\s*\(([^)]*)\)|permission_required\s*\(\s*['\"]([\w:.-]+)['\"]")

# F5: a call to a decoder/parser named "unsafe"/"unverified"/"noVerify"/"skipVerify"
# (e.g. decodeJwtPayloadUnsafe) — dangerous when its result feeds an auth decision.
UNSAFE_DECODER = prefiltered(r"\b([A-Za-z_]\w*(?:[Uu]nsafe|[Uu]nverified|[Nn]o[Vv]erif\w*|[Ss]kip[Vv]erif\w*)\w*)\s*\(")
# does this file actually make an auth/identity decision? (so the unsafe decode matters)
AUTH_CONTEXT = prefiltered(
    r"require(?:Auth|Admin|Role|Permission)|isAdmin|authoriz|getToken\s*\(|getServerSession|"
    r"req\.auth\b|currentUser|jwt\.(?:decode|verify)|decodeJwt", re.I)


def _unsafe_decoder_sites(text: str, rel: str, suffix: str) -> list[dict]:
    """Keep decoder/auth relationships within executable lexical scope.

    A naming signal remains a review lead, not proven token dataflow. Literal
    error messages and sibling guard definitions cannot establish that signal.
    """
    code = without_comments(text, suffix)
    if not UNSAFE_DECODER.search(code):
        return []
    scopes = js_functions(code)

    def enclosing(position):
        candidates = [scope for scope in scopes if scope["start"] <= position < scope["end"]]
        return min(candidates, key=lambda scope: scope["end"] - scope["start"]) if candidates else None

    auth_scopes = set()
    for match in AUTH_CONTEXT.finditer(code):
        if not in_literal(code, match.start()):
            scope = enclosing(match.start())
            auth_scopes.add(scope["start"] if scope else -1)
    sites = []
    for match in UNSAFE_DECODER.finditer(code):
        if in_literal(code, match.start()):
            continue
        scope = enclosing(match.start())
        if scope and match.start() < scope["body_start"]:
            continue  # declaration, not a call
        if (scope["start"] if scope else -1) not in auth_scopes:
            continue
        sites.append({"file": rel, "decoder": match[1],
                      "line": code.count("\n", 0, match.start()) + 1,
                      "guard": scope.get("name", "") if scope else "",
                      "control_scope": "same lexical function; token flow unverified"})
    return sites

# --- Router-mount auth (the dominant Express monorepo false-positive, validated on a real LLM-agent monorepo)
# Auth is frequently applied at the MOUNT, not in the handler: `app.use('/api/x', apiAuth, ...,
# createApiRouter(db))`. The handler files (routes/feature/*.ts) then carry no in-file guard, so the
# old GLOBAL_AUTH (which only matched a PATH-LESS `app.use(authMiddleware)`) saw nothing and every
# endpoint was flagged. We instead: (1) find each `.use(...)` mount, (2) decide if its arg list
# carries an auth middleware, (3) collect the router FACTORIES it mounts, (4) resolve each factory to
# its defining file, and (5) BFS the local-import graph from there to mark every route-bearing file
# composed under an authed mount as guarded — without crossing into a separately-UNAUTHed mount.
USE_CALL = prefiltered(r"(\b[\w.]+)\.use\s*\(")
# Only a TOP-LEVEL app mount (`app.use`/`server.use`) without auth establishes an UNAUTHED router.
# An inner `router.use('/sub', createSubRouter())` legitimately omits auth because the parent prefix
# already applied it (Express runs parent middleware before the sub-router) — counting those as
# unauthed wrongly excluded inherited sub-routers (routes/feature/sub.ts) from coverage.
APP_RECEIVER = prefiltered(r"(?:^|\.)(?:app|server|application|httpServer|expressApp|api)$", re.I)
# an auth middleware appearing in a mount arg list (a local guard const like `apiAuth`, a factory
# like `authMiddleware({...})`, or a named guard). Deliberately NOT matching `authenticatedWriteRateLimit`.
MOUNT_AUTH = prefiltered(
    r"\bauthMiddleware\b|\brequireAuth\b|\brequireAdmin\b|\brequireRole\b|\brequirePermission\b|"
    r"\brequireTenantContext\b|\bensureAuth\w*|\bisAuthenticated\b|\bverifyToken\b|\bjwtMiddleware\b|"
    r"\bauthenticate\b|passport\.authenticate|\b[A-Za-z_]\w*Auth\b|\bauth\b\s*[,)]", re.I)
FACTORY_CALL = prefiltered(r"\b((?:create|make|build|register|mount|init|setup|use)\w*(?:Router|Routes)|\w+Router)\s*\(")
FACTORY_DEF = prefiltered(
    r"(?:export\s+)?(?:async\s+)?function\s+((?:create|make|build|register|mount|init|setup)\w*(?:Router|Routes)|\w+Router)\b"
    r"|(?:export\s+)?(?:const|let|var)\s+((?:create|make|build|register|mount|init|setup)\w*(?:Router|Routes)|\w+Router)\s*[:=]")
IMPORT_REL = prefiltered(r"""(?:from\s*|require\s*\(\s*|import\s*\(\s*)['"](\.[^'"]+)['"]""")
ROUTE_MARK = prefiltered(
    r"\.(?:get|post|put|patch|delete|all|options|head)\s*\(|\.route\s*\(|\brouter\b|FastifyInstance"
    r"|@(?:Get|Post|Put|Patch|Delete|Controller)\(", re.I)
# Project-specific auth helpers the in-file GUARD list misses — a getter that returns an auth state
# (e.g. Next's `getRequestSessionAuth()` → fail-closed) or a named auth-failure response. Required
# to clear the packages/web proxy handlers that ARE authenticated. Conservative: name must read as an
# auth/token/session getter or an explicit auth-failure helper, so a benign util isn't mistaken for one.
CUSTOM_GUARD = prefiltered(
    r"\bget(?:Request)?\w*(?:Auth|Token|Session)\w*\s*\(|\brequire\w*(?:Auth|Token|Session)\w*\s*\("
    r"|\bensure\w*(?:Auth|Session)\w*\s*\(|\bassert\w*(?:Auth|Session)\w*\s*\("
    r"|[A-Za-z]\w*Auth(?:Failure|Required)Response\b", re.I)
_IMPORT_EXTS = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")
NEXT_ROUTE = prefiltered(r"(?:^|/)route\.[cm]?[jt]sx?$|(?:^|/)api/.*\.[cm]?[jt]sx?$", re.I)

# --- Path-scoped STANDALONE guard mount (the other dominant Express pattern, real-repo FP: two
# field-report backends flagged 116 + 36 guarded routes as missing-auth). Auth is applied to a PREFIX on
# its OWN statement, and routers are mounted on that prefix in LATER statements:
#     app.use('/api', requireAuth);          // guard mount — no router factory
#     app.use('/api', conversationRoutes);   // router INSTANCE — no auth arg
# Express runs middleware in SOURCE ORDER, so a router instance mounted AFTER a covering guard mount is
# protected (and one mounted BEFORE it — e.g. public /api/auth/login — is not). The factory logic above
# misses this because neither call carries BOTH a path+auth and a factory-call.
_PATH_ARG = prefiltered(r"^\s*['\"](/[^'\"]*)['\"]\s*,(.*)$", re.S)      # `'/prefix', <rest>`
_BARE_IDENT = prefiltered(r"^\s*([A-Za-z_]\w*)\s*$")                     # a lone identifier arg
_ROUTER_IDENT = prefiltered(r"(?:Routes?|Router)$")                     # names a router instance
_NAMED_IMPORTS = prefiltered(r"""import\s+(?:(\w+)\s*,?\s*)?(?:\{([^}]*)\})?\s*from\s*['"](\.[^'"]+)['"]""")
_REQUIRE_IMPORTS = prefiltered(r"""(?:const|let|var)\s+(?:(\w+)|\{([^}]*)\})\s*=\s*require\s*\(\s*['"](\.[^'"]+)['"]""")


def _import_name_map(importer_rel: str, text: str, rel_set: set) -> dict:
    """Map each imported name → its resolved target file, for a mounting file's RELATIVE imports —
    so a router instance (`app.use('/api', conversationRoutes)`) resolves to routes/conversationRoutes.*"""
    out: dict = {}
    for dflt, named, spec in _NAMED_IMPORTS.findall(text):
        tgt = _resolve_import(importer_rel, spec, rel_set)
        if not tgt:
            continue
        if dflt:
            out.setdefault(dflt, tgt)
        for nm in named.split(","):
            nm = nm.strip().split(" as ")[-1].strip()
            if nm:
                out.setdefault(nm, tgt)
    for dflt, named, spec in _REQUIRE_IMPORTS.findall(text):
        tgt = _resolve_import(importer_rel, spec, rel_set)
        if not tgt:
            continue
        if dflt:
            out.setdefault(dflt, tgt)
        for nm in named.split(","):
            nm = nm.strip()
            if nm:
                out.setdefault(nm, tgt)
    return out


def _under_prefix(prefix: str, guard_prefix: str) -> bool:
    """True if a mount at `prefix` is covered by a guard applied to `guard_prefix`."""
    if guard_prefix == "/":
        return True
    gp = guard_prefix.rstrip("/")
    return prefix == gp or prefix.startswith(gp + "/")


def _call_args(text: str, paren_idx: int) -> str:
    """Return the substring inside the balanced parens of a call whose '(' is at paren_idx."""
    depth, out, i, n = 0, [], paren_idx, len(text)
    while i < n and len(out) < 4000:
        ch = text[i]
        if ch == "(":
            depth += 1
            if depth == 1:
                i += 1
                continue
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return "".join(out)
        if depth >= 1:
            out.append(ch)
        i += 1
    return "".join(out)


def _resolve_import(importer_rel: str, spec: str, rel_set: set) -> "str | None":
    base = posixpath.normpath(posixpath.join(posixpath.dirname(importer_rel), spec))
    cands = [base]
    # TS ESM convention: the import writes a `.js` extension but the file on disk is `.ts`/`.tsx`
    # (`import './sub/feature.js'` → `routes/sub/feature.ts`). Without this the import graph
    # dead-ends at the first hop and mount-auth coverage never reaches the sub-routers.
    m = re.match(r"(.*)\.(?:js|jsx|mjs|cjs)$", base)
    if m:
        cands += [m.group(1) + e for e in (".ts", ".tsx", ".mts", ".cts")] + [m.group(1)]
    for c in cands:
        if c in rel_set:
            return c
    for ext in _IMPORT_EXTS:
        if base + ext in rel_set:
            return base + ext
    for idx in ("/index.ts", "/index.tsx", "/index.js", "/index.jsx", "/index.mjs"):
        if base + idx in rel_set:
            return base + idx
    return None


def _mount_auth_coverage(ctx: RepoContext) -> dict:
    """Find Express router-mount auth and return the set of route files it covers.

    Returns {covered:set[rel], detected:bool, authed_factories:[...], rel_map, rel_set}.
    """
    rel_map = {ctx.rel(p): p for p in ctx.code_files}
    rel_set = set(rel_map)

    def txt(rel: str) -> str:
        p = rel_map.get(rel)
        return ctx.text(p) if p else ""

    authed_factories: set = set()
    unauthed_factories: set = set()
    guard_mounts: dict = {}          # rel -> [(offset, prefix)] for `app.use('/api', requireAuth)`
    instance_mounts: list = []       # (rel, offset, prefix, ident) for `app.use('/api', xRouter)`
    for rel, p in rel_map.items():
        # Test harnesses wire `app.use(createXRouter())` WITHOUT auth to exercise a router in
        # isolation — that is test scaffolding, not the production mount, and counting it wrongly
        # marked real sub-routers (memory/marketplace-content) as unauthed. Skip test files.
        if is_test_file(rel):
            continue
        text = ctx.text(p)
        if ".use(" not in text:
            continue
        for m in USE_CALL.finditer(text):
            args = _call_args(text, m.end() - 1)
            # Path-scoped guard mount + router-instance mount (separate statements, source-ordered).
            pm = _PATH_ARG.match(args)
            if pm and APP_RECEIVER.search(m.group(1)):
                prefix, rest = pm.group(1), pm.group(2)
                if MOUNT_AUTH.search(rest) and not FACTORY_CALL.search(rest):
                    guard_mounts.setdefault(rel, []).append((m.start(), prefix))
                else:
                    bm = _BARE_IDENT.match(rest)
                    if bm and _ROUTER_IDENT.search(bm.group(1)):
                        instance_mounts.append((rel, m.start(), prefix, bm.group(1)))
            facs = set(FACTORY_CALL.findall(args))
            if not facs:
                continue
            if MOUNT_AUTH.search(args):
                authed_factories.update(facs)
            elif APP_RECEIVER.search(m.group(1)):
                unauthed_factories.update(facs)
            # else: inner `router.use(...)` with no auth → inherits the parent mount's auth; ignore
    unauthed_factories -= authed_factories          # an authed mount anywhere wins

    # Resolve router-INSTANCE mounts protected by a preceding path-scoped guard mount in the SAME file
    # (Express applies middleware in source order). Each becomes an authed route FILE, joined into the
    # BFS below so its sub-routers are covered too.
    prefix_authed_files: set = set()
    for rel, off, prefix, ident in instance_mounts:
        gms = guard_mounts.get(rel, [])
        if any(g_off < off and _under_prefix(prefix, gp) for g_off, gp in gms):
            tgt = _import_name_map(rel, ctx.text(rel_map[rel]), rel_set).get(ident)
            if tgt and not is_test_file(tgt):
                prefix_authed_files.add(tgt)

    factory_file: dict = {}                          # factory name -> defining file
    for rel, p in rel_map.items():
        if is_test_file(rel):
            continue
        text = ctx.text(p)
        if "Router" not in text and "Routes" not in text:
            continue
        for a, b in FACTORY_DEF.findall(text):
            nm = a or b
            if nm and nm not in factory_file:
                factory_file[nm] = rel

    authed_files = {factory_file[n] for n in authed_factories if n in factory_file} | prefix_authed_files
    unauthed_files = {factory_file[n] for n in unauthed_factories if n in factory_file} - authed_files

    # BFS the local-import graph from each authed factory file; mark every route-bearing file
    # composed under it as covered, but never traverse INTO a separately-unauthed mount's file.
    covered: set = set()
    visited: set = set(authed_files)
    frontier: list = list(authed_files)
    # Cap bounds the walk to the repo's own files (the import graph is finite); a big assembler file
    # can have 100+ relative imports, so the per-file cap must be generous or sub-routers past it
    # (e.g. routes/feature/sub.ts) are silently dropped.
    while frontier and len(visited) <= 6000:
        cur = frontier.pop()
        t = txt(cur)
        if not t:
            continue
        if cur in authed_files or ROUTE_MARK.search(t):
            covered.add(cur)
        for spec in IMPORT_REL.findall(t)[:400]:
            tgt = _resolve_import(cur, spec, rel_set)
            if (tgt and tgt not in visited and tgt not in unauthed_files
                    and not is_test_file(tgt) and not is_client_file(tgt)):
                visited.add(tgt)
                frontier.append(tgt)

    return {"covered": covered, "detected": bool(authed_files),
            "authed_factories": sorted(authed_factories)[:40],
            "rel_map": rel_map, "rel_set": rel_set}


def _parse_next_middleware(ctx: RepoContext) -> dict:
    # Next 15.5+/16 renamed `middleware.ts` → `proxy.ts` (both filenames are valid; the
    # framework recognizes either). Missing this made the tool report "no global auth" on
    # Next 16 apps and flag every handler — the single biggest false-positive cluster.
    for cand in ("middleware.ts", "middleware.js", "src/middleware.ts", "src/middleware.js",
                 "proxy.ts", "proxy.js", "src/proxy.ts", "src/proxy.js"):
        txt = ctx.manifest(cand)
        if not txt:
            continue
        matchers = re.findall(r"matcher\s*:\s*(?:\[([^\]]*)\]|(['\"][^'\"]+['\"]))", txt)
        if matchers:
            raw_matcher = matchers[0][0] or matchers[0][1]
            patterns = re.findall(r"['\"]([^'\"]+)['\"]", raw_matcher)
        else:
            patterns = []
        roles = [m for grp in ROLE.findall(txt) for m in grp if m]
        return {"present": True, "file": cand, "matchers": patterns,
                "is_auth": bool(MW_AUTH.search(txt)), "role_checks": roles}
    return {"present": False, "matchers": [], "is_auth": False}


def _matcher_covers(path: str, matchers: list) -> bool:
    norm_path = path or "/"
    stripped_path = norm_path.lstrip("/")
    for m in matchers:
        neg = re.search(r"\(\?!([^)]+)\)", m)
        if neg:
            excluded = [alt.strip("^$/") for alt in neg.group(1).split("|") if alt.strip()]
            if any(alt and (stripped_path == alt or stripped_path.startswith(alt + "/"))
                   for alt in excluded if re.fullmatch(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*", alt)):
                continue
            if ".*" in m or ".+" in m:
                return True
        base = m.split(":")[0].split("(")[0].rstrip("/*")
        if base and (norm_path == base or norm_path.startswith(base + "/")):
            return True
        if m == "/:path*" or m == "/(.*)" or (m.startswith("/(") and not neg):
            return True
    return False


def _collect_roles(text: str, roles: set) -> None:
    for grp in ROLE.findall(text or ""):
        for m in grp:
            if not m:
                continue
            for part in m.split(","):
                v = part.strip().strip("'\" ")
                if v and len(v) < 40:
                    roles.add(v)


class AuthzExtractor(Extractor):
    name = "authz"
    category = "authz"

    def extract(self, ctx: RepoContext, facts: dict) -> dict:
        endpoints = (facts.get("routes") or {}).get("endpoints", [])
        inventory = (facts.get("stack") or getattr(ctx, "stack", {})).get("service_inventory", [])
        if inventory and not getattr(ctx, "service_scoped", False):
            results = []
            whole = getattr(ctx, "whole_tree", lambda: ctx)()

            def by_service(rows, rel_of) -> dict:
                grouped: dict = {}
                for row in rows:
                    grouped.setdefault(service_for(inventory, rel_of(row)).get("id"), []).append(row)
                return grouped

            selected = by_service(ctx.code_files, ctx.rel)
            files = by_service(whole.code_files, ctx.rel) if whole is not ctx else selected
            routed = by_service(endpoints, lambda row: ctx.rel(Path(row["code_path"])) if row.get("code_path") else "")
            for service in inventory:
                own_endpoints = routed.get(service["id"], [])
                own_files = selected.get(service["id"], [])
                # A guard can be anywhere in the service, so a narrowed run still reads all of it.
                scoped = _ServiceContext(whole, service, files.get(service["id"], []) if own_endpoints else own_files,
                                         own_files)
                result = self.extract(scoped, {"routes": {"endpoints": own_endpoints}, "stack": service})
                for row in result["endpoint_guards"]:
                    row["service_id"] = service["id"]
                results.append((service, result))
            first = results[0][1]
            combined = dict(first)
            for key in ("mount_authed_factories", "roles_detected",
                        "write_endpoints_without_visible_guard", "unverified_signature_routes"):
                seen_vals: list = []
                seen_keys: set = set()
                for _service, result in results:
                    for item in result[key]:
                        item_key = repr(item) if isinstance(item, dict) else item
                        if item_key not in seen_keys:
                            seen_keys.add(item_key)
                            seen_vals.append(item)
                            if len(seen_vals) >= 200:
                                break
                    if len(seen_vals) >= 200:
                        break
                combined[key] = seen_vals
            for key in ("endpoint_guards", "unsafe_auth_decoders"):
                combined[key] = [row for _service, result in results for row in result[key]]
            for key in ("global_auth_middleware", "mount_auth_detected"):
                combined[key] = any(result[key] for _service, result in results)
            combined["mount_covered_files"] = sum(result["mount_covered_files"] for _service, result in results)
            combined["guard_summary"] = {key: sum(result["guard_summary"][key] for _service, result in results)
                                         for key in first["guard_summary"]}
            combined["endpoint_guards_truncated"] = sum(result["endpoint_guards_truncated"] for _service, result in results) + max(0, len(combined["endpoint_guards"]) - _MAX_ENDPOINT_GUARDS)
            combined["endpoint_guards"] = combined["endpoint_guards"][:_MAX_ENDPOINT_GUARDS]
            combined["service_controls"] = [{"service_id": service["id"], "global_auth_middleware": result["global_auth_middleware"],
                                              "next_middleware": result["next_middleware"]} for service, result in results]
            combined["note"] = "Authorization hints are scoped to the nearest service manifest. Hook inheritance across files or ambiguous framework instances remains unverified."
            return combined
        selected_files = getattr(ctx, "selected_files", ctx.code_files)
        if endpoints and not getattr(ctx, "service_scoped", False):
            ctx = getattr(ctx, "whole_tree", lambda: ctx)()
        mw = _parse_next_middleware(ctx)
        mw_auth = mw.get("is_auth", False)

        # Router-mount auth coverage (Express `app.use('/x', authMiddleware, createXRouter())`).
        mount = _mount_auth_coverage(ctx)
        mount_covered, mount_detected = mount["covered"], mount["detected"]
        rel_map, rel_set = mount["rel_map"], mount["rel_set"]

        # A THIN Next.js route handler (route.ts / api/*) can delegate its auth one hop to a relative
        # module (e.g. `route.ts` → `./proxy.ts` where getRequestSessionAuth lives). Follow that one
        # hop — bounded to short handler files so the FN risk (marking a real gap as guarded) stays low.
        def _imported_guard(rel: str, text: str) -> bool:
            if not rel or not NEXT_ROUTE.search(rel) or len(text.splitlines()) > 80:
                return False
            for spec in IMPORT_REL.findall(text)[:20]:
                tgt = _resolve_import(rel, spec, rel_set)
                if tgt:
                    t2 = ctx.text(rel_map[tgt]) if tgt in rel_map else ""
                    if t2 and (GUARD.search(t2) or CUSTOM_GUARD.search(t2)):
                        return True
            return False

        # App-specific guard wrappers (withDealAuth/withSuperAdmin/requireUserRecord) → a handler that
        # CALLS one is guarded. This is the single biggest missing-auth FP source on real Next/HOF apps.
        guard_aliases = _collect_guard_aliases(ctx)
        # a CALL to the wrapper — `withDealAuth(` OR `withDealAuth<{dealId}>(` (a TS generic sits between
        # the name and the paren), but NOT a bare `import { withDealAuth }` (name followed by , or }).
        alias_call = (re.compile(r"\b(?:" + "|".join(re.escape(n) for n in sorted(guard_aliases)) + r")\s*[(<]")
                      if guard_aliases else None)
        # A Fastify GLOBAL onRequest/preHandler auth hook guards every route registered after it.
        fastify_global_auth = any(FASTIFY_HOOK_AUTH.search(t) for _p, _r, t in ctx.iter_code())

        # global auth = an Express path-less auth middleware OR a Next auth middleware/proxy OR a
        # detected router-mount-auth pattern (routes are protected centrally, at the mount).
        global_auth = (mw_auth or mount_detected or fastify_global_auth
                       or any(GLOBAL_AUTH.search(t) for _p, _r, t in ctx.iter_code()))
        roles: set = set(mw.get("role_checks", []))
        # Spring Security (#241): built once per repository on the UNSCOPED reader, because a shared
        # security module's chain applies to the services that depend on it.
        spring = None
        if any(Path(str(e.get("code_path", ""))).suffix.lower() in JVM_SUFFIXES for e in endpoints):
            root_ctx = getattr(ctx, "context", ctx)
            spring = getattr(root_ctx, "_spring_security", None)
            if spring is None:
                spring = SpringSecurity(root_ctx)
                try:
                    root_ctx._spring_security = spring
                except AttributeError:
                    pass
        # Service files the read budget left out. A guard may be in one of them, so "no guard" is
        # undecided for this service, not a finding about its code.
        skipped = set(getattr(ctx, "byte_budget_exceeded", None) or [])
        own_unread = skipped & {ctx.rel(path) for path in ctx.code_files} if skipped else set()
        protected = no_guard = unknown = 0
        no_guard_writes, egs = [], []
        fastapi_by_file = {}
        connexion_by_file = {}

        for e in endpoints:
            cp = e.get("code_path", "")
            # A spec-first app has its OpenAPI document promoted to the route list, so `cp` is the
            # SPEC, not a handler. Looking for `requireAuth`/`@login_required` inside YAML always
            # fails, which reported every route as unguarded. Resolve the operation to the code that
            # implements it; failing that, use the contract's own `security:`; failing both, leave
            # the route UNANALYSED — a file we never read cannot be said to lack a guard.
            spec_security, operation_fn = None, ""
            connexion = e.get('source') == 'connexion-registration'
            if connexion:
                cp, _declared_security, operation_fn = _spec_handler(ctx, Path(e['spec_path']),
                    dict(e, path=e.get('contract_path', '')))
            elif cp and _is_spec_derived(str(cp).replace("\\", "/")):
                resolved, spec_security, operation_fn = _spec_handler(ctx, Path(cp), e)
                if resolved:
                    cp = resolved
            raw_text = ctx.text(Path(cp)) if cp else ""
            text = (without_comments(raw_text, Path(cp).suffix.lower())
                    if raw_text and not getattr(ctx, "service_scoped", False)
                    else raw_text)
            # Narrow to the named operation when the spec identified one: nine operations can share
            # a file and disagree about auth, and crediting the file would clear the unguarded ones.
            scoped = operation_body(text, operation_fn, Path(cp).suffix.lower()) if operation_fn and not connexion else ""
            if connexion:
                from .connexion_routes import operation_bodies
                if cp not in connexion_by_file:
                    connexion_by_file[cp] = operation_bodies(text) if Path(cp).suffix == '.py' else {}
                text = scoped = connexion_by_file[cp].get(operation_fn, '')
            guard_text = _without_hooks(scoped or text)
            _collect_roles(text, roles)
            relcp = ctx.rel(Path(cp)) if cp else ""
            fastapi = None
            technology = str(e.get('technology', '')).lower()
            if Path(cp).suffix.lower() == '.py' and (not technology or 'fastapi' in technology):
                if relcp not in fastapi_by_file:
                    fastapi_by_file[relcp] = fastapi_guards(text)
                analysis = fastapi_by_file[relcp]
                if analysis is not None:
                    fastapi = analysis['routes'].get((e.get('method'), e.get('path')), analysis['unknown'])
            # a matcher only counts as a guard when the middleware actually does auth — a
            # non-auth middleware.ts (i18n/headers) must NOT mark routes protected. Mount coverage,
            # the project's custom auth helper, and a one-hop delegated guard also count.
            local_guard = bool(guard_text and (GUARD.search(guard_text) or CUSTOM_GUARD.search(guard_text)
                                      or PREHANDLER_AUTH.search(guard_text) or SECRET_BEARER_GUARD.search(guard_text)
                                      or (INLINE_AUTHN.search(guard_text) and AUTHN_REJECT.search(guard_text))))
            guarded = (local_guard
                       or (alias_call is not None and bool(guard_text) and bool(alias_call.search(guard_text)))
                       or _fastify_covers(text, e, (facts.get("stack") or {}).get("frameworks", []))
                       or (relcp and relcp in mount_covered)
                       or (mw_auth and _matcher_covers(e.get("path", ""), mw.get("matchers", [])))
                       or _imported_guard(relcp, text)
                       # Express per-route middleware, scoped to THIS registration.
                       or route_middleware_guarded(text, e.get("method", ""), e.get("path", "")))
            spring_row = spring.route(relcp, e.get("method", ""), e.get("path", "")) if spring and relcp else None
            if spring_row and spring_row["guarded"]:
                guarded = True
            if fastapi is not None:
                # Dependency names/imports or an enforcing sibling never guard
                # this endpoint. Unsupported composition remains explicitly unverified.
                guarded = fastapi['guarded']
            if connexion:
                guarded = local_guard  # registration files/Next mounts/security declarations cannot guard this operation
            trpc = e.get('source') == 'trpc-registration'
            if trpc:
                guarded = e.get('trpc_guarded') is True  # exact procedure chain, never names or sibling/file guards
            # The contract's declaration stands in when no implementing file was located: an
            # operation carrying `security:` is guarded by the only evidence that exists. It is
            # never used to REFUTE code analysis — if we read a handler, that reading wins.
            analyzed = bool(text)
            if spec_security is not None and not analyzed:
                guarded, analyzed = bool(spec_security), True
            egs.append({"method": e.get("method"), "path": e.get("path"), "code_path": relcp,
                        "guarded": bool(guarded), "analyzed": analyzed,
                        "unverified_controls": ([fastapi['reason']] if fastapi and fastapi['reason'] else [])
                            + (["Connexion operation handler is unresolved; registration is not authorization evidence"]
                               if connexion and not text else [])
                            + (["tRPC middleware/context identity and runtime composition require verification"] if trpc else [])
                            + (["Fastify hook presence does not establish this route's instance/registration scope"]
                               if fastify_global_auth and not guarded else []),
                        "public_hint": bool(PUBLIC_HINT.search(e.get("path", "")))})
            if e.get("central_auth_note") and not guarded:
                # #250: a Mule listener is usually protected by API Manager policies that live outside
                # the repository, so a missing in-code guard is an unverified lead, never HIGH.
                egs[-1].update(central_auth_unresolved=True, central_auth_note=e["central_auth_note"])
            if skipped and analyzed and not guarded and not (spring_row or {}).get("public_rule"):
                unread = own_unread or (spring.unread(relcp, skipped) if spring and relcp else set())
                if unread:
                    egs[-1].update(central_auth_unresolved=True, central_auth_note=(
                        f"{len(unread)} file(s) that may hold the guard were not read because the read budget was "
                        "exhausted; see the coverage warning"))
            if spring_row:
                row = egs[-1]
                row["unverified_controls"] += [] if guarded else spring_row["unverified"]
                if spring_row["evidence"]:
                    row["guard_evidence"] = spring_row["evidence"][:3]
                if spring_row.get("public_rule") and not guarded:
                    row["public_rule"] = spring_row["public_rule"]
                if spring_row.get("central_unresolved") and not guarded:
                    row["central_auth_unresolved"] = True
                    if spring_row.get("central_note"):
                        row["central_auth_note"] = spring_row["central_note"]
            if guarded:
                protected += 1
            elif not analyzed:
                unknown += 1
            else:
                no_guard += 1
                if e.get("method") in WRITE_VERBS and not PUBLIC_HINT.search(e.get("path", "")):
                    no_guard_writes.append(f"{e['method']} {e['path']}  ({relcp or '?'})")

        # F5: executable auth context and decoder call in the same lexical scope.
        unsafe_decoders = []
        for _p in selected_files:
            unsafe_decoders.extend(_unsafe_decoder_sites(ctx.text(_p), ctx.rel(_p), _p.suffix))

        # Only the guard containing the decoder supplies an at-risk route hint.
        # Sibling guards do not inherit the signal; actual token trust still needs
        # dataflow review or a bound dynamic observation.
        unverified_routes: list = []
        unsafe_files = {ud["file"] for ud in unsafe_decoders}
        if unsafe_files:
            unsafe_guards = {row["guard"] for row in unsafe_decoders
                             if re.fullmatch(r"require\w+|ensure\w+|\w*[Aa]uth\w*|verify\w+", row["guard"])
                             and len(row["guard"]) >= 5}
            if unsafe_guards:
                call = re.compile(r"\b(?:" + "|".join(re.escape(g) for g in sorted(unsafe_guards)) + r")\s*\(")
                for e in endpoints:
                    if e.get('source') == 'connexion-registration':
                        continue  # registration-file decoder names are not operation evidence
                    cp = e.get("code_path", "")
                    t = ctx.text(Path(cp)) if cp else ""
                    if t and call.search(t):
                        unverified_routes.append(f"{e.get('method')} {e.get('path')}")
            unverified_routes = sorted(set(unverified_routes))[:60]

        if global_auth:
            if mount_detected:
                where = f"router-mount auth (`app.use('/prefix', <auth>, createXRouter())`) on {len(mount_covered)} route file(s)"
            elif mw_auth:
                where = f"`{mw['file']}` (matcher {mw.get('matchers') or '—'})"
            else:
                where = "`app.use(<auth>)`"
            note = (f"A GLOBAL/mount auth pattern ({where}) was detected — most routes are protected centrally, "
                    "not in each handler file. Endpoints under an authed mount are reported as guarded. "
                    "Any list below is write endpoints with NO guard via the handler file, an authed mount, the "
                    "Next matcher, or a one-hop delegated guard; verify each is either covered or an intentional "
                    "public exemption (e.g. a signed-token download) — don't assume they're vulnerable.")
        else:
            note = ("No global/mount auth middleware detected. Write endpoints with no visible guard are "
                    "high-signal missing-authz leads — verify each.")

        return {
            "global_auth_middleware": global_auth,
            "mount_auth_detected": mount_detected,
            "mount_authed_factories": mount["authed_factories"],
            "mount_covered_files": len(mount_covered),
            "next_middleware": mw,
            "roles_detected": sorted(r for r in roles if r),
            "guard_summary": {"with_visible_guard": protected,
                              "no_visible_guard": no_guard, "unknown": unknown},
            "endpoint_guards": egs[:_MAX_ENDPOINT_GUARDS],
            "endpoint_guards_truncated": max(0, len(egs) - _MAX_ENDPOINT_GUARDS),
            "write_endpoints_without_visible_guard": sorted(set(no_guard_writes))[:60],
            "unsafe_auth_decoders": unsafe_decoders[:30],
            "unverified_signature_routes": unverified_routes,
            "note": note,
        }
