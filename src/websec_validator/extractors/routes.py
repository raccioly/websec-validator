"""Route / endpoint extractor — the spine of the attack surface.

Primary engine: **OWASP Noir** (owasp-noir/noir) — 50+ frameworks, real parsing
(Next.js App Router, Express, NestJS, Flask, FastAPI, Django, Rails, Go...),
emits method + path + typed params + code path. We shell out to it and parse its
JSON. If Noir isn't installed we fall back to a framework-aware regex pass so the
tool still produces something — but Noir is strongly preferred and the briefing
says so when it's missing.

We then DERIVE the high-value targeting signals that make probes precise:
  - write endpoints           → BOLA-write / mass-assignment targets
  - path-param endpoints      → IDOR / BOLA enumeration targets
  - url/domain-ish params     → SSRF candidates
  - redirect-ish params       → open-redirect candidates
  - file-upload params        → upload / path-traversal candidates
  - auth endpoints            → login surface
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from .base import CODE_EXT, SKIP_DIRS, Extractor, RepoContext, is_script_file, is_test_file, path_in_skip_dir, role_path
from .prefilter import prefiltered
from .profiles import service_for
from .django_urls import analyze as analyze_django_urls
from .connexion_routes import analyze as analyze_connexion
from .syntax import without_comments
from .trpc_routes import analyze as analyze_trpc


def _route_key(ctx, row: dict) -> tuple:
    service = service_for(getattr(ctx, "stack", {}).get("service_inventory", []),
                          _route_source(ctx, row.get("code_path", "")))
    return (service.get("id", "."), row["method"], row["path"])


def _route_source(ctx, value: str) -> str:
    if not value:
        return ""
    path = Path(value)
    relative = ctx.rel(path)
    if Path(relative).is_absolute():
        # macOS /var and /private/var can spell the same authorized root. This is
        # path normalization only; the shared reader still enforces containment.
        try:
            relative = path.relative_to(ctx.root.resolve()).as_posix()
        except ValueError:
            pass
    return relative.replace("\\", "/")

# Noir is a subprocess that scans the raw tree — it does NOT know the walker's SKIP_DIRS,
# so without this it grinds through (and emits routes from) build output (.next, cdk.out,
# dist), dependencies (node_modules, vendor), and NESTED WORKTREES (.claude/worktrees — a
# full copy of the repo → doubled routes). Pass the skip dirs as exclude globs (perf) AND
# post-filter Noir's output by code_path (the correctness guarantee).
_NOIR_SKIP_GLOBS = ",".join(f"**/{d}/**" for d in sorted(SKIP_DIRS))


def _in_skip_dir(code_path: str, root=None) -> bool:
    # Delegates to the shared, root-relative helper. Noir emits ABSOLUTE code_paths, so we MUST
    # pass the scan root — otherwise a repo under a skip-named ancestor (e.g. .claude/worktrees,
    # vendor/, target/) has EVERY route dropped (bug-005 recurrence; proven on a `target/` path).
    return path_in_skip_dir(code_path, root)

WRITE_VERBS = {"POST", "PUT", "PATCH", "DELETE"}

# Fixture/demo app code — an Express app under examples/ or tests/fixtures/ is a scanner's
# INPUT CORPUS, not the product's attack surface (DocGuard field report: 29 phantom endpoints,
# every one a fixture). base.is_test_file covers tests/fixtures/e2e/etc.; this adds the
# example/sample/demo dir conventions locally (deliberately NOT base._SCRIPT_FILE — that also
# matches scripts//tools//migrations/, where a real internal server CAN legitimately live).
_FIXTURE_DIR = prefiltered(r"(?:^|/)(?:examples?|samples?|demos?|demo[-_][\w.-]+)/", re.I)


def _is_fixture_route(code_path: str, root=None) -> bool:
    p = (code_path or "").replace("\\", "/")
    if root is not None and Path(p).is_absolute():
        try:
            p = Path(p).resolve().relative_to(Path(root).resolve()).as_posix()
        except (ValueError, OSError):
            return False       # outside the root → fail open, keep as product route
    return bool(is_test_file(p) or _FIXTURE_DIR.search(role_path(p)))
EXCLUDE_GLOBS = "*.test.ts,*.test.tsx,*.spec.ts,*.test.js,*.spec.js,*_test.go,*_test.py,test_*.py,*.stories.tsx"

# param-name heuristics → attack class
SSRF_NAMES = prefiltered(r"^(url|uri|link|domain|host|endpoint|webhook|feed|rss|image|img|src|proxy|fetch|target|origin|site|address)s?$", re.I)
REDIRECT_NAMES = prefiltered(r"^(redirect|redirect_?uri|next|return|return_?url|callback|continue|dest|destination|goto)s?$", re.I)
TRAVERSAL_NAMES = prefiltered(r"^(file|filename|filepath|path|dir|folder|template|name|key|attachment|download|doc)s?$", re.I)

TEMPLATED = ("BASE_URL", "localhost", "127.0.0.1", "${", "{{")
ASSET_GLOB = prefiltered(r"\*\.\w+")

# A route whose source file is a vendored/third-party API SPEC (OpenAPI/Swagger/GraphQL
# schema), not an app handler. Noir parses these and emits their paths as if the app
# served them — which on a repo that vendors e.g. a 16k-line swagger turns ~15 real
# findings into hundreds of phantom ones. We split these out as informational.
SPEC_PATH = prefiltered(
    r"\.(?:ya?ml|graphql|gql|raml)$"                                  # spec file formats
    r"|(?:^|/)(?:node_modules|vendor|vendored|third[_-]?party|examples?|schemas?"
    r"|(?:docs?|documentation)[\w-]*)/"                               # vendor/docs/schema dirs
    r"|swagger|openapi|postman", re.I)         # postman_collection.json = an API spec, not a handler


def _is_spec_derived(code_path: str) -> bool:
    return bool(code_path) and bool(SPEC_PATH.search(code_path))


# A truly VENDORED spec lives under deps/build output; an app's OWN OpenAPI spec (a connexion / spec-first
# app like VAmPI, whose openapi3.yml IS the route list) sits in the source tree and IS implemented.
_VENDOR_DIR = prefiltered(
    r"(?:^|/)(?:node_modules|vendor|vendored|third[_-]?party|\.venv|venv|site-packages|dist|build|\.next|out)/", re.I)


# --- Frontend API-CLIENT vs server HANDLER (real-repo FP in a combined frontend+backend monorepo,
# where Noir parsed the React app's axios API-client files (`src/api/*.ts`) and a Netlify
# `public/_redirects` as if they were SERVER endpoints, then every one flagged missing-auth. A
# frontend client CALLS the backend; it does not SERVE, so it has no auth guard and is not an endpoint.
# Server ROUTE DEFINITIONS — unambiguous receivers only. Deliberately NOT `api.`/`route.`/`server.`:
# `const api = axios.create(); api.get('/x')` is the idiomatic frontend CLIENT call, so `api.get`
# must NOT read as a server route (that was the bug that let the React api-client files survive).
SERVER_ROUTE_MARK = prefiltered(
    r"\b(?:router|app|fastify|blueprint|bp)\s*\.\s*(?:get|post|put|patch|delete|use|all|options|route)\s*\("
    r"|@(?:Get|Post|Put|Patch|Delete|Controller)\("
    r"|@(?:app|router|bp|blueprint)\.(?:route|get|post|put|patch|delete)\b"
    r"|Deno\.serve|addEventListener\(\s*['\"]fetch|FastifyInstance"
    r"|export\s+(?:async\s+)?(?:function\s+)?(?:const\s+)?(?:GET|POST|PUT|PATCH|DELETE)\b"
    # serverless HANDLER conventions — a real server endpoint that may itself call fetch/axios, so it
    # must NOT be mistaken for a frontend client: Cloudflare Pages (onRequest*), Lambda/Netlify
    # (exports.handler / export const handler), Python Lambda (def handler / lambda_handler).
    r"|export\s+(?:async\s+)?(?:function\s+|const\s+)?onRequest\w*"
    r"|\bexports\.handler\b|export\s+(?:async\s+)?(?:function\s+|const\s+)?handler\b"
    r"|def\s+(?:handler|lambda_handler)\s*\(", re.I)
# A server FRAMEWORK import/construction — its presence means the file IS server-side even if it also
# calls an axios-ish instance (a route handler that forwards to another service), so don't drop it.
SERVER_IMPORT = prefiltered(
    r"from\s+['\"](?:express|fastify|koa|@hapi/hapi|@nestjs/[\w-]+)['\"]|require\(\s*['\"](?:express|fastify|koa)['\"]"
    r"|from\s+(?:flask|fastapi|django|aiohttp|starlette)\b|import\s+(?:flask|fastapi)\b"
    r"|\bexpress\s*\(\s*\)|\bRouter\s*\(\s*\)|new\s+Hono\(|FastAPI\s*\(|Flask\s*\(", re.I)
# A frontend API CLIENT — an axios instance (imported or created) called by verb, RTK-Query/react-query,
# or an import of a local `./client` module. `import { api } from './client'; api.get(...)` is the tell.
CLIENT_API_MARK = prefiltered(
    r"\bimport\s+axios|\baxios\.(?:create|get|post|put|patch|delete)\b|from\s+['\"]@tanstack"
    r"|useQuery\s*\(|useMutation\s*\(|createApi\s*\(|fetchBaseQuery|['\"]use client['\"]"
    r"|\b(?:api|apiClient|http|httpClient|client|axiosInstance|instance)\s*\.\s*(?:get|post|put|patch|delete)\s*\("
    r"|from\s+['\"][^'\"]*/client['\"]", re.I)
_NONCODE_ROUTE = prefiltered(r"(?:^|/)_(?:redirects|headers)$|\.(?:toml|txt|md)$|(?:^|/)public/", re.I)


def _looks_nonserver_route(code_path: str, ctx) -> bool:
    """True if a Noir 'route' actually lives in a FRONTEND API client / static hosting config, not a
    server handler — so it must not become an endpoint (nor a missing-auth finding)."""
    if not code_path:
        return False
    from .base import is_client_file
    from pathlib import Path as _P
    try:
        rel = str(_P(code_path).resolve().relative_to(_P(ctx.root).resolve())).replace("\\", "/")
    except Exception:
        rel = code_path.replace("\\", "/")
    if _NONCODE_ROUTE.search(rel):
        return True                                  # _redirects / public/ / *.toml — hosting config
    if is_client_file(rel):
        return True                                  # .tsx/.jsx / components / 'use client'
    p = _P(code_path) if _P(code_path).is_absolute() else ctx.root / code_path
    try:
        text = ctx.text(p) if ctx.exists(p) else ""
    except Exception:
        text = ""
    # a file that makes OUTBOUND client calls, defines NO server route, and imports NO server framework
    # is an API client, not a handler.
    return bool(text and CLIENT_API_MARK.search(text)
                and not SERVER_ROUTE_MARK.search(text) and not SERVER_IMPORT.search(text))


def _clean_path(p: str) -> str:
    p = re.sub(r":(\w+)", r"{\1}", p)    # Express :id  -> {id}
    p = re.sub(r"\*(\w+)", r"{\1}", p)    # splat *key   -> {key}
    return p


def _is_noise(path: str) -> bool:
    if not path or not path.startswith("/"):
        return True
    if any(t in path for t in TEMPLATED):
        return True
    return bool(ASSET_GLOB.search(path))   # static-asset glob route (/*.png)


NOIR_TIMEOUT = 300


def _first_line(text: str) -> str:
    return next((line.strip() for line in (text or "").splitlines() if line.strip()), "")[:200]


def _noir_scan(root: Path, extra_excludes: list | None = None, status: dict | None = None) -> list | None:
    """Run Noir → list of endpoint dicts, or None if Noir is absent or failed.

    `status`, when given, is filled with {"state": "ok" | "absent" | "failed", "reason": str}. An
    absent Noir and a broken one (crash, timeout, unreadable output) both fall back to the regex
    pass, but only the first should tell the operator to install Noir; the second must say WHY the
    installed engine produced nothing. Note the temp file always exists (it is created before Noir
    runs), so an EMPTY file is how a crashed Noir used to read as "noir (0 routes)"."""
    status = status if status is not None else {}
    if not shutil.which("noir"):
        status.update(state="absent", reason="")
        return None
    excl = ",".join([EXCLUDE_GLOBS, _NOIR_SKIP_GLOBS] + (list(extra_excludes) if extra_excludes else []))
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tf:
        out = Path(tf.name)
    try:
        proc = subprocess.run(
            ["noir", "scan", str(root), "-f", "json", "-o", str(out),
             "--exclude-path", excl, "--no-log", "--no-color"],
            capture_output=True, text=True, timeout=NOIR_TIMEOUT, stdin=subprocess.DEVNULL)
        from .base import read_artifact
        raw = read_artifact(out) if out.exists() else ""
        if not raw.strip():
            if proc.returncode != 0:
                detail = _first_line(proc.stderr) or _first_line(proc.stdout) or "no output"
                status.update(state="failed", reason=f"exit {proc.returncode}: {detail}")
                return None
            status.update(state="ok", reason="")
            return []
        try:
            data = json.loads(raw)
        except ValueError:
            status.update(state="failed", reason=f"exit {proc.returncode}: output was not valid JSON")
            return None
        status.update(state="ok", reason="")
        return data.get("endpoints", []) if isinstance(data, dict) else (data or [])
    except subprocess.TimeoutExpired:
        status.update(state="failed", reason=f"timed out after {NOIR_TIMEOUT}s")
        return None
    except Exception as error:
        status.update(state="failed", reason=f"could not run: {error}"[:200])
        return None
    finally:
        try:
            out.unlink()
        except Exception:
            pass


def run_noir(ctx) -> tuple[list | None, dict]:
    """(endpoints, status) of `_noir_scan`. `run_all` starts it in a thread: Noir is a separate
    process, so it can work while the other extractors run."""
    status: dict = {}
    return _noir_scan(ctx.root, getattr(ctx, "excludes", None), status), status


def _normalize_noir(eps: list) -> tuple:
    """→ (app_routes, spec_derived_routes). Routes whose source file is a vendored API
    spec are split out so they don't generate phantom findings (B1)."""
    rows, spec, seen = [], [], set()
    for e in eps:
        if e.get("internal"):
            continue
        path = e.get("url") or e.get("path") or ""
        # Noir keeps Django <int:pk> / <str:name> notation — normalize to {pk}/{name}
        path = re.sub(r"<(?:[\w]+:)?([\w]+)>", r"{\1}", path)
        path = _clean_path(path)
        if _is_noise(path):
            continue
        method = (e.get("method") or "GET").upper()
        cp = (e.get("details", {}) or {}).get("code_paths") or [{}]
        code_path = cp[0].get("path", "")
        if (method, path, code_path) in seen:
            continue
        seen.add((method, path, code_path))
        row = {
            "method": method,
            "path": path,
            "params": [{"name": p.get("name", ""), "where": p.get("param_type", "")}
                       for p in (e.get("params") or [])],
            "technology": (e.get("details", {}) or {}).get("technology", ""),
            "code_path": code_path,
            "source": "noir",
        }
        (spec if _is_spec_derived(code_path) else rows).append(row)
    return rows, spec


# ---- generic router-call heuristic (ALWAYS runs — SUPPLEMENTS Noir + powers the fallback) ----
# Noir collapses hand-rolled routers (itty-router / Hono / Cloudflare Workers / custom dispatch) to
# ~1 endpoint; this fills the gap. Matches `<obj>.<verb>('/path', handler)` for ANY object name, and
# Hono's `<obj>.on('METHOD','/path')`. The leading-'/' on the path is the FP guard — so `arr.get('x')`
# / `el.on('click')` / `cache.get('k')` are NOT mistaken for routes.
ROUTER_CALL = prefiltered(
    r"\b\w+\.(get|post|put|patch|delete|head|options|all)\s*\(\s*['\"`](/[^'\"`]*)['\"`]", re.I)
ROUTER_ON = prefiltered(r"\b\w+\.on\s*\(\s*['\"]([A-Za-z]+)['\"]\s*,\s*['\"`](/[^'\"`]*)['\"`]")
# "handler-ish" signatures — ONLY for the coverage-confidence warning (handlers >> routes ⇒ discovery
# likely incomplete). Express (req,res), Hono/itty (c)=>, Workers fetch entrypoints.
HANDLER_SIG = prefiltered(
    r"\(\s*req\s*,\s*res\b|\(\s*request\s*,\s*(?:res|reply|env|ctx|context)\b|\(\s*c\s*\)\s*=>"
    r"|async\s*\(\s*c\s*\)|\(\s*ctx\s*\)\s*=>|export\s+default\s*\{[^}]*\bfetch\b"
    r"|addEventListener\(\s*['\"]fetch['\"]|Deno\.serve\s*\(", re.I)

# Supabase Edge Functions: a supabase/functions/<name>/index.ts with a Deno.serve (or deno-std serve)
# handler is an HTTP endpoint at /functions/v1/<name>. Noir + the regex frameworks don't model
# Deno.serve, so without this every edge function is INVISIBLE (0 routes → no authz/tenant/probes).
_EDGE_INDEX = prefiltered(r"supabase/functions/([^/]+)/index\.[tj]s$", re.I)
_DENO_METHOD = prefiltered(r"req\.method\s*(?:!==?|===?)\s*['\"]([A-Za-z]+)['\"]")


def _supabase_edge_routes(ctx: RepoContext) -> list:
    rows = []
    for p in ctx.glob("supabase/functions/**/index.ts", 200) + ctx.glob("supabase/functions/**/index.js", 200):
        text = ctx.text(p)
        has_serve = "Deno.serve" in text or ("deno.land/std" in text and re.search(r"\bserve\s*\(", text))
        if not has_serve:
            continue
        m = _EDGE_INDEX.search(ctx.rel(p).replace("\\", "/"))
        if not m or m.group(1).startswith("_"):        # supabase/functions/_shared → helper, not a route
            continue
        methods = {mm.upper() for mm in _DENO_METHOD.findall(text)} - {"OPTIONS", "HEAD"}
        for method in (sorted(methods) or ["POST"]):    # Supabase invokes edge functions via POST
            rows.append({"method": method, "path": f"/functions/v1/{m.group(1)}", "params": [],
                         "technology": "supabase-edge", "code_path": ctx.rel(p), "source": "supabase-edge"})
    return rows


# Raw (non-framework) HTTP servers — a hand-rolled `http.createServer` / `Bun.serve` / Python
# `http.server` handler IS a network surface, but Noir + the framework regexes are framework-first
# and don't model it, so a raw server reads as 0 routes → no authz/probes → false comfort. Recover
# what we can: the server signal + methods (`req.method === 'X'`) + any path literals the dispatcher
# compares against (`req.url === '/x'`, `pathname === '/x'`, `case '/x':`, `.startsWith('/x')`).
# When no path literal is recoverable, emit ONE catch-all `/*` with a coverage note (honest: "a raw
# server lives here, map its routes by hand") rather than staying invisible.
_RAW_SERVER_SIG = prefiltered(
    r"\b(?:https?\.)?createServer\s*\(|"                 # node:http / node:https .createServer(
    r"\bBun\.serve\s*\(|"                                 # Bun.serve({...})
    r"\bBaseHTTPRequestHandler\b|"                        # python http.server
    r"\b(?:HTTPServer|ThreadingHTTPServer)\s*\(", re.I)   # python http.server bind
# `!==` counts too: `if (req.method !== 'GET') return 405` names the one method the handler serves.
_RAW_METHOD_JS = prefiltered(r"\breq(?:uest)?\.method\s*(?:!==?|===?)\s*['\"]([A-Za-z]+)['\"]")
_RAW_METHOD_PY = prefiltered(r"\bdef\s+do_([A-Z]+)\s*\(")   # BaseHTTPRequestHandler do_GET/do_POST/...
_RAW_PATH = prefiltered(
    r"(?:req(?:uest)?\.url|pathname|\.path|url)\s*(?:===?|==|\.startsWith\s*\()\s*['\"](/[^'\"]*)['\"]"
    r"|\bcase\s+['\"](/[^'\"]*)['\"]")
_REQUEST_NAME = prefiltered(r"\b(?:req|request)\b")
_ASSERTION_CALL = prefiltered(r"\b(?:assert(?:\s*\.\s*[A-Za-z]+)?|expect)\s*\(")


def _raw_path_from_request(text: str, start: int) -> bool:
    """Is the path literal at `start` compared against the REQUEST, not some other URL (#225)?

    `new URL(event.src).pathname === '/x'` compares a recorded media URL, and a comparison inside
    `assert(...)`/`expect(...)` is a test oracle, not dispatch. Neither registers a route. Any other
    receiver stays a route lead: a bare `pathname` or `url.pathname` is usually `new URL(req.url)`.
    """
    # The `.path` alternative starts AT the dot; keep it so the receiver test below sees `).`.
    before = text[max(0, start - 400):start + (1 if text[start:start + 1] == "." else 0)].rstrip()
    if before.endswith(")."):
        close = len(before) - 2
        depth, index = 0, close
        while index >= 0:
            if before[index] == ")":
                depth += 1
            elif before[index] == "(":
                depth -= 1
                if depth == 0:
                    break
            index -= 1
        if index > 0 and re.search(r"\bnew\s+URL\s*$", before[:index]):
            if not _REQUEST_NAME.search(before[index:close + 1]):
                return False
    for call in _ASSERTION_CALL.finditer(text, max(0, start - 2000), start):
        opening = text.find("(", call.start())
        depth, index = 0, opening
        while index < len(text):
            if text[index] == "(":
                depth += 1
            elif text[index] == ")":
                depth -= 1
                if depth == 0:
                    break
            index += 1
        if opening < start < index:
            return False
    return True
# Hand-rolled-handler evidence: the raw node/http response API + request dispatch. Guards against
# `http.createServer(expressApp)` — a FRAMEWORK app handed to createServer, whose real routes Noir
# already found; without this we'd stamp a phantom `/*` on top of a mapped Express/Connect app.
_RAW_HANDLER_HINT = prefiltered(
    r"\bres(?:ponse)?\.(?:writeHead|end|write)\s*\(|"
    r"\breq(?:uest)?\.(?:url|method)\b|"
    r"\bBun\.serve\s*\(\s*\{[\s\S]*?\bfetch\b")


def _raw_server_routes(ctx: RepoContext) -> list:
    rows = []
    seen = set()
    for _p, rel, text in ctx.iter_code():
        if not _RAW_SERVER_SIG.search(text):
            continue
        is_py = rel.endswith(".py")
        # JS/TS: demand hand-rolled-handler evidence so `createServer(expressApp)` isn't mistaken
        # for a raw server. Python's do_GET / BaseHTTPRequestHandler signal is already specific.
        if not is_py and not _RAW_HANDLER_HINT.search(text):
            continue
        methods = set(_RAW_METHOD_PY.findall(text)) if is_py else {
            m.upper() for m in _RAW_METHOD_JS.findall(text)}
        methods -= {"OPTIONS", "HEAD"}
        tech = ("python-http" if is_py
                else "bun-serve" if "Bun.serve" in text else "node-http")
        paths = []
        for match in _RAW_PATH.finditer(text):
            if match.group(1) and not _raw_path_from_request(text, match.start()):
                continue
            pth = _clean_path(match.group(1) or match.group(2))
            if pth and not _is_noise(pth) and pth not in paths:
                paths.append(pth)
        # A hand-rolled dispatcher branches on method AND url together, but a regex can't reliably
        # associate which method serves which path. Emitting the method×path CROSS-PRODUCT would
        # inflate the endpoint count (the very "N hallucinated endpoints" symptom we're fixing), so
        # emit ONE route per distinct path with method "ANY" + the detected methods listed. Count
        # stays honest (= #paths); the human maps the matrix by hand.
        methods_detected = sorted(methods)
        for pth in (paths or ["/*"]):                    # no literal → catch-all root surface
            key = (pth, rel)
            if key in seen:
                continue
            seen.add(key)
            rows.append({"method": "ANY", "path": pth, "params": [],
                         "technology": tech, "code_path": rel, "source": "raw-server",
                         "raw_server": True, "methods_detected": methods_detected,
                         "note": ("raw HTTP server (no framework) — route discovery is best-effort; "
                                  "map its dispatch + method matrix by hand"
                                  + (" (no path literals recovered)" if pth == "/*" else ""))})
    return rows


# AWS SAM / serverless — a template.yaml wires HTTP endpoints (Api/HttpApi events + Function URLs) to
# Lambda handlers. Noir doesn't model it AND routes.py used to EXCLUDE *.yaml as a "vendored spec", so
# a whole serverless backend went 0-routes/unprobed — incl. `FunctionUrlConfig: AuthType: NONE` PUBLIC
# endpoints serving sensitive data (real-repo FN: a real repo's dashboard, a real SAM backend's ~28
# handlers + AuthType:NONE LLM endpoints). Stdlib only — a bounded line/regex parse, not a YAML lib.
_SAM_FN = prefiltered(r"Type:\s*AWS::Serverless::Function")
_SAM_HANDLER = prefiltered(r"\bHandler:\s*([^\s#]+)")
_SAM_CODEURI = prefiltered(r"\bCodeUri:\s*([^\s#]+)")
_SAM_GLOBAL_CODEURI = prefiltered(r"Globals:[\s\S]{0,1200}?\bFunction:[\s\S]{0,800}?\bCodeUri:\s*([^\s#]+)")
_SAM_AUTHTYPE = prefiltered(r"FunctionUrlConfig:[\s\S]{0,240}?AuthType:\s*([A-Za-z_]+)")
_SAM_API_EVENT = prefiltered(r"Type:\s*(?:Api|HttpApi)\b([\s\S]{0,300}?)(?=Type:\s*\w|\Z)")
_SAM_PATH = prefiltered(r"\bPath:\s*([^\s#]+)")
_SAM_METHOD = prefiltered(r"\bMethod:\s*([^\s#]+)")
_HANDLER_EXTS = (".py", ".ts", ".js", ".mjs", ".tsx", ".rb", ".go")


def _resolve_sam_handler(ctx: RepoContext, tdir: str, codeuri: str, handler: str, relset: set) -> str:
    """Resolve a SAM Handler (`dir/file.export` or `pkg.module.func`) to a repo file path."""
    if not handler:
        return ""
    h = handler.strip().strip("'\"")
    mod = h.rsplit(".", 1)[0] if "/" in h else "/".join(h.split(".")[:-1] or [h])  # drop the export/func
    import posixpath as _pp
    prefixes = [_pp.join(tdir, codeuri) if codeuri else tdir, tdir, codeuri, ""]
    for pre in prefixes:
        for mod2 in (mod, mod.replace("dist/", "src/"), mod.replace("build/", "src/"), mod.replace("dist/", "")):
            joined = _pp.join(pre, mod2) if pre else mod2
            base = _pp.normpath(joined).removeprefix("./")
            for ext in _HANDLER_EXTS:
                if base + ext in relset:
                    return base + ext
    # fallback: any code file whose rel path ends with the full module + ext (avoids basename collisions)
    for mod2 in (mod, mod.replace("dist/", "src/"), mod.replace("dist/", "")):
        for r in relset:
            if any(r.endswith(mod2 + ext) for ext in _HANDLER_EXTS):
                return r
    return ""


def _sam_routes(ctx: RepoContext) -> list:
    import posixpath as _pp
    rows: list = []
    relset = {ctx.rel(p) for p in ctx.code_files}
    templates = ctx.glob("**/template.yaml", 40) + ctx.glob("**/template.yml", 40) + ctx.glob("**/sam.yaml", 20)
    for tmpl in templates[:40]:
        text = ctx.text(tmpl)
        if "AWS::Serverless::Function" not in text:
            continue
        tdir = _pp.dirname(ctx.rel(tmpl)).replace("\\", "/")
        gm = _SAM_GLOBAL_CODEURI.search(text)
        default_codeuri = gm.group(1).strip().strip("'\"") if gm else ""
        starts = [m.start() for m in _SAM_FN.finditer(text)]
        for i, s in enumerate(starts):
            block = text[s: starts[i + 1] if i + 1 < len(starts) else len(text)][:4000]
            hm = _SAM_HANDLER.search(block)
            handler = hm.group(1) if hm else ""
            cm = _SAM_CODEURI.search(block)
            codeuri = (cm.group(1).strip().strip("'\"") if cm else default_codeuri)
            code_path = _resolve_sam_handler(ctx, tdir, codeuri, handler, relset)
            seen_http = False
            for em in _SAM_API_EVENT.finditer(block):
                seg = em.group(1)
                pm, mm = _SAM_PATH.search(seg), _SAM_METHOD.search(seg)
                if not pm:
                    continue
                method = (mm.group(1).strip().strip("'\"").upper() if mm else "ANY")
                method = "GET" if method in ("ANY", "*") else method
                rows.append({"method": method, "path": pm.group(1).strip().strip("'\""), "params": [],
                             "technology": "aws-sam", "code_path": code_path, "source": "sam"})
                seen_http = True
            am = _SAM_AUTHTYPE.search(block)
            if am and not seen_http:                         # a Function URL (HTTP at /) with an explicit auth type
                rows.append({"method": "GET", "path": "/", "params": [], "technology": "aws-sam-funcurl",
                             "code_path": code_path, "source": "sam", "sam_auth_type": am.group(1)})
    return rows


def _router_calls(ctx: RepoContext) -> list:
    rows = []
    for _p, rel, text in ctx.iter_code():
        for verb, path in ROUTER_CALL.findall(text):
            rows.append({"method": "ANY" if verb.lower() == "all" else verb.upper(), "path": path,
                         "params": [], "technology": "router", "code_path": rel, "source": "router-heuristic"})
        for method, path in ROUTER_ON.findall(text):
            rows.append({"method": method.upper(), "path": path, "params": [],
                         "technology": "router", "code_path": rel, "source": "router-heuristic"})
    return rows


def _handler_signal_count(ctx: RepoContext) -> int:
    return sum(len(HANDLER_SIG.findall(text)) for _p, _rel, text in ctx.iter_code())


# ---- regex fallback (Noir absent — decorator/file frameworks the heuristic doesn't cover) ----

def _fallback(ctx: RepoContext) -> list:
    rows = []
    rows += _fallback_next_app_router(ctx)
    rows += _fallback_regex(ctx)
    rows += _router_calls(ctx)           # generic router calls (Express/itty/Hono/Workers)
    # clean + filter noise + de-dup on (method, path)
    seen, out = set(), []
    for r in rows:
        r["path"] = _clean_path(r["path"])
        if _is_noise(r["path"]):
            continue
        k = _route_key(ctx, r)
        if k not in seen:
            seen.add(k)
            out.append(r)
    return out


_NEXT_SERVER_DIRECTIVE = prefiltered(r"^\s*(['\"])use server\1\s*;?")
_NEXT_CLIENT_DIRECTIVE = prefiltered(r"^\s*(['\"])use client\1\s*;?")
_NEXT_ACTION_EXPORT = prefiltered(
    r"export\s+(?:async\s+function\s+([A-Za-z_$][\w$]*)\s*\(|"
    r"(?:const|let)\s+([A-Za-z_$][\w$]*)\s*=\s*async\s*(?:\(|[A-Za-z_$][\w$]*\s*=>))")
_NEXT_ACTION_SUFFIXES = {".ts", ".tsx", ".js", ".jsx", ".mjs"}


def _next_server_actions(ctx: RepoContext) -> list:
    """Discover Next.js `'use server'` module exported async Server Actions (POST endpoints)."""
    rows = []
    excludes = getattr(ctx, "excludes", None)
    for p, rel, text in ctx.iter_code():
        if p.suffix.lower() not in _NEXT_ACTION_SUFFIXES:
            continue
        if is_test_file(rel) or is_script_file(rel):
            continue
        if excludes and ctx._excluded(rel):
            continue
        if _in_skip_dir(rel, ctx.root):
            continue
        code = without_comments(text, p.suffix.lower())
        if _NEXT_CLIENT_DIRECTIVE.match(code) or not _NEXT_SERVER_DIRECTIVE.match(code):
            continue
        stem = re.sub(r"\.(?:[tj]sx?|mjs)$", "", rel.replace("\\", "/"))
        stem = re.sub(r"^(?:src/)?(?:app|pages)/", "", stem).strip("/")
        seen: set[str] = set()
        for m in _NEXT_ACTION_EXPORT.finditer(code):
            name = m.group(1) or m.group(2)
            if not name or name in seen:
                continue
            seen.add(name)
            action_path = f"/_actions/{stem}/{name}" if stem else f"/_actions/{name}"
            rows.append({"method": "POST", "path": action_path, "params": [],
                         "technology": "js_nextjs", "code_path": rel, "source": "next-server-action"})
    return rows


def _fallback_next_app_router(ctx: RepoContext) -> list:
    rows = []
    # Handler exports in ALL Next App Router styles: `export async function GET`, `export const GET =`,
    # AND `export const { GET, POST } = makeRouteHandler(...)` (destructured factory re-export — Keystatic,
    # Auth.js, etc.). A route.ts IS a route by Next convention, so if none parse but it wires a route
    # handler, default to GET+POST rather than missing the endpoint (real-repo recall gap: a real Next.js app keystatic).
    method_rx = re.compile(r"export\s+(?:async\s+)?(?:function\s+|const\s+|let\s+)(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b")
    destructured_rx = re.compile(r"export\s+const\s*\{\s*([^}]*)\}\s*=")
    verb_word = re.compile(r"\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b")
    excludes = getattr(ctx, "excludes", None)
    for p in ctx.glob("**/route.ts") + ctx.glob("**/route.js") + ctx.glob("**/route.tsx"):
        rel = ctx.rel(p)
        if is_test_file(rel) or is_script_file(rel) or _in_skip_dir(rel, ctx.root):
            continue
        if excludes and ctx._excluded(rel):
            continue
        m = re.search(r"(?:^|/)(?:src/)?(?:app|pages)/(.*)/route\.[tj]sx?$", rel)
        if not m:
            continue
        seg = m.group(1)
        # strip a NESTED app/pages dir the outer match left in (a monorepo pkg named 'app' before the
        # real `src/app/` — e.g. a real Next.js app/app/src/app/api/... yielded '/src/app/api/...'); keep only the URL part
        seg = re.sub(r"^(?:src/)?(?:app|pages)/", "", seg)
        seg = re.sub(r"\(([^)]+)\)/?", "", seg)            # route groups (group)
        seg = re.sub(r"\[\.\.\.([^\]]+)\]", r"{\1}", seg)    # [...slug]
        seg = re.sub(r"\[([^\]]+)\]", r"{\1}", seg)          # [id]
        path = "/" + seg.strip("/")
        text = ctx.text(p)
        verbs = set(method_rx.findall(text))
        for dm in destructured_rx.finditer(text):
            verbs.update(verb_word.findall(dm.group(1)))
        if not verbs and re.search(r"RouteHandler|makeRoute\w*|createHandler|toNextJsHandler|\bhandlers?\b|NextResponse|new\s+Response", text):
            verbs = {"GET", "POST"}
        for verb in sorted(verbs):
            rows.append({"method": verb, "path": path, "params": [],
                         "technology": "js_nextjs", "code_path": rel, "source": "fallback"})
    rows.extend(_next_server_actions(ctx))
    return rows


def _fallback_regex(ctx: RepoContext) -> list:
    rows = []
    # `[^)]*?` (not `.*` with re.S) keeps the optional methods= group INSIDE this one route() call:
    # a greedy DOTALL `.*` reaches across the file to the LAST methods=[...], mis-assigning it to the
    # first route and silently swallowing every route in between (only routes after the final
    # methods=[...] survived). Staying within the call parens fixes both the mislabel and the drop.
    flask = re.compile(r"@\w+\.route\s*\(\s*['\"]([^'\"]+)['\"](?:[^)]*?methods\s*=\s*\[([^\]]*)\])?")
    fastapi = re.compile(r"@\w+\.(get|post|put|patch|delete)\s*\(\s*['\"]([^'\"]+)")
    for _p, rel, text in ctx.iter_code():
        for verb, path in fastapi.findall(text):
            rows.append({"method": verb.upper(), "path": path, "params": [],
                         "technology": "fastapi", "code_path": rel, "source": "fallback"})
        for path, methods in flask.findall(text):
            for verb in (re.findall(r"['\"](\w+)['\"]", methods) or ["GET"]):
                rows.append({"method": verb.upper(), "path": path, "params": [],
                             "technology": "flask", "code_path": rel, "source": "fallback"})
    return rows


def _derive(routes: list) -> dict:
    """Turn the route list into per-attack-class targeting the probes consume."""
    writes, idor, ssrf, redirect, upload, auth_eps = [], [], [], [], [], []
    for r in routes:
        sig = f"{r['method']} {r['path']}"
        if r["method"] in WRITE_VERBS:
            writes.append(sig)
        if "{" in r["path"] or any(p["where"] == "path" for p in r["params"]):
            idor.append(sig)
        if re.search(r"/(login|signin|sign-in|auth|token|session|oauth)\b", r["path"], re.I):
            auth_eps.append(sig)
        for p in r["params"]:
            nm = p["name"]
            if SSRF_NAMES.match(nm):
                ssrf.append(f"{sig}  (param: {nm})")
            elif REDIRECT_NAMES.match(nm):
                redirect.append(f"{sig}  (param: {nm})")
            elif p["where"] == "form" and TRAVERSAL_NAMES.match(nm):
                upload.append(f"{sig}  (param: {nm})")
    dedup = lambda xs: sorted(set(xs))
    return {"write_endpoints": dedup(writes), "idor_candidates": dedup(idor),
            "ssrf_candidates": dedup(ssrf), "open_redirect_candidates": dedup(redirect),
            "upload_candidates": dedup(upload), "auth_endpoints": dedup(auth_eps)}


def _route_in_scope(ctx, row: dict) -> bool:
    """Does the selection hold the file that registers or implements this route?"""
    for key in ("code_path", "spec_path"):
        value = str(row.get(key) or "")
        if value and ctx.in_scope(ctx.rel(Path(value))):
            return True
    from .authz import _is_spec_derived, _spec_handler
    source = str(row.get("spec_path") or row.get("code_path") or "")
    if not source or not (row.get("spec_path") or _is_spec_derived(source.replace("\\", "/"))):
        return False
    # The document is outside the selection, but the operation it names may be implemented inside.
    entry = dict(row, path=row["contract_path"]) if row.get("contract_path") else row
    handler, _security, _name = _spec_handler(ctx, Path(source), entry)
    return bool(handler) and ctx.in_scope(ctx.rel(Path(handler)))


class RoutesExtractor(Extractor):
    name = "routes"
    category = "surface"

    def extract(self, ctx: RepoContext, facts: dict) -> dict:
        # Route composition (mounts, URL includes, tRPC chains) crosses files, so the map is always
        # built from the whole tree. The selection decides which routes are reported.
        selection, ctx = ctx, getattr(ctx, "whole_tree", lambda: ctx)()
        started = getattr(ctx, "noir", None)
        eps, noir_status = started.result() if started else run_noir(ctx)
        # A stub/mock that ignores `status` leaves it empty: infer the legacy reading from `eps`.
        noir_status.setdefault("state", "ok" if eps is not None else "absent")
        noir_status.setdefault("reason", "")
        if eps:                                    # noir ran AND found routes
            routes, spec_derived = _normalize_noir(eps)
            for row in routes + spec_derived:
                row["code_path"] = _route_source(ctx, row.get("code_path", ""))
            seen_sources = set()
            normalized = []
            for row in routes:
                key = (*_route_key(ctx, row), row["code_path"])
                if key not in seen_sources:
                    seen_sources.add(key)
                    normalized.append(row)
            routes = normalized
            engine = "noir"
            # A non-vendored spec alone is still documentation, not registration.
            # Connexion source evidence below is independent of Noir availability.
        elif eps is not None:                      # noir ran but found ZERO — back it up with the regex
            fb = _fallback(ctx)                     # pass so a framework noir can't parse doesn't become a
            routes, spec_derived = fb, []           # silent blind spot (0 routes → no authz, no probes)
            engine = "noir (0 routes) → regex-fallback backstop" if fb else "noir (0 routes)"
        elif noir_status["state"] == "failed":     # noir INSTALLED but broken — not "absent"
            routes, spec_derived = _fallback(ctx), []
            engine = (f"regex-fallback (OWASP Noir failed: {noir_status['reason']} — "
                      "run `websec doctor` to check the installed Noir)")
        else:                                      # noir absent
            routes, spec_derived = _fallback(ctx), []
            engine = "regex-fallback (install OWASP Noir for full coverage: brew install noir)"
        # P1: when NOIR produced the routes, SUPPLEMENT with the generic router-call heuristic — Noir
        # collapses hand-rolled routers (itty/Hono/Workers) to ~1 endpoint, so without this the entire
        # dynamic half no-ops. (The fallback path already includes the heuristic.) Dedupe on (method,path).
        if eps:
            existing = {_route_key(ctx, r) for r in routes}
            _excl = getattr(ctx, "excludes", None)
            for r in _router_calls(ctx):
                r["path"] = _clean_path(r["path"])
                if _is_noise(r["path"]) or _in_skip_dir(r.get("code_path", ""), ctx.root):
                    continue
                if _excl and ctx._excluded(r.get("code_path", "")):
                    continue
                k = _route_key(ctx, r)
                if k not in existing:
                    existing.add(k)
                    routes.append(r)

        # honor user --exclude against route code_paths too (Noir's own --exclude-path glob is
        # unreliable for bare dir names; this guarantees `--exclude <path>` drops those routes).
        if getattr(ctx, "excludes", None):
            routes = [r for r in routes if not ctx._excluded(r.get("code_path", ""))]
        # Noir doesn't honor SKIP_DIRS — drop any route it found under build output / deps /
        # nested worktrees (e.g. .claude/worktrees/* doubling the whole app). Pass ctx.root so
        # SKIP_DIRS is matched RELATIVE to the scan root (a skip-named ANCESTOR must not nuke
        # the whole route list).
        routes = [r for r in routes if not _in_skip_dir(r.get("code_path", ""), ctx.root)]
        # Drop routes that actually live in FRONTEND API-client code / static hosting config (Noir
        # can't tell a React axios client from a server handler in a combined frontend+backend repo).
        _client_routes = [r for r in routes
                          if r.get("source") != "next-server-action"
                          and _looks_nonserver_route(r.get("code_path", ""), ctx)]
        _client_excluded = len(_client_routes)
        if _client_routes:
            _cr = {id(r) for r in _client_routes}
            routes = [r for r in routes if id(r) not in _cr]

        # Supabase Edge Functions (Deno.serve) — synthesize /functions/v1/<name> routes in EVERY
        # engine path (noir-found, noir-zero, noir-absent), since none of them model Deno.serve.
        edge_existing = {_route_key(ctx, r) for r in routes}
        for r in _supabase_edge_routes(ctx):
            if getattr(ctx, "excludes", None) and ctx._excluded(r.get("code_path", "")):
                continue
            k = _route_key(ctx, r)
            if k not in edge_existing:
                edge_existing.add(k)
                routes.append(r)
                if engine.startswith("noir (0 routes)"):
                    engine = "noir (0 routes) → supabase-edge"

        # AWS SAM / serverless — Api/HttpApi events + Function URLs → real HTTP routes (none of the
        # engines above model template.yaml). Deduped on (method, path); a Function-URL AuthType is kept.
        sam_existing = {_route_key(ctx, r) for r in routes}
        sam_public = 0
        sam_added = 0
        for r in _sam_routes(ctx):
            if getattr(ctx, "excludes", None) and ctx._excluded(r.get("code_path", "")):
                continue
            k = _route_key(ctx, r)
            if k in sam_existing:
                continue
            sam_existing.add(k)
            routes.append(r)
            sam_added += 1
            if str(r.get("sam_auth_type", "")).upper() == "NONE":
                sam_public += 1
        if sam_added and engine.startswith(("noir (0 routes)", "regex-fallback")):
            engine += " + aws-sam"

        # Raw non-framework HTTP servers (node:http createServer / Bun.serve / python http.server) —
        # invisible to Noir + the framework regexes. Raw routes carry method "ANY", so dedup on PATH
        # (a framework GET /x already covers the raw server's /x). Respects --exclude + SKIP_DIRS.
        raw_existing_paths = {(_route_key(ctx, r)[0], r["path"]) for r in routes}
        raw_server_count = 0
        for r in _raw_server_routes(ctx):
            if getattr(ctx, "excludes", None) and ctx._excluded(r.get("code_path", "")):
                continue
            if _in_skip_dir(r.get("code_path", ""), ctx.root):
                continue
            raw_key = (_route_key(ctx, r)[0], r["path"])
            if raw_key in raw_existing_paths:
                continue
            raw_existing_paths.add(raw_key)
            routes.append(r)
            raw_server_count += 1
        if raw_server_count and engine.startswith(("noir (0 routes)", "regex-fallback")):
            engine += " + raw-server"

        existing = {_route_key(ctx, r) for r in routes}
        connexion = analyze_connexion(ctx)
        for row in connexion['routes']:
            if _route_key(ctx, row) not in existing:
                existing.add(_route_key(ctx, row))
                routes.append(row)
        if connexion['routes']:
            engine += ' + connexion-registration'
        trpc = analyze_trpc(ctx)
        for row in trpc['routes']:
            if _route_key(ctx, row) not in existing:
                existing.add(_route_key(ctx, row))
                routes.append(row)
        if trpc['routes']:
            engine += ' + trpc-registration'
        for row in (facts.get("stack", {}).get("profiles") or {}).get("routes", []):
            if _route_key(ctx, row) not in existing:
                existing.add(_route_key(ctx, row))
                routes.append(row)
        django = analyze_django_urls(ctx, facts)
        # ANY represents unresolved HTTP methods. If Noir already mapped a path
        # in this service, retain its method evidence without a duplicate ANY row.
        django_existing = {(_route_key(ctx, row)[0], row["path"]) for row in routes}
        for row in django["routes"]:
            key = (_route_key(ctx, row)[0], row["path"])
            if key not in django_existing:
                routes.append(row)
                django_existing.add(key)
        if django["routes"] or django["candidates"]:
            engine += " + django-ast"
        for row in routes:
            row["service_id"] = _route_key(ctx, row)[0]

        # Fixture/example endpoints are NOT the app's attack surface — split them out of routes,
        # targeting, probes and findings, but KEEP them in FACTS (visible + auditable, so "0
        # endpoints" can never silently mean "29 hidden"). --include-fixtures restores them.
        fixture_routes: list = []
        if not getattr(ctx, "include_fixtures", False):
            fixture_routes = [r for r in routes if _is_fixture_route(str(r.get("code_path", "")), ctx.root)]
            if fixture_routes:
                _fx = {id(r) for r in fixture_routes}
                routes = [r for r in routes if id(r) not in _fx]

        selection.all_endpoints = routes
        outside_scope, outside_configs = 0, []
        if selection is not ctx:
            selected = [row for row in routes if _route_in_scope(selection, row)]
            kept = {id(row) for row in selected}
            outside = [row for row in routes if id(row) not in kept]
            outside_scope = len(outside)
            # A route table in a configuration file is easy to miss: name those files.
            outside_configs = sorted({rel for rel in (ctx.rel(Path(str(row.get("code_path") or ""))) for row in outside)
                                      if Path(rel).suffix and Path(rel).suffix.lower() not in CODE_EXT})
            routes = selected
            fixture_routes = [row for row in fixture_routes if _route_in_scope(selection, row)]

        by_method: dict = {}
        by_tech: dict = {}
        for r in routes:
            by_method[r["method"]] = by_method.get(r["method"], 0) + 1
            by_tech[r["technology"]] = by_tech.get(r["technology"], 0) + 1
        # P1: surface-coverage confidence — many handler-ish fns but few routes ⇒ discovery likely
        # INCOMPLETE (hand-rolled / dynamic routing). An empty §3 then means "unmapped", not "clean".
        handler_sigs = _handler_signal_count(selection)
        coverage_warning = None
        if selection is ctx and handler_sigs >= 5 and len(routes) <= handler_sigs // 3:
            coverage_warning = (f"⚠ surface-coverage: mapped {len(routes)} route(s) but found ~{handler_sigs} "
                                "handler-ish function(s) — route discovery is likely INCOMPLETE (a hand-rolled or "
                                "dynamic router the engine can't follow). Treat empty §3 candidate lists as "
                                "\"couldn't map\", NOT \"nothing there\" — map routes by hand before trusting the probes.")
        if not coverage_warning and (django["gaps"] or django["errors"]):
            coverage_warning = (f"Django URL discovery has {len(django['candidates'])} unresolved candidate(s); "
                                "review routes.django gaps and errors before assuming mounts or HTTP methods.")
        if not coverage_warning and (connexion['gaps'] or connexion['errors']):
            coverage_warning = 'Connexion registration has unresolved evidence; review routes.connexion gaps/errors.'
        if not coverage_warning and (trpc['gaps'] or trpc['errors']):
            coverage_warning = 'tRPC composition has unresolved evidence; review routes.trpc gaps/errors.'
        out = {
            "engine": engine,
            # Machine-readable engine outcome: `failed` + reason distinguishes a broken Noir from
            # an absent one (both fall back to the regex pass).
            "noir": {"state": noir_status["state"], "reason": noir_status["reason"]},
            "count": len(routes),
            "by_method": by_method,
            "by_technology": by_tech,
            "endpoints": routes,
            "targeting": _derive(routes),
            "handler_signals": handler_sigs,
            "coverage_warning": coverage_warning,
            "client_routes_excluded": _client_excluded,
            "serverless_public_endpoints": sam_public,   # Function URLs with AuthType: NONE (unauthenticated)
            "raw_server_endpoints": raw_server_count,    # non-framework http.createServer/Bun.serve/http.server
            "django": django,
            "connexion": connexion,
            "trpc": trpc,
        }
        if selection is not ctx:
            out["outside_scope_excluded"] = outside_scope
            out["outside_scope_config_files"] = outside_configs[:50]
        if spec_derived:
            from collections import Counter
            srcs = Counter(r["code_path"] for r in spec_derived)
            out["spec_derived_excluded"] = len(spec_derived)
            out["spec_derived_sources"] = [f"{n}× {f}" for f, n in srcs.most_common(8)]
            out["note"] = (f"⚠ {len(spec_derived)} routes came from unregistered API SPEC files "
                           f"(OpenAPI/Swagger/GraphQL), not app handlers — EXCLUDED from the {len(routes)} "
                           f"app routes + all findings. Sources: {', '.join(f for f, _ in srcs.most_common(5))}.")
        if fixture_routes:
            from collections import Counter
            fsrcs = Counter(str(r.get("code_path", "")) for r in fixture_routes)
            out["fixture_excluded"] = len(fixture_routes)
            out["fixture_endpoints"] = fixture_routes
            out["fixture_note"] = (
                f"⚠ {len(fixture_routes)} routes live in test/example/fixture code — EXCLUDED from the "
                f"{len(routes)} app routes, targeting and probes (kept here for audit; re-include with "
                f"--include-fixtures). Sources: {', '.join(f for f, _ in fsrcs.most_common(5))}.")
        return out
