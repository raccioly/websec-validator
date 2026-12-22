"""Extractor framework — the backbone of the recon engine.

Each extractor reads a shared, walked-once RepoContext and returns its slice of
FACTS. Extractors are deterministic (no LLM, no network to the target) and
degrade gracefully — a missing tool or unrecognized framework yields partial
facts, never a crash. This is what lets the engine scale to a big monorepo and
still say something useful.
"""

from __future__ import annotations

import fnmatch
import hashlib
import os
import re
import shutil
import stat
import subprocess
from functools import lru_cache
from pathlib import Path

from .apex import APEX_SUFFIXES, is_apex_source
from .dialects import (PROFILE_DIALECTS, UNANALYZED_DIALECTS,
                       classify as classify_dialect)
from .jvm import JVM_SOURCE_ROOT

SKIP_DIRS = {".git", "node_modules", "dist", "build", ".next", ".nuxt", "venv",
             ".venv", "__pycache__", ".mypy_cache", ".pytest_cache", "coverage",
             ".turbo", "out", "target", ".gradle", "vendor", "site-packages",
             ".terraform", ".websec-out", "websec-out", ".cache",
             ".svelte-kit", "storybook-static", ".serverless", ".aws-sam", "cdk.out", ".sst", ".amplify",
             ".wrangler", ".vercel",   # Cloudflare / Vercel dev-build caches (bundled output → phantom routes)
             # agent tooling + editor dirs + worktree copies — not the target app
             ".wolf", ".claude", ".worktrees", ".idea", ".vscode", ".agent", ".agents",
             ".codex", ".local"}
from .._filetypes import CODE_EXT as _SHARED_CODE_EXT

CODE_EXT = _SHARED_CODE_EXT
# `security` USED to be in SKIP_DIRS. It arrived in the very first commit next to `websec-out/`, the
# author's own gitignored engagement-output directory ("hold findings + tokens once probes run").
# As a NAME rule it pruned every `security/` directory in every scanned project — commonly where
# auth middleware, CSRF and permission code lives — while the run still reported complete. The
# specific thing it guarded against (this tool's own output, including staged probe scripts that
# would match detectors as if they were application code) is now recognized by CONTENT, whatever
# the directory is called: see `is_websec_output_dir`.
#
# Plain-word SKIP_DIRS names that real projects also use for their OWN source. They stay skipped
# (they are overwhelmingly build output or third-party trees), but a skipped one that holds files
# with an analyzable suffix is counted and disclosed as a coverage gap — never a silent hole.
# Dot-directories and dependency trees (node_modules, site-packages, venv) are unambiguous and are
# not probed; `.local` is private and is never enumerated at all.
PROBED_SKIP_DIRS = {"build", "dist", "out", "target", "vendor", "coverage"}
# Bounds on that disclosure probe: it counts names, never reads content, and must stay cheap on a
# Rust `target/` or a Go `vendor/` with tens of thousands of entries.
SKIPPED_CODE_PROBE_ENTRIES = 5000        # per skipped directory
SKIPPED_CODE_PROBE_BUDGET = 50000        # per walk
MAX_SKIPPED_CODE_DIRS = 50               # directories listed (the total count is always exact)
MAX_FILES = 50_000
MAX_BYTES = 2_000_000
# A ceiling against exhausted memory, not a target: a run holds only what the tree contains. At 64 MiB
# (0.28.0 and before) a 90 MiB monorepo lost a third of its files and most of its findings.
MAX_SOURCE_BYTES = 512 * 1024 * 1024
# #245: DATA inputs — dependency lockfiles and `.sql` schema/migration files — are read by the
# dependency and schema extractors, not matched by the pattern extractors. They have their own
# per-file cap and run-wide budget so a monorepo's lockfiles can no longer exhaust the source cache
# (which made every run PARTIAL), and large ones are hashed but not kept in memory.
MAX_DATA_FILE_BYTES = 32 * 1024 * 1024
MAX_DATA_BYTES = 512 * 1024 * 1024
DATA_CACHE_BYTES = 1024 * 1024           # data files larger than this are read on demand, not cached
MAX_SQL_FILES = 5000                     # `**/*.sql` matches the schema/stack extractors read
DATA_FILE_NAMES = {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
                   "bun.lock", "poetry.lock", "Pipfile.lock", "uv.lock", "Cargo.lock", "Gemfile.lock",
                   "composer.lock", "go.sum", "packages.lock.json", "gradle.lockfile"}
LIMIT_ENV = {"max_source_bytes": "WEBSEC_MAX_SOURCE_BYTES", "max_data_bytes": "WEBSEC_MAX_DATA_BYTES",
             "max_sql_files": "WEBSEC_MAX_SQL_FILES"}


def parse_size(value) -> int:
    """`67108864`, `64M`, `64MiB`, `1G` → bytes. Raises ValueError on anything else or <= 0."""
    match = re.fullmatch(r"\s*(\d+)\s*([kmg]?)(?:i?b)?\s*", str(value), re.I)
    if not match:
        raise ValueError(f"not a size: {value!r} (use bytes or a K/M/G suffix)")
    number = int(match[1]) * {"": 1, "k": 1024, "m": 1024 ** 2, "g": 1024 ** 3}[match[2].lower()]
    if number <= 0:
        raise ValueError("size must be positive")
    return number


def _env_limit(name: str, default: int, size: bool = True) -> int:
    raw = os.environ.get(LIMIT_ENV[name], "").strip()
    if not raw:
        return default
    try:
        return parse_size(raw) if size else max(1, int(raw))
    except ValueError:
        return default


def is_data_file(path) -> bool:
    name = Path(path).name
    return name in DATA_FILE_NAMES or name.lower().endswith(".sql")
MAX_WALK_FILES = 120_000
MAX_SKIP_SAMPLES = 200
# Report known source types that the built-in code extractors do not inspect.
# Config, documentation and binary assets are not presumed to be source code.
#
# HISTORY: this was written as `CODE_EXT | {...}` with a member list that CODE_EXT later grew to
# contain entirely except `.scala`. The set difference was therefore {".scala"}, so the
# `elif suffix in SOURCE_EXT` arm below could fire for Scala and nothing else: a whole Elixir or
# Clojure application walked past as `unsupported: []`, `gaps: []`, "REQUESTED CHECKS COMPLETED".
# The list is now written OUT, independently of CODE_EXT, so a suffix added to CODE_EXT cannot
# silently empty this one; `test_analysable_sets.py` pins the invariant.
# CAUTION when adding to this set: "absent from CODE_EXT" does NOT mean "unanalysed". Several
# extractors reach files by explicit glob instead — `.sql` is read by `schemas.py` and `stack.py`
# for CREATE TABLE / RLS-policy analysis, and `.graphql`/`.gql`/`.vtl` live in CODE_EXT. Claiming
# such a file was "never read" would be a false statement in the coverage manifest, which is worse
# than the silence this set exists to fix. `test_unanalyzed_coverage` cross-checks every member
# against the glob patterns in the extractor sources.
UNANALYZED_SOURCE_EXT = {
    # JVM / functional
    ".scala", ".clj", ".cljs", ".cljc", ".groovy", ".gradle",
    # BEAM
    ".ex", ".exs", ".erl", ".hrl",
    # scripting / systems languages with no ruleset here
    ".pl", ".pm", ".lua", ".r", ".jl", ".dart", ".zig", ".nim", ".cr", ".hs", ".ml", ".fs", ".fsx",
    ".sh", ".bash", ".zsh", ".ps1", ".psm1", ".tcl", ".vb", ".pas", ".d", ".f90",
    # templating that can hold server-side logic
    ".erb", ".haml", ".slim", ".twig", ".hbs", ".ejs", ".pug", ".mustache", ".liquid", ".blade",
}
# Every suffix the walker recognizes as program source, whether or not it can analyze it.
SOURCE_EXT = CODE_EXT | UNANALYZED_SOURCE_EXT

# Human-readable language for an unanalysed suffix, so a coverage gap can say "elixir" rather than
# ".ex". Only covers UNANALYZED_SOURCE_EXT; analyzable languages are named by profiles._LANG.
UNANALYZED_LANG = {
    ".scala": "scala", ".clj": "clojure", ".cljs": "clojure", ".cljc": "clojure",
    ".groovy": "groovy", ".gradle": "groovy", ".ex": "elixir", ".exs": "elixir",
    ".erl": "erlang", ".hrl": "erlang", ".pl": "perl", ".pm": "perl", ".lua": "lua",
    ".r": "r", ".jl": "julia", ".dart": "dart", ".zig": "zig", ".nim": "nim", ".cr": "crystal",
    ".hs": "haskell", ".ml": "ocaml", ".fs": "f#", ".fsx": "f#", ".sh": "shell", ".bash": "shell",
    ".zsh": "shell", ".ps1": "powershell", ".psm1": "powershell", ".sql": "sql", ".tcl": "tcl",
    ".vb": "visual-basic", ".pas": "pascal", ".d": "d", ".f90": "fortran",
    ".erb": "erb-template", ".haml": "haml-template", ".slim": "slim-template",
    ".twig": "twig-template", ".hbs": "handlebars-template", ".ejs": "ejs-template",
    ".pug": "pug-template", ".mustache": "mustache-template", ".liquid": "liquid-template",
    ".blade": "blade-template",
}


_DIALECT_SUFFIXES = {".dwl", ".xml", ".page", ".component", ".cmp", ".app", ".evt", ".intf", ".design",
                     ".tokens", ".html", ".htm", ".amp", ".ampscript"}


def unanalyzed_languages(paths, dialects: dict | None = None) -> dict:
    """{language: file_count} for walked files whose suffix has no analyser. Sorted, bounded.

    `dialects` maps a path to a content/path-classified language (#249: AMPscript in `.html`).
    """
    counts: dict = {}
    dialects = dialects or {}
    for path in paths or []:
        lang = dialects.get(str(path)) or UNANALYZED_LANG.get(Path(str(path)).suffix.lower())
        if lang:
            counts[lang] = counts.get(lang, 0) + 1
    return dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])))


# --- Vendored third-party assets and generated bundles ---------------------------------------
# `vendor/`, `dist/` and `node_modules/` are already skipped by name, but a library dropped into
# `static/jquery/jquery.js` is none of those. On DVGA that single blind spot produced 100 of 128
# findings (72 redos + 28 xss) — all inside jQuery and Bootstrap. jQuery's internal regex is not
# your ReDoS and jQuery's `innerHTML` is not your XSS: you cannot fix it, it is not your code, and
# it drowns the findings that are.
#
# Detected by CONTENT, not by a library-name allowlist, so a library this list never heard of is
# still caught and an application file that happens to be called `jquery.js` is not:
#   * a `/*!` preserved banner carrying a version or copyright — the near-universal convention for
#     "this is third-party, keep this notice",
#   * or any line beyond MINIFIED_LINE characters, which only minified output produces. Measured
#     headroom: the longest line in this project's own source is 384, in its tests 253, and in the
#     corpus apps' own code 155; the vendored bundles run to 32,000-89,000.
# Skipped files are COUNTED and disclosed as a `walker_policy` scope gap, never silently dropped.
VENDOR_PREFIX_BYTES = 4096
MANIFEST_SCREEN_BYTES = 256 * 1024   # a WebExtension manifest is a few KB; larger JSON is not one
MINIFIED_LINE = 1000
MINIFIED_DENSITY = 0.9   # non-whitespace share of a long line; minified ~0.97, padded source ~0.01
_VENDORABLE_EXT = {".js", ".mjs", ".cjs", ".jsx", ".css"}
_MINIFIED_NAME = re.compile(r"[.\-]min\.(?:js|mjs|cjs|css)$", re.I)
_VENDOR_BANNER = re.compile(r"^\s*/\*!.{0,400}?(?:\bv?\d+\.\d+\.\d+|copyright|\(c\)|licensed under)",
                            re.I | re.S)


def is_vendored_asset(path: Path) -> bool:
    """True for a third-party library or a minified bundle — not the operator's own source.

    Filename first (free), content only for the extensions where vendoring actually happens, and
    only a bounded prefix. Any read error answers False: a file we cannot classify is analyzed,
    because skipping on uncertainty would hide real code.
    """
    suffix = path.suffix.lower()
    if suffix not in _VENDORABLE_EXT:
        return False
    if _MINIFIED_NAME.search(path.name):
        return True
    try:
        with path.open("rb") as handle:
            prefix = handle.read(VENDOR_PREFIX_BYTES)
    except OSError:
        return False
    text = prefix.decode("utf-8", errors="replace")
    if _VENDOR_BANNER.match(text):
        return True
    # A long line alone is not minification: `tests/test_remaining_control_scope` builds a real
    # source file padded with 25,000 SPACES, and an oversized scope like that must still be
    # analyzed. Minified output is DENSE — that is what minifying does. Measured non-whitespace
    # density: minified bundles 0.97, ordinary source 0.84, the whitespace-padded case 0.007. So
    # the long line must itself be dense before the file counts as generated.
    # Every line counts, including one the prefix cut short: truncation can only stop us proving a
    # line is SHORT. A 4 KB prefix with no newline at all is a single-line bundle, exactly this case.
    for line in text.split("\n"):
        if len(line) > MINIFIED_LINE:
            dense = sum(1 for char in line if not char.isspace()) / len(line)
            if dense > MINIFIED_DENSITY:
                return True
    return False


def is_websec_output_dir(path: Path) -> bool:
    """True for a directory this tool wrote: a run store (`latest` -> `runs/<id>`) or one run.

    The narrow replacement for the old `security` name rule. Recognized by what `websec run` itself
    writes, so `--out security`, `--out reports` and the default `websec-out` are all covered, while
    a project's own `security/` package is not. A run directory holds `FACTS.json` and
    `coverage.json` side by side; a run store holds a `runs/` directory and the `latest` symlink
    `_publish_run` points into it. Any error answers False: when in doubt, analyze.
    """
    try:
        if (path / "FACTS.json").is_file() and (path / "coverage.json").is_file():
            return True
        latest = path / "latest"
        if latest.is_symlink() and (path / "runs").is_dir():
            return Path(os.readlink(latest)).parts[:1] == ("runs",)
    except OSError:
        return False
    return False


# Capacitor's `npx cap sync` copies the built web app into each native project. Those copies are
# generated duplicates of a web build the scan already covers through its source, exactly like
# `dist/`: they cannot be fixed in place, and analyzing them spends the source-flow budget on
# bundles (#227). Recognized by the fixed paths Capacitor writes AND a Capacitor config at the
# repository root, so an unrelated `ios/App/App/public/` in another kind of project is analyzed.
CAPACITOR_WEB_COPIES = ("ios/App/App/public", "android/app/src/main/assets/public")
_CAPACITOR_CONFIGS = ("capacitor.config.json", "capacitor.config.ts", "capacitor.config.js",
                      "capacitor.config.mjs", "capacitor.config.cjs")


def is_capacitor_web_copy(root: Path, rel: str) -> bool:
    """True for a Capacitor-synced copy of the web build inside a native project directory."""
    if rel.replace("\\", "/").strip("/") not in CAPACITOR_WEB_COPIES:
        return False
    try:
        return any((root / name).is_file() for name in _CAPACITOR_CONFIGS)
    except OSError:
        return False


def _relative_text(path: Path, root: Path) -> str:
    """`path.relative_to(root).as_posix()`, without building a Path for each file of a large tree."""
    text, prefix = str(path), str(root) + os.sep
    if text.startswith(prefix):
        return text[len(prefix):].replace(os.sep, "/")
    return path.relative_to(root).as_posix()


def _glob_matches(relative: Path, pattern: str) -> bool:
    """Path.rglob semantics, including zero or many directories for **."""
    names = relative.parts
    parts = ("**", *pattern.split("/"))
    if all(part == "**" for part in parts[:-1]) and parts[-1] != "**":
        return bool(names) and fnmatch.fnmatchcase(names[-1], parts[-1])

    @lru_cache(maxsize=None)
    def match(i: int, j: int) -> bool:
        if j == len(parts):
            return i == len(names)
        if parts[j] == "**":
            return match(i, j + 1) or (i < len(names) and match(i + 1, j))
        return (i < len(names) and fnmatch.fnmatchcase(names[i], parts[j])
                and match(i + 1, j + 1))

    return match(0, 0)


# Below a JVM language source root (`src/main/java/`, `src/test/kotlin/`, ...) path segments are
# PACKAGE names, not directory roles (#244): `com/example/`, `com/acme/build/` and `com/acme/tool/`
# are application packages. Directory-role heuristics read only the part above the root (plus the
# file name), so `examples/demo/src/main/java/...` is still an example and `svc/build/` is still
# build output.
def role_path(rel: str, *, directory: bool = False) -> str:
    """`rel` with the package directories below a JVM source root removed.

    A file keeps its name; a `directory=True` path below the root keeps nothing past the root.
    """
    rel = (rel or "").replace("\\", "/")
    match = JVM_SOURCE_ROOT.search(rel if not directory else rel.rstrip("/") + "/")
    if not match:
        return rel
    tail = rel[match.end():]
    if directory or not tail:
        return rel[:match.end()]
    return rel[:match.end()] + tail.rsplit("/", 1)[-1]


def role_parts(rel: str, *, directory: bool = False) -> list[str]:
    """Directory-role segments of `rel` (see `role_path`)."""
    return role_path(rel, directory=directory).split("/")


def path_in_skip_dir(path: str, root: "Path | str | None" = None) -> bool:
    """True if `path` lies under a SKIP_DIR segment, measured RELATIVE to the scan root.

    Checking the ABSOLUTE path's segments is the bug-005/bug-066 trap: when the scanned repo
    itself lives under a skip-named ancestor (e.g. `.claude/worktrees/<id>`, `vendor/`,
    `target/`, `~/.cache`), a segment ABOVE the root matches and the WHOLE tree — every route,
    every finding — is silently dropped. Noir + the static scanners emit ABSOLUTE paths, so any
    traversal that post-filters their output MUST strip the root prefix first (the walker already
    does, via relative_to). Fail OPEN (keep the item) when the path can't be made relative — a
    silent drop is the dangerous direction for a security tool. `root=None` preserves the legacy
    raw-segment behavior for already-relative inputs.
    """
    p = (path or "").replace("\\", "/")
    if not p:
        return False
    if root is not None:
        try:
            p = Path(path).resolve().relative_to(Path(root).resolve()).as_posix()
        except (ValueError, OSError):
            if Path(p).is_absolute():
                return False  # absolute but outside the root → don't risk a false drop
            # else: already a root-relative path → check its segments as-is below
    return any(part in SKIP_DIRS for part in role_parts(p))


# --- file-class helpers -------------------------------------------------------------------------
# Many sink/exposure extractors over-report because iter_code() walks the WHOLE tree — tests,
# build/CI scripts, and browser code get scanned as if they were deployed server request handlers.
# A test fixture's fake secret, an `e2e/*.spec.ts` relative fetch, a `scripts/deploy.mjs` outbound
# call — none are a runtime attack surface. These centralize the classification so every extractor
# decides the same way (validated against a real LLM-agent monorepo: the dominant client-exposure / ssrf /
# pii false-positive driver). Each extractor opts in to whichever classes it should skip.
_TEST_FILE = re.compile(
    r"(?:^|/)(?:tests?|__tests__|__mocks__|spec|specs|e2e|cypress|fixtures?|mocks?|stories|testdata|testing)/"
    r"|\.(?:test|spec|stories|e2e|cy)\.[cm]?[jt]sx?$"
    # Python test conventions (pytest / unittest): test_*.py, *_test.py, conftest.py — anywhere in the
    # tree, NOT just under a tests/ dir. Without this, root-level `test_curl.py` doing requests.get()
    # false-fires SSRF as if it were a production handler (real-repo FP: a real repo).
    r"|(?:^|/)test_[^/]*\.py$|(?:^|/)[^/]*_test\.py$|(?:^|/)conftest\.py$"
    r"|(?:^|/)(?!(?:auth|db|database|security|app|server|api|env|jwt|oauth|cors|session|redis|stripe|supabase|firebase|sentry|middleware|mail|smtp|storage|queue|cache)(?:[.-][\w-]+)?\.config\.)[\w.-]+\.config\.[cm]?[jt]sx?$"
    r"|(?:^|/)(?:playwright|vitest|jest|cypress)\.[\w.]*$", re.I)
# build / ops / CLI scripts run by an operator or CI, not reachable from an inbound HTTP request.
# Broadened from real-repo FPs (a real app research/, a real repo live/, a real repo) — a doc/data
# generator, a research notebook, a local backtest, or a CLI updater is operated by a human, so its
# "user input" (argv/config/a file it reads) is not an attacker over HTTP: server-only sinks don't apply.
_SCRIPT_FILE = re.compile(
    r"(?:^|/)(?:scripts?|bin|\.bin|ops|operations|migrations?|seeds?|tools?|tooling|research|"
    r"examples?|samples?|benchmarks?|notebooks?|codemods?|generators?|datagen|[\w-]*backtests?)/", re.I)
# browser / client-side code. SSRF and server-secret-exposure are server-only classes; a `.tsx`
# React component, a hook, or a `'use client'` module runs in the visitor's browser to the app's OWN
# origin, so an outbound fetch there is same-origin, not an SSRF/exfil sink.
_CLIENT_FILE = re.compile(r"\.(?:tsx|jsx)$|(?:^|/)(?:components?|hooks?|contexts?|widgets?|ui)/", re.I)


def is_test_file(rel: str) -> bool:
    return bool(_TEST_FILE.search(role_path(rel)))


def is_script_file(rel: str) -> bool:
    return bool(_SCRIPT_FILE.search(role_path(rel)))


# Browser frameworks recognized by CONTENT, not by directory name (#248): Angular keeps views under
# pages/, features/, views/ or directly in src/app/, so `components/` alone missed them and the file
# got server-only rules (proxy-escape, xxe). A module that imports Angular's browser packages is
# browser code — unless it is the SSR entry (platform-server / @angular/ssr / an HTTP server import).
_ANGULAR_IMPORT = re.compile(r"""\bfrom\s+['"](?:@angular/(?:core|common|router|forms|platform-browser|material|cdk)"""
                             r"""|@ionic/angular)(?:/[\w/-]*)?['"]""")
_SERVER_IMPORT = re.compile(r"""\bfrom\s+['"](?:@angular/ssr|@angular/platform-server|express|fastify|koa|@nestjs/[\w-]+"""
                            r"""|node:http|http|@hapi/hapi)(?:/[\w/-]*)?['"]|\brequire\s*\(\s*['"](?:express|fastify|koa)['"]""")
_SFC_SUFFIX = (".vue", ".svelte")


def is_client_file(rel: str, text: str = "") -> bool:
    rel = (rel or "").replace("\\", "/")
    if _CLIENT_FILE.search(rel):
        return True
    if rel.lower().endswith(_SFC_SUFFIX):
        return True  # a Vue/Svelte single-file component is view code (+page.server.ts is a .ts file)
    head = text[:300]
    if "'use client'" in head or '"use client"' in head:
        return True
    return bool(rel.lower().endswith((".ts", ".mts")) and text and _ANGULAR_IMPORT.search(text)
                and not _SERVER_IMPORT.search(text))


# @implements websec.continuous-security-improvement#FR-001
class RepoContext:
    """Walk the tree once; cache file text; serve cheap queries to every extractor."""

    def __init__(self, root: Path, excludes: list | None = None, include_fixtures: bool = False,
                 *, expected_root: tuple[Path, int, int] | None = None, walk: bool = True,
                 only: list | None = None):
        # Keep the caller's spelling for returned paths (macOS /var aliases
        # /private/var), with a separate canonical root for containment.
        self.root = Path(root).absolute()
        self._gitignored = None   # lazily filled by is_gitignored(); None == "not yet asked"
        self._resolved_root = self.root.resolve()
        self._root_identity = self._identity(self.root.stat())
        if expected_root is not None:
            selected_path, selected_dev, selected_ino = expected_root
            # Compare the already approved canonical spelling WITHOUT resolving
            # it again: a replacement symlink would otherwise redefine the grant.
            if (self._resolved_root != selected_path
                    or self._root_identity != (selected_dev, selected_ino)):
                raise ValueError("repository root changed after authorization")
        self.excludes = [e for e in (excludes or []) if e]
        self._verified: dict[tuple[Path, bool], tuple[tuple, Path, tuple[int, int]]] = {}
        self._rel_text: dict[str, str] = {}
        self._name_index: dict[str, list[tuple[int, Path]]] = {}
        self._name_indexed = 0
        self.include_fixtures = bool(include_fixtures)
        self._text: dict[tuple[Path, int], str] = {}
        self._text_metadata: dict[tuple[Path, int], dict] = {}
        self.source_bytes_limit = _env_limit("max_source_bytes", MAX_SOURCE_BYTES)
        self.data_bytes_limit = _env_limit("max_data_bytes", MAX_DATA_BYTES)
        self.max_sql_files = _env_limit("max_sql_files", MAX_SQL_FILES, size=False)
        self.cached_source_bytes = 0
        self.data_bytes_read = 0
        self._apex_context: dict = {}
        self.byte_budget_exceeded: list[str] = []
        # Bytes each budget was short of, so a partial run can name the exact value to pass.
        self.budget_shortfall = {"source": 0, "data": 0}
        self.input_hashes: dict[str, str] = {}
        self.oversized: list[str] = []
        self.unreadable: list[str] = []
        self.unsupported_files: list[str] = []
        # #249: dialect files (Mule flow XML, DataWeave, Salesforce metadata) read by named
        # profiles, and the language of each unsupported file classified by content.
        self.dialect_files: dict[str, list[Path]] = {}
        self.unsupported_dialects: dict[str, str] = {}
        self.glob_truncated: list[dict] = []
        self._extension_manifests: list[Path] | None = None
        self.skipped_files: list[dict] = []
        self.skip_counts: dict[str, int] = {}
        # Analyzable-suffix files under directories the walker pruned (see PROBED_SKIP_DIRS).
        self.skipped_code_dirs: list[dict] = []
        self.skipped_code_files = 0
        self.skipped_code_dir_count = 0
        self.skipped_code_probe_exhausted = False
        self._skipped_code_budget = SKIPPED_CODE_PROBE_BUDGET
        self._skip_seen: set[tuple[str, str]] = set()
        self.files_seen = 0
        self.file_types: dict[str, int] = {}
        self.walk_truncated = False
        self.truncated = False
        self._files: list[Path] = []
        # Lexical spellings only, bounded by the walked inventory. This is not
        # an authorization cache: resolved targets and file state are rechecked.
        self._relative_files: dict[Path, str] = {}
        self._walking: str | None = None              # the directory `_walk` lists, never a symlink
        self.build_modules: dict[str, str] = {}       # see jvm.build_module
        self.code_files: list[Path] = []
        # TWO-TIER ANALYSIS SCOPE (`only`). The tree is ALWAYS walked in full — walking is cheap
        # (~0.3s on a 315-file repo) while reading and matching is not, and the walk is what
        # establishes stack detection, ignore policy, fixture classification and glob discovery.
        # `only` restricts which files are READ AND MATCHED; `all_code_files` keeps the full
        # inventory for classification consumers.
        #
        # Files are analyzed IN PLACE against the real root. Measured: the same three files copied
        # to a bare directory produced 3 CRITICAL + 1 HIGH findings that the full tree does not
        # report, purely from losing path context and the ignore policy (a detector's own pattern
        # literals read as application code once the path changes). Never copy, reroot or stage.
        self.all_code_files: list[Path] = []
        self.scope: set[str] | None = None
        # Scope entries SPELLED as a directory (trailing `/`). Path() drops the slash, so it is
        # remembered here; an entry naming an existing directory is recognized in _apply_scope.
        self._scope_dirs_spelled: set[str] = set()
        if only is not None:
            # An empty list selects nothing (a pull request with no changed file), never everything.
            # Path() already drops a leading "./". `.lstrip("./")` used to follow it, and lstrip
            # removes CHARACTERS, not a prefix: `.github/scripts/triage.py` became
            # `github/scripts/triage.py`, matched nothing, and every code file under a
            # dot-directory or named as a dotfile (.husky/*.js, .eslintrc.js) was reported missed
            # — never analyzed by the gate. It also turned `../app.py` into `app.py`.
            self.scope = {Path(str(p)).as_posix() for p in only if str(p).strip()}
            self._scope_dirs_spelled = {Path(str(p)).as_posix() for p in only
                                        if str(p).strip() and str(p).replace("\\", "/").rstrip().endswith("/")}
        self._scope_selects: set[str] = set()   # entries that select what lies below them
        self._whole_tree = None
        # Every route of the repository, whatever the scope. FACTS lists only the selected ones.
        self.all_endpoints: list[dict] = []
        self.scope_requested: list[str] = sorted(self.scope) if self.scope else []
        self.scope_matched: list[str] = []
        self.scope_missed: list[str] = []
        self.stack: dict = {}
        if walk:
            try:
                self._walk()
            finally:
                self._walking = None
            self._apply_scope()

    @staticmethod
    def _identity(info: os.stat_result) -> tuple[int, int]:
        return info.st_dev, info.st_ino

    def _excluded(self, rel: str) -> bool:
        # Preserve the CLI's historical substring-or-glob semantics. Apply them
        # to both the alias and its resolved target so a symlink cannot unexclude.
        return any(ex in rel or fnmatch.fnmatch(rel, ex) for ex in self.excludes)

    def _skip(self, path: Path, reason: str) -> None:
        rel = self.rel(path)
        key = (rel, reason)
        if key in self._skip_seen:
            return
        self._skip_seen.add(key)
        self.skip_counts[reason] = self.skip_counts.get(reason, 0) + 1
        if len(self.skipped_files) < MAX_SKIP_SAMPLES:
            self.skipped_files.append({"path": rel, "reason": reason})

    def _allowed(self, path: Path, *, traversal: bool = False,
                 directory: bool = False) -> tuple[Path, Path, os.stat_result] | None:
        """One policy for enumeration, explicit reads, manifests and existence.

        Direct reads may inspect intentional agent config under .claude. Both
        modes always enforce root containment, .local privacy and exclusions.
        Directory symlinks are never traversed; regular in-root file aliases work.
        """
        path = Path(path)
        path = path if path.is_absolute() else self.root / path
        policy = (path, traversal)
        if not directory:
            # The traversal policy holds every rule of the direct one, so its approval serves both.
            checked = self._recheck(policy) or (None if traversal else self._recheck((path, True)))
            if checked is not None:
                return checked
        try:
            relative = self._relative_files.get(path)
            if relative is None:
                relative = _relative_text(path, self.root)
        except ValueError:
            self._skip(path, "outside_root")
            return None
        parts = relative.split("/")
        if ".." in parts:
            self._skip(path, "outside_root")
            return None
        if any(part.casefold() == ".local" for part in parts):
            self._skip(path, "private")
            return None
        if self._excluded(relative):
            self._skip(path, "excluded")
            return None
        if traversal and any(part in SKIP_DIRS for part in role_parts(relative, directory=directory)):
            self._skip(path, "skip_directory")
            return None
        try:
            if traversal and not directory and self._walking is not None and str(path.parent) == self._walking:
                # The walk approved this directory and enters no symlink, so a regular file in it
                # resolves to its own path. A symlink takes the full check below. `_open_file` opens
                # each component without following links, so a directory swapped later is refused.
                info = os.lstat(path)
                if stat.S_ISREG(info.st_mode):
                    resolved = self._resolved_root / relative
                    self._verified[policy] = (tuple(self.excludes), resolved, self._identity(info))
                    return path, resolved, info
            resolved = path.resolve(strict=True)
            target = _relative_text(resolved, self._resolved_root)
            if target != relative:            # an alias: its target must pass the same rules
                if any(part.casefold() == ".local" for part in target.split("/")):
                    self._skip(path, "private")
                    return None
                if self._excluded(target):
                    self._skip(path, "excluded")
                    return None
                if traversal and any(part in SKIP_DIRS for part in role_parts(target, directory=directory)):
                    self._skip(path, "skip_directory")
                    return None
            info = resolved.stat()
        except ValueError:
            self._skip(path, "outside_root")
            return None
        except FileNotFoundError:
            return None  # optional manifests commonly do not exist
        except (OSError, RuntimeError):
            self._skip(path, "unreadable")
            if self.rel(path) not in self.unreadable:
                self.unreadable.append(self.rel(path))
            return None
        if not (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)):
            self._skip(path, "non_regular")
            return None
        if directory and path.is_symlink():
            self._skip(path, "directory_symlink")
            return None
        if not directory:
            self._verified[policy] = (tuple(self.excludes), resolved, self._identity(info))
        return path, resolved, info

    def _recheck(self, policy: tuple[Path, bool]) -> tuple[Path, Path, os.stat_result] | None:
        """The policy verdict for a path that already passed the full check, for one `lstat`.

        Extractors read the same cached files dozens of times, and resolving every component each
        time was a third of a large scan. The verdict is reused only when nothing it rests on moved:
        the exclusions are the same, and the path is itself a regular file (never a symlink, whose
        target can change) with the device and inode that were approved. Anything else, a replaced
        file, a swapped parent or a deleted path, goes through the full check again. Reads stay
        protected independently: `_open_file` refuses a symlink in any component of the approved
        path and compares the opened file with this `lstat`.
        """
        verified = self._verified.get(policy)
        if verified is None:
            return None
        excludes, resolved, identity = verified
        try:
            info = os.lstat(policy[0])
        except OSError:
            info = None
        if (info is not None and stat.S_ISREG(info.st_mode) and self._identity(info) == identity
                and excludes == tuple(self.excludes)):
            return policy[0], resolved, info
        del self._verified[policy]
        return None

    def _walk_error(self, error: OSError) -> None:
        path = Path(error.filename) if error.filename else self.root
        self._skip(path, "unreadable")
        if self.rel(path) not in self.unreadable:
            self.unreadable.append(self.rel(path))

    def _walk(self) -> None:
        # Prune before descending: rglob plus post-filtering still enumerates
        # ignored dependency trees and private directories. Sorted traversal
        # also makes capped scans reproducible for an unchanged checkout.
        for directory, dirs, files in os.walk(self.root, topdown=True,
                                              followlinks=False, onerror=self._walk_error):
            parent = Path(directory)
            kept = []
            for name in sorted(dirs):
                child = parent / name
                if not self._allowed(child, traversal=True, directory=True):
                    if name in PROBED_SKIP_DIRS:
                        self._probe_skipped_code(child)
                    continue
                if is_websec_output_dir(child):
                    # This tool's own output (FACTS, staged probe scripts): not the application.
                    # Disclosed as a walker-policy skip and counted like any other pruned tree.
                    self._skip(child, "websec_output")
                    self._probe_skipped_code(child)
                    continue
                if is_capacitor_web_copy(self.root, child.relative_to(self.root).as_posix()):
                    # A generated copy of the web build (`cap sync`), not source: disclosed and
                    # counted like `dist/`, so a project whose source lives here is still told.
                    self._skip(child, "generated_copy")
                    self._probe_skipped_code(child)
                    continue
                kept.append(name)
            dirs[:] = kept
            self._walking = str(parent)
            for name in sorted(files):
                self.files_seen += 1
                if self.files_seen > MAX_WALK_FILES:
                    self.walk_truncated = self.truncated = True
                    return
                path = parent / name
                allowed = self._allowed(path, traversal=True)
                if allowed is None:
                    continue
                self._files.append(path)
                self._relative_files[path] = _relative_text(path, self.root)
                suffix = path.suffix.lower()
                self.file_types[suffix or "<none>"] = self.file_types.get(suffix or "<none>", 0) + 1
                dialect = classify_dialect(path, self.rel(path), allowed[1]) if suffix in _DIALECT_SUFFIXES else None
                if dialect in PROFILE_DIALECTS:
                    self.dialect_files.setdefault(dialect, []).append(path)
                    continue
                if dialect in UNANALYZED_DIALECTS:
                    # AMPscript/SSJS is server-side code in an `.html` file: not analyzable HTML.
                    self.unsupported_files.append(self.rel(path))
                    self.unsupported_dialects[self.rel(path)] = dialect
                    continue
                if suffix in CODE_EXT:
                    # A vendored library or minified bundle is not the operator's source and cannot
                    # be fixed by them; analyzing it buries the findings that can. Counted as a
                    # walker-policy skip so the exclusion is disclosed, never silent.
                    if is_vendored_asset(path):
                        self._skip(path, "vendored_asset")
                        continue
                    if len(self.code_files) >= MAX_FILES:
                        self.truncated = True
                    else:
                        self.code_files.append(path)
                elif suffix in APEX_SUFFIXES and is_apex_source(self.root, self.rel(path), self._apex_context):
                    # #246: Salesforce Apex is analyzed by the salesforce-apex profile. Outside a
                    # Salesforce DX context `.cls` is a LaTeX class and stays out of the inventory.
                    if len(self.code_files) >= MAX_FILES:
                        self.truncated = True
                    else:
                        self.code_files.append(path)
                elif suffix in SOURCE_EXT:
                    self.unsupported_files.append(self.rel(path))

    def _probe_skipped_code(self, directory: Path) -> None:
        """Count (never read) analyzable-suffix files under a directory the walker pruned.

        A skipped `build/` or `vendor/` is usually exactly what its name says, but when it holds
        source the skip is a coverage hole, and the run must say so rather than read complete.
        Bounded per directory and per walk; does not follow symlinks, honors operator exclusions,
        prunes nested SKIP_DIRS (a `dist/node_modules` is third-party either way) and never enters
        `.local`. Names are counted, contents are never opened.
        """
        try:
            rel = directory.relative_to(self.root).as_posix()
        except ValueError:
            return
        if self._excluded(rel) or directory.is_symlink():
            return
        if self._skipped_code_budget <= 0:
            self.skipped_code_probe_exhausted = True
            return
        limit = min(SKIPPED_CODE_PROBE_ENTRIES, self._skipped_code_budget)
        count = visited = 0
        truncated = False
        for current, subdirs, files in os.walk(directory, topdown=True, followlinks=False,
                                               onerror=lambda _error: None):
            here = Path(current)
            subdirs[:] = [name for name in sorted(subdirs)
                          if name.casefold() != ".local" and name not in SKIP_DIRS
                          and not (here / name).is_symlink()
                          and not self._excluded((here / name).relative_to(self.root).as_posix())]
            for name in files:
                if visited >= limit:
                    truncated = True
                    break
                visited += 1
                if Path(name).suffix.lower() in CODE_EXT:
                    count += 1
            if truncated:
                break
        self._skipped_code_budget -= visited
        if count:
            self.skipped_code_files += count
            self.skipped_code_dir_count += 1
            if len(self.skipped_code_dirs) < MAX_SKIPPED_CODE_DIRS:
                self.skipped_code_dirs.append({"path": rel + "/", "code_files": count,
                                               "count_truncated": truncated})

    def _scope_dirs(self) -> set[str]:
        """Scope entries that select a DIRECTORY: spelled with a trailing `/`, or naming one."""
        dirs = set(self._scope_dirs_spelled)
        for entry in self.scope or ():
            if entry in dirs:
                continue
            try:
                if (self.root / entry).is_dir():
                    dirs.add(entry)
            except OSError:
                continue
        return dirs

    def _apply_scope(self) -> None:
        """Keep the full inventory, then narrow what will actually be analyzed.

        An entry is a file path (exact match) or a DIRECTORY, which selects every walked code file
        below it. Directory matching is on whole path components — `src` selects `src/a.py`, never
        `src2/a.py` — and only over files the walker already selected, so a directory entry can
        never reach into a skipped, excluded, private or out-of-root tree. `--only src` used to be
        compared as a file name, matched nothing, and the run analyzed nothing.
        """
        self.all_code_files = list(self.code_files)
        if self.scope is None:
            return
        dirs = self._scope_selects = self._scope_dirs()
        whole_tree = "." in dirs
        kept, hit = [], set()
        for path in self.code_files:
            rel = self.rel(path)
            selected_by = [rel] if rel in self.scope else []
            if whole_tree:
                selected_by.append(".")
            parts = rel.split("/")
            selected_by += [ancestor for ancestor in ("/".join(parts[:i]) for i in range(1, len(parts)))
                            if ancestor in dirs]
            if selected_by:
                kept.append(path)
                hit.update(selected_by)
        self.scope_matched = sorted(self.rel(p) for p in kept)
        # A requested path that selected nothing the walker kept (excluded, generated, unsupported
        # suffix, empty directory, nonexistent, or outside the root) is a SCOPE MISS, not an empty
        # clean result. The caller must be able to tell "analyzed and found nothing" from "never
        # looked". Per entry: a directory that selected one file is not missed.
        self.scope_missed = sorted(self.scope - hit)
        self.code_files = kept

    def in_scope(self, rel: str) -> bool:
        """Is this repo-relative path part of the selection (every path, without `only`)?"""
        if self.scope is None or rel in self.scope or "." in self._scope_selects:
            return True
        parts = rel.split("/")
        return any("/".join(parts[:i]) in self._scope_selects for i in range(1, len(parts)))

    def read_error(self, path: Path) -> str | None:
        """Why `text(path)` returned nothing ("byte_budget_exceeded", "oversized", …); None after a real read."""
        rel = self.rel(path)
        return next((name for name in ("byte_budget_exceeded", "oversized", "unreadable") if rel in getattr(self, name)), None)

    def whole_tree(self) -> "RepoContext | WholeTree":
        """This reader with every code file in it, for evidence that lives outside the selection."""
        if self.scope is None:
            return self
        if self._whole_tree is None:
            self._whole_tree = WholeTree(self)
        return self._whole_tree

    def rel(self, path: Path) -> str:
        relative = self._relative_files.get(path)
        if relative is not None:
            return relative
        key = str(path)
        relative = self._rel_text.get(key)
        if relative is None:
            try:
                relative = Path(path).relative_to(self.root).as_posix()
            except ValueError:
                relative = key
            self._rel_text[key] = relative
        return relative

    def is_gitignored(self, rel: str) -> bool:
        """Does git IGNORE this repo-relative path? Cached; one `git check-ignore` per context.

        A gitignored `.env` is a developer's LOCAL file — it was never committed, so a credential in
        it is not a repo leak and reporting it is noise on almost every repo that exists. A tracked
        `.env` is the opposite: it is in the repository, for everyone, forever. The distinction is
        the difference between a true positive and an FP on nearly every Node project, so it is
        worth the single subprocess. Fails OPEN (returns False, i.e. "treat as committed") when git
        is absent or this is not a repo: over-reporting a secret is the safe direction."""
        if self._gitignored is None:
            self._gitignored = set()
            candidates = sorted({self.rel(p) for p in self.all_code_files or self.code_files}
                                | {self.rel(p) for p in self.glob("**/.env*", limit=200)})
            if candidates and shutil.which("git"):
                try:
                    from .. import git_read
                    proc = git_read.run(self.root, "-c", "core.quotePath=false",
                                        "check-ignore", "--stdin", "-z",
                                        input="\0".join(candidates) + "\0", timeout=30)
                    self._gitignored = {ln for ln in proc.stdout.split("\0") if ln}
                except Exception:
                    self._gitignored = set()
        return (rel or "").replace("\\", "/") in self._gitignored

    def _open_file(self, resolved: Path, expected: os.stat_result) -> int:
        """Open a validated regular file, anchoring each component on POSIX.

        Resolve first to permit safe file symlinks, then open the resolved path
        with O_NOFOLLOW on every component. A renamed parent or swapped alias
        therefore cannot redirect a read outside the selected root. This is not
        a snapshot: concurrent writes to the same inode can still change bytes.
        Platforms without dir_fd/O_NOFOLLOW use identity checks and require a
        stable checkout during the scan for equivalent containment guarantees.
        """
        flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
        anchored = (os.open in os.supports_dir_fd and hasattr(os, "O_NOFOLLOW")
                    and hasattr(os, "O_DIRECTORY"))
        if anchored:
            directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
            directory_fd = os.open(self._resolved_root, directory_flags)
            try:
                if self._identity(os.fstat(directory_fd)) != self._root_identity:
                    raise OSError("scan root changed during read")
                parts = resolved.relative_to(self._resolved_root).parts
                for component in parts[:-1]:
                    next_fd = os.open(component, directory_flags, dir_fd=directory_fd)
                    os.close(directory_fd)
                    directory_fd = next_fd
                fd = os.open(parts[-1], flags | os.O_NOFOLLOW, dir_fd=directory_fd)
            finally:
                os.close(directory_fd)
        else:
            fd = os.open(resolved, flags)
        try:
            actual = os.fstat(fd)
            if not stat.S_ISREG(actual.st_mode) or self._identity(actual) != self._identity(expected):
                raise OSError("file changed during read")
            if not anchored and resolved.resolve(strict=True) != resolved:
                raise OSError("file path changed during read")
            return fd
        except BaseException:
            os.close(fd)
            raise

    def text(self, path: Path, *, max_bytes: int | None = None) -> str:
        allowed = self._allowed(path)
        if allowed is None:
            return ""
        path, resolved, info = allowed
        if is_data_file(resolved):
            return self._data_text(path, resolved, info, max_bytes)
        # Custom readers may tighten the shared limit, never relax it.
        cap = max(0, min(MAX_BYTES if max_bytes is None else max_bytes, MAX_BYTES))
        key = (resolved, cap)
        if key not in self._text:
            reason, content = None, None
            try:
                if info.st_size > cap:
                    reason = "oversized"
                elif info.st_size > self.source_bytes_limit - self.cached_source_bytes:
                    reason = "byte_budget_exceeded"
                else:
                    remaining = self.source_bytes_limit - self.cached_source_bytes
                    with os.fdopen(self._open_file(resolved, info), "rb") as stream:
                        content = stream.read(min(cap, remaining) + 1)
                    if len(content) > cap:
                        reason = "oversized"
                    elif len(content) > remaining:
                        reason = "byte_budget_exceeded"
                if reason:
                    self._text[key] = ""
                    self._text_metadata[key] = {"error": reason}
                else:
                    self._text[key] = content.decode("utf-8", errors="ignore")
                    self._text_metadata[key] = {"sha256": hashlib.sha256(content).hexdigest(), "bytes": len(content)}
                    self.cached_source_bytes += len(content)
                if reason == "byte_budget_exceeded":
                    self.budget_shortfall["source"] += info.st_size
            except (OSError, ValueError):
                self._text[key] = ""
                self._text_metadata[key] = {"error": "unreadable"}
        # Cache sharing must not erase lexical inputs from the analyzed digest.
        # Empty successful files have a hash; cached failures never fabricate one.
        metadata = self._text_metadata[key]
        if "sha256" in metadata:
            self.input_hashes[self.rel(path)] = metadata["sha256"]
        else:
            reason = metadata["error"]
            failures = getattr(self, reason)
            if self.rel(path) not in failures:
                failures.append(self.rel(path))
            self._skip(path, reason)
        return self._text[key]

    def _data_text(self, path: Path, resolved: Path, info, max_bytes: int | None) -> str:
        """A lockfile or `.sql` file: own per-file cap and budget; large ones are not cached."""
        cap = max(0, min(MAX_DATA_FILE_BYTES if max_bytes is None else max_bytes, MAX_DATA_FILE_BYTES))
        key = (resolved, cap)
        if key in self._text:
            content_text = self._text[key]
        else:
            reason, content_text, content = None, "", None
            try:
                if info.st_size > cap:
                    reason = "oversized"
                elif info.st_size > self.data_bytes_limit - self.data_bytes_read:
                    reason = "byte_budget_exceeded"
                else:
                    with os.fdopen(self._open_file(resolved, info), "rb") as stream:
                        content = stream.read(cap + 1)
                    if len(content) > cap:
                        reason = "oversized"
            except (OSError, ValueError):
                reason = "unreadable"
            if reason:
                self._text[key] = ""
                self._text_metadata[key] = {"error": reason}
                if reason == "byte_budget_exceeded":
                    self.budget_shortfall["data"] += info.st_size
            else:
                if key not in self._text_metadata:  # a re-read of an uncached large file is not charged twice
                    self.data_bytes_read += len(content)
                content_text = content.decode("utf-8", errors="ignore")
                self._text_metadata[key] = {"sha256": hashlib.sha256(content).hexdigest(), "bytes": len(content)}
                if len(content) <= DATA_CACHE_BYTES:
                    self._text[key] = content_text
        metadata = self._text_metadata[key]
        if "sha256" in metadata:
            self.input_hashes[self.rel(path)] = metadata["sha256"]
        else:
            failures = getattr(self, metadata["error"])
            if self.rel(path) not in failures:
                failures.append(self.rel(path))
            self._skip(path, metadata["error"])
        return content_text

    def iter_code(self):
        """Yield (path, relpath, text) for every selected code file (honors the analysis scope)."""
        for path in self.code_files:
            yield path, self.rel(path), self.text(path)

    def iter_all_code(self, suffixes: tuple = ()):
        """Yield (path, relpath, text) over the WHOLE tree, ignoring the analysis scope.

        For CLASSIFICATION probes only — the ones that decide which stack/frameworks a repo has and
        therefore which detectors run. Scoping those would let a scoped run of one file silently
        change the detected stack. Pass `suffixes` to keep the cost proportionate: a probe that only
        applies to TS/JS must not read every Python file in the tree to answer."""
        for path in (self.all_code_files or self.code_files):
            if suffixes and path.suffix.lower() not in suffixes:
                continue
            yield path, self.rel(path), self.text(path)

    def manifest(self, name: str) -> str:
        return self.text(self.root / name)

    def _name_candidates(self, name_pattern: str) -> list[Path]:
        """Inventory files whose NAME can match the last component of a pattern, in walk order.

        A pattern is tried against each distinct file name once, instead of against every path.
        """
        if name_pattern == "**":
            return list(self._files)
        while self._name_indexed < len(self._files):
            path = self._files[self._name_indexed]
            self._name_index.setdefault(path.name, []).append((self._name_indexed, path))
            self._name_indexed += 1
        rows = []
        for name, paths in self._name_index.items():
            if fnmatch.fnmatchcase(name, name_pattern):
                rows += paths
        return [path for _index, path in sorted(rows, key=lambda row: row[0])]

    def glob(self, pattern: str, limit: int = 2000) -> list[Path]:
        """Recursive file glob over the shared, policy-filtered inventory.

        limit=1 is an existence predicate used by stack detection, so additional
        matches do not represent lost analysis. Larger caps record truncation.
        """
        if limit <= 0:
            return []
        out = []
        for path in self._name_candidates(pattern.rsplit("/", 1)[-1]):
            relative = self._relative_files.get(path)
            if not _glob_matches(Path(relative) if relative is not None else path.relative_to(self.root), pattern):
                continue
            if self._allowed(path, traversal=True) is None:
                continue
            if len(out) >= limit:
                cap = {"pattern": pattern, "limit": limit}
                if limit > 1 and cap not in self.glob_truncated:
                    self.glob_truncated.append(cap)
                break
            out.append(path)
        return out

    def extension_manifests(self) -> list[Path]:
        """Every `manifest.json` that declares `manifest_version` (a WebExtension), shallowest first.

        A classification probe, so it must not stop at a count: a capped glob made a repository
        with many ordinary web-app manifests report `glob_limit` and could miss the extension one
        (#227). The candidates come from the in-memory inventory; each is screened with one bounded
        raw read that bypasses the shared source-byte budget, so screening hundreds of small JSON
        files cannot turn into `byte_budget_exceeded`. Only the matches are read through `text()`.
        """
        if self._extension_manifests is not None:
            return list(self._extension_manifests)
        candidates = sorted((path for path in self._files if path.name == "manifest.json"),
                            key=lambda path: (self.rel(path).count("/"), str(path)))
        found = []
        for path in candidates:
            allowed = self._allowed(path, traversal=True)
            if allowed is None:
                continue
            _, resolved, info = allowed
            if info.st_size > MANIFEST_SCREEN_BYTES:
                continue
            try:
                with os.fdopen(self._open_file(resolved, info), "rb") as stream:
                    head = stream.read(MANIFEST_SCREEN_BYTES)
            except OSError:
                continue
            if b'"manifest_version"' in head:
                found.append(path)
        self._extension_manifests = found
        return list(found)

    def exists(self, *names: str | Path) -> bool:
        return any(
            self._allowed(n if isinstance(n, Path) and n.is_absolute() else self.root / n) is not None
            for n in names
        )


def read_artifact(path: Path, max_bytes: int = 16 * 1024 * 1024) -> str:
    """Read an explicitly selected artifact as bounded regular UTF-8 data.

    Artifact inputs have their own selected directory scope and a larger cap
    than source files; they must never be used for implicit target discovery.
    """
    path = Path(path).absolute()
    ctx = RepoContext(path.parent, walk=False)
    allowed = ctx._allowed(path)
    if allowed is None:
        raise ValueError("artifact must be a readable regular file within its selected directory")
    _, resolved, info = allowed
    if info.st_size > max_bytes:
        raise ValueError("artifact exceeds the byte limit")
    with os.fdopen(ctx._open_file(resolved, info), "rb") as stream:
        content = stream.read(max_bytes + 1)
    if len(content) > max_bytes:
        raise ValueError("artifact exceeds the byte limit")
    return content.decode("utf-8")


class WholeTree:
    """A narrowed `RepoContext` with the narrowing removed: same reader, limits, records and policy.

    `--only` narrows what is REPORTED. A check that says something is absent (no auth guard, no
    signature check) must still read where it would be, or the narrowed run invents findings that a
    full run does not have. Such checks iterate this view, then report on the selection.
    """

    def __init__(self, context: RepoContext):
        self._context = context
        self.code_files = list(context.all_code_files)

    def __getattr__(self, name):
        return getattr(self._context, name)

    def iter_code(self):
        for path in self.code_files:
            yield path, self.rel(path), self.text(path)


class Extractor:
    """Base class. Subclasses set `name`/`category` and implement extract()."""

    name: str = "extractor"
    category: str = "misc"
    # True when a finding depends on what the REST of the repository holds: "no CSP anywhere", "this
    # masker has no caller". Such an extractor reads the whole tree even with `--only`, and the ledger
    # then keeps the findings of the selection (see scoping.narrow). From a slice it would invent them.
    reads_whole_tree: bool = False

    def extract(self, ctx: RepoContext, facts: dict) -> dict:  # pragma: no cover
        """Return this extractor's slice of FACTS. `facts` holds prior extractors'
        results (stack runs first), so later extractors can branch on them."""
        raise NotImplementedError


# --- Documentation / example / placeholder tiering -------------------------------------------
# ONE definition of "this file exists to hold fake values", shared by the scanner-normalization
# pipeline (scanners._is_doc_or_example) and the recon extractors. They had DRIFTED: scanner
# secrets got a four-tier demotion (doc/example, gitignored-local, test-fixture, generic-entropy)
# while extractor secrets got only `is_test_file`, so an AppSync `da2-` key in `.env.example` —
# an extractor-only detector — stayed HIGH while the same file's gitleaks hits were LOW.
# A `.example`/`.sample` file is a DISTINCT tier from a test fixture: a fixture MIGHT hold a real
# key pasted by mistake, but a `.example` file's entire purpose is to be committed with fake
# values. Demote, annotate, never drop — a real key CAN be pasted into one.
_DOC_EXT = (".md", ".mdx", ".markdown", ".rst", ".txt", ".adoc")
_DOC_DIR_MARKERS = ("/docs/", "/doc/", "/examples/", "/example/", "/samples/", "/sample/", "/.github/")
# …but NOT these: a hardcoded token in a GitHub Actions workflow is live in CI (one of the highest-
# yield real-world leaks), and a dependency manifest can carry an index URL with embedded credentials.
_NEVER_DOC = ("/.github/workflows/", "/requirements", "/pipfile", "/poetry.lock")
_DOC_NAME_PREFIX = ("readme", "changelog", "contributing", "license", "authors", "history", "notice")
# Suffix/infix markers for "template meant to be copied and filled in".
_EXAMPLE_SUFFIX = (".example", ".sample", ".dist", ".template", ".tmpl")


def is_example_file(rel: str) -> bool:
    """True for a file whose PURPOSE is to carry placeholder values — `.env.example`, `config.sample.yml`,
    `settings.dist.ini`. Narrower than `is_doc_or_example`: this is the strongest placeholder signal
    there is, because the naming convention is what tells a human to copy-and-fill it."""
    base = ("/" + (rel or "").replace("\\", "/").lower().lstrip("/")).rsplit("/", 1)[-1]
    return any(re.search(rf"{re.escape(s)}(?:\.|$)", base) for s in _EXAMPLE_SUFFIX)


def is_doc_or_example(rel: str) -> bool:
    """True for documentation, examples/ and `*.example`-style template files. Secrets matched here
    are overwhelmingly placeholders (`Bearer <token>` in a README, a value in `.env.example`)."""
    p = "/" + role_path(rel).lower().lstrip("/")
    if any(m in p for m in _NEVER_DOC):
        return False
    base = p.rsplit("/", 1)[-1]
    return (p.endswith(_DOC_EXT)
            or any(m in p for m in _DOC_DIR_MARKERS)
            or any(base.startswith(m) for m in _DOC_NAME_PREFIX)
            or is_example_file(rel))


# Values that ANNOUNCE themselves as fake. Checked on the matched VALUE, independently of the file:
# `da2-xxxxxxxxxxxxxxxxxxxxxxxxxx` is a placeholder wherever it appears, and a real key never looks
# like this. Deliberately conservative — every pattern here is one a credential generator cannot
# plausibly emit, so a true positive is never silenced by accident.
_PLACEHOLDER_WORDS = re.compile(
    r"your[-_]?(?:api|key|token|secret|password|value|here)|replace[-_]?me|changeme|change[-_]me|"
    r"placeholder|example[-_]?(?:key|token|secret|value)|dummy|fake[-_]?(?:key|token|secret)|"
    r"insert[-_]?(?:key|token|here)|todo|xxx+|<[^>]{2,40}>|\.\.\.|s3cr3t|notarealkey|"
    r"abcdef(?:0123|ghij)|deadbeef|0123456789abcdef", re.I)
# A run of ≥6 identical characters (xxxxxx, 000000, aaaaaa) — the universal "fill this in" shape.
_PLACEHOLDER_RUN = re.compile(r"(.)\1{5,}")


def is_placeholder_value(value: str) -> bool:
    """True when the matched secret VALUE is self-evidently a fill-me-in placeholder.

    Complements `is_example_file`: together they are the two independent signals that a secret-shaped
    match is not a credential. Either alone is enough to demote; neither is ever enough to DROP —
    a real key pasted into an example file is exactly the mistake this tool exists to catch."""
    v = (value or "").strip()
    if not v or len(v) < 4:
        return False
    return bool(_PLACEHOLDER_RUN.search(v) or _PLACEHOLDER_WORDS.search(v))
