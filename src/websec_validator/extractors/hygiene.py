"""Driver for the source-hygiene leads (#261–#268). Hosted by `SurfaceExtractor`.

Reads each analysable file at most once for these checks (the context caches file text), keeps a
whole-tree index for the checks that need a second file (a singleton builder bean, a write route, an
analytics tag, an audit-sink class) and the analysis scope for where a finding may be reported.
"""
from __future__ import annotations

import posixpath
import re

from . import hygiene_code as code
from . import hygiene_k8s as k8s
from . import hygiene_policy as policy
from . import hygiene_web as web
from .base import is_test_file

_SUFFIXES = tuple(sorted(code.BRACE | code.PYTHON | {".html", ".htm", ".vue", ".svelte", ".jinja", ".jinja2", ".j2"}))
_CONFIG_GLOBS = ("**/application*.yml", "**/application*.yaml", "**/application*.properties",
                 "**/bootstrap*.yml", "**/bootstrap*.yaml", "**/bootstrap*.properties")


def _app_root(ctx, rel: str) -> str:
    """Nearest directory (repo-relative, "" for the root) holding a package.json or pyproject."""
    directory = posixpath.dirname(rel.replace("\\", "/"))
    while directory:
        if any((ctx.root / directory / name).is_file() for name in ("package.json", "pyproject.toml")):
            return directory
        directory = posixpath.dirname(directory)
    return ""


def run(ctx, facts: dict) -> dict:
    errors: list[str] = []
    fixtures = bool(getattr(ctx, "include_fixtures", False))
    scoped_rels = {rel for _p, rel, _t in ctx.iter_code()}
    everything, scoped, plain = [], [], []
    for path, rel, text in ctx.iter_all_code(_SUFFIXES):
        if not fixtures and is_test_file(rel):
            continue
        suffix = path.suffix.lower()
        prepared = code._source(ctx, path, rel, text)
        if prepared is None:
            continue
        clean, masked = prepared
        plain.append((rel, clean))
        if suffix in code.BRACE or suffix in code.PYTHON:
            row = (rel, clean, masked, suffix)
            everything.append(row)
            if rel in scoped_rels:
                scoped.append(row)
    config_files = []
    for pattern in _CONFIG_GLOBS:
        for path in ctx.glob(pattern):
            rel = ctx.rel(path)
            if (not fixtures and is_test_file(rel)) or (config_files and any(rel == r for r, _t in config_files)):
                continue
            if ctx.scope is not None and rel not in ctx.scope:
                continue   # a narrowed run reports only the files it was asked about
            text = ctx.text(path)
            if text and len(text) <= code.MAX_FILE_CHARS:
                config_files.append((rel, text))
    findings: list[dict] = []
    manifests: list[tuple[str, str]] = []
    for pattern in ("**/*.yaml", "**/*.yml"):
        for path in ctx.glob(pattern, limit=3000):
            rel = ctx.rel(path)
            if (not fixtures and is_test_file(rel)) or (ctx.scope is not None and rel not in ctx.scope):
                continue
            text = ctx.text(path)
            if text and len(text) <= code.MAX_FILE_CHARS and re.search(r"(?m)^kind:\s*\w+", text) and "apiVersion" in text:
                manifests.append((rel, text))
    k8s_present = any(re.search(r"(?m)^kind:\s*(?:Deployment|StatefulSet|DaemonSet|Ingress|NetworkPolicy)\b", t) for _r, t in manifests)
    try:
        findings += k8s.scan(manifests)
    except Exception as exc:
        errors.append(f"k8s: {type(exc).__name__}: {exc}")
    try:
        findings += policy.scan(ctx, scoped, everything, config_files, facts, k8s_present)
    except Exception as exc:
        errors.append(f"hygiene_policy: {type(exc).__name__}: {exc}")
    try:
        findings += code.scan(ctx, scoped, everything, config_files)
    except Exception as exc:  # one detector family must never sink the surface extractor
        errors.append(f"hygiene_code: {type(exc).__name__}: {exc}")
    try:
        leaks = web.analytics_url_leak(plain, lambda rel: _app_root(ctx, rel))
        findings += [row for row in leaks if ctx.scope is None or row["file"] in ctx.scope]
    except Exception as exc:
        errors.append(f"analytics_url_leak: {type(exc).__name__}: {exc}")
    audit = {"configured": False, "note": "audit rule not configured: add an `audit` block to .websec.json "
                                          "(sinks + entities) to enable the mutation-without-audit check"}
    try:
        config, problem = web.load_audit_config(ctx)
        if problem:
            errors.append(problem)
            audit = {"configured": False, "note": f"audit rule not configured: {problem}"}
        elif config:
            jvm = [(rel, clean, masked) for rel, clean, masked, suffix in scoped if suffix in code.JVM]
            everyone = [(rel, clean, masked) for rel, clean, masked, suffix in everything if suffix in code.JVM]
            sql_text = "\n".join(ctx.text(path).lower()[:400_000] for path in ctx.glob("**/*.sql", limit=300))[:2_000_000]
            rows, checked = web.audit_coverage(jvm, config, everyone, sql_text)
            findings += rows
            audit = {"configured": True, "sinks": config["sinks"], "entities": [e["name"] for e in config["entities"]],
                     "handlers_checked": checked, "languages": ["java", "kotlin"], "destructive": config["destructive"],
                     "note": "only Java and Kotlin Spring handlers are analyzed; other languages are not covered"}
    except Exception as exc:
        errors.append(f"audit_coverage: {type(exc).__name__}: {exc}")
    return {"findings": findings, "audit_rule": audit, "errors": errors,
            "note": f"{len(findings)} source-hygiene lead(s): shared client builders, stored-URL fetches, "
                    "allowlist bypasses, optional tenant filters, fail-open token filters, secret defaults, "
                    "analytics URL leaks and unaudited mutations. Each is a review lead with its own caveat."}
