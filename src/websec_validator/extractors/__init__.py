"""Extractor registry + the run_all driver.

Order matters: stack runs first (later extractors read facts['stack']), then the
surface/authz extractors. Adding a new dimension = drop a module here and append
it to REGISTRY — that's the whole extension model.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .agent_config import AgentConfigExtractor
from .auth import AuthExtractor
from .authz import AuthzExtractor
from .authz_dataflow import AuthzDataflowExtractor
from .base import MAX_FILES, Extractor, RepoContext
from .client_exposure import ClientExposureExtractor
from .client_integrity import ClientIntegrityExtractor
from .crypto_usage import CryptoUsageExtractor
from .dependencies import DependenciesExtractor
from .graphql import GraphQLExtractor
from .iac_ci import IacCiExtractor
from .integrations import IntegrationsExtractor
from .llm_security import LlmSecurityExtractor
from .pii_exposure import PiiExposureExtractor
from .policy_consistency import PolicyConsistencyExtractor
from .routes import RoutesExtractor, run_noir
from .schemas import SchemasExtractor
from .stack import StackExtractor
from .surface import SurfaceExtractor
from .syntax import with_derived_text_cache
from .tenant import TenantExtractor
from .transport_security import TransportSecurityExtractor
from .upload_security import UploadSecurityExtractor
from .webext import WebExtExtractor

# Order matters: stack first (others read facts['stack']); authz after routes
# (reads facts['routes']).
REGISTRY: list[Extractor] = [
    StackExtractor(),
    RoutesExtractor(),
    AuthExtractor(),
    AuthzExtractor(),
    TenantExtractor(),
    PolicyConsistencyExtractor(),
    SurfaceExtractor(),
    UploadSecurityExtractor(),
    SchemasExtractor(),
    IacCiExtractor(),
    ClientExposureExtractor(),
    ClientIntegrityExtractor(),
    TransportSecurityExtractor(),
    PiiExposureExtractor(),
    GraphQLExtractor(),
    IntegrationsExtractor(),
    LlmSecurityExtractor(),
    CryptoUsageExtractor(),
    AuthzDataflowExtractor(),
    WebExtExtractor(),
    # self-contained (reads .claude/.mcp.json directly off the root, no facts[] deps) → safe to run last.
    AgentConfigExtractor(),
    # self-contained (globs manifests/lockfiles directly, no facts[] deps) → order-independent.
    DependenciesExtractor(),
]


@with_derived_text_cache
def run_all(root: Path, version: str, excludes: list | None = None,
            include_fixtures: bool = False, *,
            expected_root: tuple[Path, int, int] | None = None,
            only: list | None = None) -> dict:
    """Walk the repo once, run every extractor, return the merged FACTS dict.

    `only` narrows which files are READ AND MATCHED (see RepoContext: the walk itself always covers
    the whole tree, so stack detection, ignore policy and fixture classification are unchanged).
    """
    ctx = RepoContext(root, excludes, include_fixtures=include_fixtures, expected_root=expected_root,
                      only=only)
    facts: dict = {
        "tool": "websec-validator",
        "schema_version": "2.0",   # lockstep with formats.SCHEMA_VERSION + schemas/facts.schema.json
        "version": version,
        "target": str(root.resolve()),
        "files_scanned": len(ctx.code_files),
        **({"analysis_scope": {"requested": ctx.scope_requested, "matched": ctx.scope_matched,
                               "missed": ctx.scope_missed, "tree_files": len(ctx.all_code_files),
                               "note": ("analysis was narrowed to these files; a MISSED path was never "
                                        "analyzed and its absence from the findings is not a clean "
                                        "result")}} if ctx.scope is not None else {}),
        # PARTIAL-scan guard: the walker stops at MAX_FILES (filesystem order), so on a very large
        # monorepo recon may miss files. Surface it loudly rather than implying full coverage.
        "files_truncated": bool(getattr(ctx, "truncated", False)),
        "file_cap": MAX_FILES,
    }
    outcomes = {}
    with ThreadPoolExecutor(max_workers=1) as background:      # leaving the block waits for Noir
        ctx.noir = background.submit(run_noir, ctx)
        for ext in REGISTRY:
            try:
                facts[ext.name] = ext.extract(ctx.whole_tree() if ext.reads_whole_tree else ctx, facts)
                outcomes[ext.name] = {"outcome": "error" if facts[ext.name].get("error") else "completed"}
            except Exception as e:  # one extractor must never sink the whole run
                facts[ext.name] = {"error": f"{type(e).__name__}: {e}"}
                outcomes[ext.name] = {"outcome": "error", "error": type(e).__name__}
    from .. import coverage, openapi
    try:
        facts["openapi"] = openapi.analyze(facts, root, context=ctx)
        unusable = facts["openapi"].get("unreadable")
        outcomes["openapi"] = {"outcome": "error" if unusable else "completed"}
        if unusable:
            outcomes["openapi"]["cause"] = ("; ".join(f"{row['file']}: {row['reason']}" for row in unusable[:5])
                                            + (f" (+{len(unusable) - 5} more)" if len(unusable) > 5 else ""))
    except Exception as e:
        facts["openapi"] = {"error": type(e).__name__}
        outcomes["openapi"] = {"outcome": "error", "error": type(e).__name__}
    facts["files_truncated"] = ctx.truncated
    facts["coverage"] = coverage.from_context(ctx, outcomes)
    coverage.add_profiles(facts)
    coverage.add_routes(facts)
    coverage.add_optional_rules(facts)
    try:
        from ..findings import load_suppressions
        ignore_patterns = list(load_suppressions(root, context=ctx))
    except (OSError, ValueError):
        ignore_patterns = []
    coverage.add_source_flow(facts, ignore_patterns)
    return facts
