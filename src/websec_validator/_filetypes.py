"""Shared source and analyzable file suffix tables with zero heavy imports."""

from __future__ import annotations

from pathlib import Path

CODE_EXT = {
    ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".py", ".go", ".rb",
    ".java", ".php", ".cs", ".rs", ".kt", ".kts", ".swift", ".m", ".mm",
    ".c", ".h", ".cpp", ".hpp", ".prisma", ".vue", ".svelte", ".mts", ".cts",
    ".html", ".htm", ".jinja", ".jinja2", ".j2",
    ".graphql", ".gql", ".vtl",
}

GATE_CONFIG_SUFFIXES = {
    ".sql", ".tf", ".tfvars", ".hcl", ".yml", ".yaml", ".json", ".toml",
    ".env", ".sh", ".bash", ".zsh", ".xml", ".astro",
    ".cls", ".trigger", ".page", ".component",
}

GATE_CODE_SUFFIXES = CODE_EXT | GATE_CONFIG_SUFFIXES

AGENT_HOOK_SUFFIXES = (CODE_EXT | GATE_CONFIG_SUFFIXES) - {".json"}

ANALYZABLE_FILENAMES = {
    ".env", "dockerfile", "package.json", "composer.json", "requirements.txt",
}


def is_analyzable_path(path: str | Path, *, include_json: bool = True) -> bool:
    """Return True if at least one recon extractor or gate scanner reads this file."""
    p = Path(path)
    name = p.name.lower()
    suffix = p.suffix.lower()
    if name == ".env" or name.startswith(".env.") or name in ANALYZABLE_FILENAMES:
        return True
    allowed = GATE_CODE_SUFFIXES if include_json else AGENT_HOOK_SUFFIXES
    return suffix in allowed
