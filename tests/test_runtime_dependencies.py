"""The installed package needs nothing but the Python standard library.

Probe and report templates under `templates/` are written out for the operator to run; they are not
imported by the tool, so they are outside this check.
"""
import ast
import sys
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "src" / "websec_validator"


def _top_level_imports(path: Path) -> set[str]:
    names = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            names.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            names.add(node.module.split(".")[0])
    return names


class RuntimeDependencies(unittest.TestCase):
    # @req specs/002-calibration-honesty-and-structural-coverage/spec.md#FR-014
    # @req specs/001-continuous-security-improvement/spec.md#FR-001
    def test_package_declares_no_runtime_dependencies(self):
        project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
        self.assertEqual(project.get("dependencies", []), [])

    # @req specs/002-calibration-honesty-and-structural-coverage/spec.md#FR-014
    # @req specs/001-continuous-security-improvement/spec.md#FR-001
    def test_every_runtime_import_is_stdlib_or_the_package_itself(self):
        foreign = {}
        for path in PACKAGE.rglob("*.py"):
            if "templates" in path.relative_to(PACKAGE).parts:
                continue
            for name in _top_level_imports(path) - set(sys.stdlib_module_names) - {"websec_validator"}:
                foreign.setdefault(name, []).append(str(path.relative_to(ROOT)))
        self.assertEqual(foreign, {}, "runtime code imports a module outside the standard library")

    def test_the_check_would_catch_a_third_party_import(self):
        # Negative control: the import walker must see a non-stdlib module when one is present.
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            probe = Path(tmp) / "m.py"
            probe.write_text("import json\nfrom numpy import array\nimport requests.adapters\n")
            self.assertEqual(_top_level_imports(probe) - set(sys.stdlib_module_names), {"numpy", "requests"})


if __name__ == "__main__":
    unittest.main()
