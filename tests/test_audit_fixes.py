"""Regression tests for security boundaries, bug fixes, zero import cycles, and additive detectors."""
from __future__ import annotations

import ast
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
sys.path.insert(0, str(SRC))

from websec_validator import (  # noqa: E402
    attest,
    dast_predict,
    diffscope,
    dynamic,
    feedback,
    findings,
    formats,
    fpfilter,
    init_scope,
    mcp_server,
    output,
)
from websec_validator.extractors import routes  # noqa: E402
from websec_validator.extractors.base import RepoContext  # noqa: E402
from websec_validator.extractors.surface import SINKS, SurfaceExtractor  # noqa: E402
from websec_validator.extractors.transport_security import TransportSecurityExtractor  # noqa: E402


def _make_repo(tmp: str, files: dict[str, str]) -> Path:
    root = Path(tmp)
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    return root


class SecurityBoundaryRegressionTests(unittest.TestCase):
    def test_diffscope_rejects_option_like_refs(self):
        with tempfile.TemporaryDirectory() as td:
            err = diffscope.compute(Path(td), "--output=/tmp/evil")["error"]
            self.assertIsNotNone(err)

    def test_output_and_init_scope_block_traversal_and_symlinks(self):
        with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as outside:
            base = Path(td)
            with self.assertRaises((ValueError, OSError)):
                output.checked_path(base, "../escape.txt")
            target = Path(outside) / "secret.txt"
            target.write_text("x", encoding="utf-8")
            link = base / ".websec-ignore"
            link.symlink_to(target)
            with self.assertRaises((ValueError, OSError)):
                init_scope.write(base, {"entries": []}, force=True)

    def test_dynamic_and_mcp_enforce_scheme_and_loopback_boundaries(self):
        with self.assertRaises(ValueError):
            dynamic._validate_http_url("file:///etc/passwd")
        self.assertFalse(dynamic.is_localhost("http://printer.local:8080"))
        self.assertTrue(dynamic.is_localhost("http://0.0.0.0:8000"))

        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(ValueError):
                mcp_server.make_http_server(host="box.local", token="tok", allowed_roots=[td])


class PipelineContractFixTests(unittest.TestCase):
    def test_sarif_kind_uri_and_execution_successful_types(self):
        ledger = {
            "total": 1,
            "findings": [{
                "title": "Info check",
                "severity": "INFO",
                "confidence": "LOW",
                "attack_class": "missing-csp",
                "location": "C:/my project/app.cs",
                "line": 7,
                "evidence": [{"detail": "info detail"}],
            }],
        }
        sarif = formats.to_sarif(ledger, {"target": "."}, tool_version="0.26.0")
        run = sarif["runs"][0]
        res = run["results"][0]
        self.assertEqual(res["kind"], "informational")
        uri = res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        self.assertIn("C:/", uri)
        self.assertNotIn("C%3A", uri)
        self.assertIs(type(run["invocations"][0]["executionSuccessful"]), bool)

    def test_fpfilter_exempts_cve_in_requirements_and_uses_location(self):
        self.assertFalse(fpfilter.evaluate({"attack_class": "cve", "location": "requirements.txt:4"})[0])
        self.assertTrue(fpfilter.evaluate({"attack_class": "missing-csp", "location": "README.md:4"})[0])

    def test_dast_predict_uses_graphql_endpoints_and_introspection(self):
        pred = dast_predict.predict(
            {"graphql": {"present": True, "endpoints": ["/graphql"], "introspection": "likely-enabled"}},
            {"findings": []},
        )
        self.assertTrue(any(r.get("attack_class") == "graphql" for r in pred.get("predicted", [])))

    def test_attest_omits_unobserved_claims_and_empty_digest(self):
        with tempfile.TemporaryDirectory() as td:
            att = attest.build(Path(td))
            for ctrl in att["controls"]:
                self.assertFalse(any("detector_revision" in item for item in ctrl["websec_evidence"]))
            stmt = attest.to_in_toto(att)
            self.assertNotIn("digest", stmt["subject"][0])

    def test_feedback_extension_strips_location_line_suffix(self):
        self.assertEqual(feedback.redact({"fingerprint": "a" * 16, "location": "src/app.py:42"})["file_extension"], ".py")


class ImportArchitectureTests(unittest.TestCase):
    def test_zero_circular_import_sccs(self):
        pkg_root = SRC / "websec_validator"
        modules: dict[str, set[str]] = {}

        def _mod_name(path: Path) -> str:
            rel = path.relative_to(SRC).with_suffix("")
            parts = list(rel.parts)
            if parts[-1] == "__init__":
                parts = parts[:-1]
            return ".".join(parts)

        known = {_mod_name(p) for p in pkg_root.rglob("*.py") if "templates" not in p.parts}
        for path in pkg_root.rglob("*.py"):
            if "templates" in path.parts:
                continue
            mod = _mod_name(path)
            pkg = mod if path.name == "__init__.py" else mod.rsplit(".", 1)[0]
            tree = ast.parse(path.read_text(encoding="utf-8"))
            deps: set[str] = set()
            for node in tree.body:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    continue
                if isinstance(node, ast.If) and isinstance(node.test, ast.Name) and node.test.id == "TYPE_CHECKING":
                    continue
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Import):
                        for alias in sub.names:
                            if alias.name in known and alias.name != mod:
                                deps.add(alias.name)
                    elif isinstance(sub, ast.ImportFrom):
                        if sub.level:
                            base = pkg.split(".")
                            up = sub.level - 1
                            prefix = ".".join(base[: len(base) - up]) if up < len(base) else ""
                            target = f"{prefix}.{sub.module}".strip(".") if sub.module else prefix
                        else:
                            target = sub.module or ""
                        if sub.module and target in known and target != mod:
                            deps.add(target)
                        for alias in sub.names:
                            cand = f"{target}.{alias.name}" if target else alias.name
                            if cand in known and cand != mod:
                                deps.add(cand)
                            elif sub.module is None and target in known and target != mod:
                                deps.add(target)
            modules[mod] = deps

        index = 0
        indices: dict[str, int] = {}
        lowlink: dict[str, int] = {}
        on_stack: set[str] = set()
        stack: list[str] = []
        sccs: list[list[str]] = []

        def _strongconnect(v: str) -> None:
            nonlocal index
            indices[v] = lowlink[v] = index
            index += 1
            stack.append(v)
            on_stack.add(v)
            for w in sorted(modules.get(v, ())):
                if w not in indices:
                    _strongconnect(w)
                    lowlink[v] = min(lowlink[v], lowlink[w])
                elif w in on_stack:
                    lowlink[v] = min(lowlink[v], indices[w])
            if lowlink[v] == indices[v]:
                comp = []
                while True:
                    w = stack.pop()
                    on_stack.remove(w)
                    comp.append(w)
                    if w == v:
                        break
                if len(comp) > 1:
                    sccs.append(sorted(comp))

        for m in sorted(modules):
            if m not in indices:
                _strongconnect(m)
        self.assertEqual(sccs, [], f"circular import cycles detected: {sccs}")


class AdditiveDetectorTests(unittest.TestCase):
    def test_disabled_tls_verification_positive_and_negative_controls(self):
        with tempfile.TemporaryDirectory() as td:
            root = _make_repo(td, {
                "src/node_env.js": 'process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";\n',
                "src/node_agent.ts": "const a = new https.Agent({ rejectUnauthorized: false });\n",
                "src/client.go": "cfg := &tls.Config{InsecureSkipVerify: true}\n",
                "src/py_http.py": "import requests\nrequests.get(url, verify=False)\n",
                "src/py_jwt_safe.py": "import jwt\njwt.decode(tok, key, algorithms=['HS256'], verify=False)\n",
                "src/comment_only.ts": "// rejectUnauthorized: false\nexport const ok = true;\n",
                "tests/tls.test.ts": "const a = { rejectUnauthorized: false };\n",
            })
            out = TransportSecurityExtractor().extract(RepoContext(root), {})
            tls_files = {f["file"] for f in out["findings"] if f["attack_class"] == "tls-verification"}
            self.assertEqual(tls_files, {
                "src/node_env.js",
                "src/node_agent.ts",
                "src/client.go",
                "src/py_http.py",
            })
            ledger = findings.build_ledger(
                {"target": str(root), "transport_security": out}, None,
            )
            tls_rows = [r for r in ledger["findings"] if r["attack_class"] == "tls-verification"]
            self.assertEqual(len(tls_rows), 4)
            self.assertTrue(all(r["confidence"] == "HIGH" and r["severity"] == "HIGH" for r in tls_rows))

    def test_prisma_and_drizzle_raw_sql_positive_and_negative_controls(self):
        self.assertEqual(len(SINKS), 17)
        with tempfile.TemporaryDirectory() as td:
            root = _make_repo(td, {
                "src/vuln.ts": (
                    "export async function q(req, prisma, db) {\n"
                    "  const userId = req.query.id;\n"
                    "  await prisma.$queryRawUnsafe(userId);\n"
                    "  await prisma.$executeRawUnsafe(`DELETE FROM items WHERE id = ${userId}`);\n"
                    "  await db.execute(sql.raw(userId));\n"
                    "}\n"
                ),
                "src/safe.ts": (
                    "export async function s(req, prisma, db) {\n"
                    "  const _ok = req.query.id;\n"
                    "  await prisma.$queryRawUnsafe('SELECT 1');\n"
                    "  await db.execute(sql.raw(`SELECT 1`));\n"
                    "}\n"
                ),
                "tests/raw.test.ts": "await prisma.$queryRawUnsafe(req.query.id);\n",
            })
            out = SurfaceExtractor().extract(
                RepoContext(root),
                {"stack": {"datastores": ["postgres"], "frameworks": ["express"]}, "routes": {"endpoints": []}},
            )
            sqli_files = out["sinks"].get("sql-injection", {}).get("files", [])
            self.assertIn("src/vuln.ts", sqli_files)
            self.assertNotIn("src/safe.ts", sqli_files)
            self.assertNotIn("tests/raw.test.ts", sqli_files)
            vuln_occ = [o for o in out["sink_occurrences"] if o["file"] == "src/vuln.ts" and o["sink_class"] == "sql-injection"]
            sinks = {o["sink"] for o in vuln_occ}
            self.assertTrue({".$queryRawUnsafe", ".$executeRawUnsafe", "sql.raw"}.issubset(sinks), sinks)

    def test_nextjs_use_server_actions_positive_and_negative_controls(self):
        with tempfile.TemporaryDirectory() as td:
            root = _make_repo(td, {
                "src/app/orders/actions.ts": (
                    "'use server'\n"
                    "export async function createOrder(fd: FormData) { return fetch('/internal'); }\n"
                    "export const deleteItem = async (id: string) => ({ ok: true });\n"
                ),
                "src/components/Button.tsx": (
                    "'use client'\n"
                    "export async function clicked() { return 1; }\n"
                ),
                "src/lib/helper.ts": "export async function formatData() { return 1; }\n",
                "tests/actions.test.ts": "'use server'\nexport async function fakeAction() {}\n",
                "scripts/seed.ts": "'use server'\nexport async function seedAction() {}\n",
            })
            with mock.patch.object(routes, "_noir_scan", return_value=None):
                out = routes.RoutesExtractor().extract(RepoContext(root), {"stack": {"frameworks": ["nextjs"]}})
            paths = {r["path"]: r for r in out["endpoints"]}
            self.assertIn("/_actions/orders/actions/createOrder", paths)
            self.assertIn("/_actions/orders/actions/deleteItem", paths)
            self.assertEqual(paths["/_actions/orders/actions/createOrder"]["method"], "POST")
            self.assertFalse(any("clicked" in p or "formatData" in p or "fakeAction" in p or "seedAction" in p for p in paths))


if __name__ == "__main__":
    unittest.main()
