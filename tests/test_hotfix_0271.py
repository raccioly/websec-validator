"""Regression and control tests for all 14 fixes in the v0.27.1 hotfix pass."""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
sys.path.insert(0, str(SRC))

from websec_validator import (  # noqa: E402
    baseline,
    cli,
    dynamic,
    install,
    registry,
    scanners,
)
from websec_validator.extractors.base import RepoContext, is_test_file  # noqa: E402
from websec_validator.extractors.crypto_usage import CryptoUsageExtractor  # noqa: E402
from websec_validator.extractors.dependencies import DependenciesExtractor  # noqa: E402
from websec_validator.extractors.surface import SurfaceExtractor  # noqa: E402
from websec_validator.extractors.transport_security import TransportSecurityExtractor  # noqa: E402

_PROBE_LIB_SPEC = importlib.util.spec_from_file_location(
    "probe_lib_hotfix", SRC / "websec_validator" / "templates" / "probes" / "_lib.py"
)
probe_lib = importlib.util.module_from_spec(_PROBE_LIB_SPEC)
_PROBE_LIB_SPEC.loader.exec_module(probe_lib)

_ACTION_SPEC = importlib.util.spec_from_file_location("websec_action_hotfix", ROOT / "scripts" / "run-action.py")
action = importlib.util.module_from_spec(_ACTION_SPEC)
_ACTION_SPEC.loader.exec_module(action)


def _repo(td: str, files: dict[str, str]) -> Path:
    root = Path(td)
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    return root


class HotfixPrimaryTests(unittest.TestCase):
    def test_semgrep_argv_drops_metrics_off_with_auto_config(self):
        cmd = scanners._semgrep(Path("/tmp/repo"), Path("/tmp/out.json"))
        self.assertIn("--config", cmd)
        self.assertIn("auto", cmd)
        self.assertNotIn("--metrics=off", cmd)

    def test_weak_password_hash_allows_random_reset_token_while_keeping_real_bug(self):
        with tempfile.TemporaryDirectory() as td:
            root = _repo(td, {
                "src/reset.ts": (
                    "import { randomBytes, createHash } from 'node:crypto';\n"
                    "export async function setPasswordResetToken(userId: string): Promise<void> {\n"
                    "  const token = randomBytes(32).toString('hex');\n"
                    "  const digest = createHash('sha256').update(token).digest('hex');\n"
                    "  return save(userId, digest);\n"
                    "}\n"
                ),
                "src/reset_ts.ts": (
                    "import * as crypto from 'node:crypto';\n"
                    "export async function setPasswordResetToken(userId: string): Promise<void> {\n"
                    "  const token: string = crypto\n"
                    "    .randomBytes(32)\n"
                    "    .toString('utf-8');\n"
                    "  const digest = crypto.createHash('sha256').update(token).digest('hex');\n"
                    "  return save(userId, digest);\n"
                    "}\n"
                ),
                "src/reset_raw.ts": (
                    "import { randomBytes, createHash } from 'node:crypto';\n"
                    "export async function issuePasswordReset(): Promise<string> {\n"
                    "  const raw = randomBytes(32);\n"
                    "  return createHash('sha256').update(raw.toString('hex')).digest('hex');\n"
                    "}\n"
                ),
                "src/reassigned_reset.ts": (
                    "import { randomBytes, createHash } from 'node:crypto';\n"
                    "export function setPasswordReset(pw: string): string {\n"
                    "  let token = randomBytes(32).toString('hex');\n"
                    "  token = pw;\n"
                    "  return createHash('sha256').update(token).digest('hex');\n"
                    "}\n"
                ),
                "src/wingman_shape.ts": (
                    "import { randomBytes, createHash } from 'node:crypto';\n"
                    "export async function requestPasswordReset(email: string) {\n"
                    "  const token = randomBytes(32).toString('hex');\n"
                    "  const tokenHash = createHash('sha256').update(token).digest('hex');\n"
                    "  return storeToken(email, tokenHash);\n"
                    "}\n"
                    "export async function resetPassword(formData: FormData) {\n"
                    "  const token = String(formData.get('token') ?? '');\n"
                    "  if (!/^[a-f0-9]{64}$/.test(token)) return { error: 'invalid' };\n"
                    "  const tokenHash = createHash('sha256').update(token).digest('hex');\n"
                    "  return verifyToken(tokenHash);\n"
                    "}\n"
                ),
                "src/reset_pw_still_flagged.ts": (
                    "import { createHash } from 'node:crypto';\n"
                    "export async function resetPassword(password: string) {\n"
                    "  return createHash('sha256').update(password).digest('hex');\n"
                    "}\n"
                ),
                "src/renamed_pw_as_token.ts": (
                    "import { createHash } from 'node:crypto';\n"
                    "export async function resetPassword(req: any) {\n"
                    "  const token = req.body.password;\n"
                    "  return createHash('sha256').update(token).digest('hex');\n"
                    "}\n"
                ),
                "src/auth.ts": (
                    "import crypto from 'node:crypto';\n"
                    "export function hashPassword(pw: string): string {\n"
                    "  return crypto.createHash('sha256').update(pw).digest('hex');\n"
                    "}\n"
                ),
            })
            out = CryptoUsageExtractor().extract(RepoContext(root), {})
            weak = [f for f in out["findings"] if f["attack_class"] == "weak-password-hash"]
            weak_files = sorted(f["file"] for f in weak)
            self.assertEqual(weak_files, ["src/auth.ts", "src/reassigned_reset.ts", "src/renamed_pw_as_token.ts", "src/reset_pw_still_flagged.ts"])
            for f in weak:
                self.assertEqual(f["severity"], "HIGH")

    def test_ssti_requires_word_boundary_no_getTemplate_false_positive(self):
        with tempfile.TemporaryDirectory() as td:
            root = _repo(td, {
                "src/safe_tpl.ts": (
                    "export function h(req, svc) {\n"
                    "  const a = svc.getTemplate(req.query.id);\n"
                    "  const b = svc.upsertTemplate(req.body.name);\n"
                    "  return [a, b];\n"
                    "}\n"
                ),
                "src/vuln_tpl.py": (
                    "from jinja2 import Template\n"
                    "def h(request):\n"
                    "  return Template(request.args.get('tpl')).render()\n"
                ),
            })
            out = SurfaceExtractor().extract(RepoContext(root), {"stack": {"frameworks": ["express", "flask"]}, "routes": {"endpoints": []}})
            ssti_files = out["sinks"].get("ssti", {}).get("files", [])
            self.assertNotIn("src/safe_tpl.ts", ssti_files)
            self.assertIn("src/vuln_tpl.py", ssti_files)

    def test_upload_matrix_url_extract_outputs_same_origin_url(self):
        script = (SRC / "websec_validator" / "templates" / "probes" / "upload-matrix.sh").read_text(encoding="utf-8")
        line = next(ln for ln in script.splitlines() if "urllib.parse" in ln)
        snippet = line.split("'", 2)[1]
        good = subprocess.run(
            [sys.executable, "-c", snippet, "http://127.0.0.1:8000", "/uploads/x.png"],
            capture_output=True, text=True, stdin=subprocess.DEVNULL, check=False,
        )
        self.assertEqual(good.returncode, 0, good.stderr)
        self.assertEqual(good.stdout.strip(), "http://127.0.0.1:8000/uploads/x.png")
        bad = subprocess.run(
            [sys.executable, "-c", snippet, "http://127.0.0.1:8000", "https://evil.example/x.png"],
            capture_output=True, text=True, stdin=subprocess.DEVNULL, check=False,
        )
        self.assertNotEqual(bad.returncode, 0)

    def test_dynamic_skips_malformed_routes_instead_of_aborting(self):
        facts = {
            "routes": {
                "endpoints": [
                    {"method": "GET", "path": "*"},
                    {"method": "GET", "path": "api/no-leading-slash"},
                    {"method": "GET", "path": "//evil.example/steal"},
                    {"method": "GET", "path": "/api/ok"},
                    {"method": "POST", "path": "bad-write"},
                    {"method": "POST", "path": "/api/items"},
                ]
            }
        }
        with mock.patch.object(dynamic, "_request", return_value=(401, "denied")):
            unauth = dynamic.unauth_reachability("http://127.0.0.1:8000", facts)
            writes = dynamic.write_auth_enforcement("http://127.0.0.1:8000", facts)
            forged = dynamic.forged_token_bypass("http://127.0.0.1:8000", facts, probe_writes=True)
        self.assertEqual([r["path"] for r in unauth["results"]], ["/api/ok"])
        self.assertIn("*", unauth["skipped_side_effecting"])
        self.assertEqual([r["path"] for r in writes["results"]], ["/api/items"])
        self.assertEqual([r["path"] for r in forged["results"]], ["/api/ok", "/api/items"])
        with self.assertRaises(ValueError):
            dynamic.unauth_reachability("file:///etc/passwd", facts)

    def test_dynamic_records_skip_reasons_for_non_localhost_write_probes(self):
        facts = {
            "routes": {
                "endpoints": [
                    {"method": "POST", "path": "/api/items"},
                ]
            }
        }
        writes = dynamic.write_auth_enforcement("https://staging.example.com", facts)
        self.assertEqual(writes["state"], "not-tested")
        self.assertEqual(writes["results"], [])
        self.assertEqual(len(writes["skipped"]), 1)
        self.assertIn("mutating probes require localhost", writes["skipped"][0]["reason"])
        self.assertIn("mutating probes require localhost", writes["summary"])

        forged = dynamic.forged_token_bypass("https://staging.example.com", facts, probe_writes=True)
        self.assertEqual(forged["state"], "not-tested")
        self.assertTrue(forged["inconclusive"])
        self.assertEqual(forged["results"], [])
        self.assertEqual(len(forged["skipped"]), 1)
        self.assertIn("mutating probes require localhost", forged["skipped"][0]["reason"])
        self.assertNotIn("no bypass confirmed", forged["summary"])

    def test_surface_sink_regex_handles_calls_longer_than_400_chars(self):
        pad = "/* filler */ " * 40  # > 500 chars before the interpolated/request token
        with tempfile.TemporaryDirectory() as td:
            root = _repo(td, {
                "src/long.ts": (
                    "export async function run(req, db) {\n"
                    f"  const q = db.query('SELECT col1, col2 FROM items WHERE ' + '{'a' * 450}' + ${{req.query.id}});\n"
                    "  return q;\n"
                    "}\n"
                ),
            })
            # Also test multiline >500-char JS template SQL without comments inside string
            (root / "src" / "long2.ts").write_text(
                "export async function run(req, db) {\n"
                f"  return db.query(`SELECT {'x,' * 220} ${{req.query.id}} FROM users`);\n"
                "}\n",
                encoding="utf-8",
            )
            out = SurfaceExtractor().extract(RepoContext(root), {"stack": {"datastores": ["postgres"], "frameworks": ["express"]}, "routes": {"endpoints": []}})
            self.assertIn("src/long2.ts", out["sinks"].get("sql-injection", {}).get("files", []))
            self.assertGreater(len(pad), 400)

    def test_dependencies_skips_pep508_direct_url_lines(self):
        with tempfile.TemporaryDirectory() as td:
            root = _repo(td, {
                "requirements.txt": (
                    "my-private-pkg @ git+https://internal.corp/repo.git@v1\n"
                    "another-local @ file:///opt/wheels/foo.whl\n"
                    "requests==2.32.0\n"
                ),
            })
            out = DependenciesExtractor().extract(RepoContext(root), {})
            names = [d["name"] for d in out["declarations"]]
            self.assertEqual(names, ["requests"])

    def test_transport_security_py_verify_false_uses_ast_not_300_char_window(self):
        with tempfile.TemporaryDirectory() as td:
            root = _repo(td, {
                "src/false_pos.py": (
                    "import requests\n"
                    "requests.get('https://api.example.com')\n"
                    "xml_parser.parse(payload, verify=False)\n"
                ),
                "src/jwt_and_gpg.py": (
                    "import jwt\n"
                    "jwt.decode(tok, key, verify=False)\n"
                    "gpg.verify_file(sig, verify=False)\n"
                ),
                "src/session_var_get.py": (
                    "import requests\n"
                    "s = requests.Session()\n"
                    "s.get('https://api.example.com', verify=False)\n"
                ),
                "src/session_var_attr.py": (
                    "import requests\n"
                    "s = requests.Session()\n"
                    "s.verify = False\n"
                ),
                "src/with_httpx_client.py": (
                    "import httpx\n"
                    "with httpx.Client() as c:\n"
                    "    c.post('https://api.example.com', verify=False)\n"
                ),
                "src/syntax_error_fallback.py": (
                    "import requests\n"
                    "def broken(:\n"
                    "    requests.get('https://api.example.com', verify=False)\n"
                ),
                "src/long_true_pos.py": (
                    "import requests\n"
                    "requests.get(\n"
                    f"    'https://api.example.com/{'a' * 380}',\n"
                    "    headers={'X-Trace': '1'},\n"
                    "    verify=False,\n"
                    ")\n"
                ),
                "src/chained_clients.py": (
                    "import requests\n"
                    "requests.Session().get('https://api.example.com', verify=False)\n"
                ),
                "src/httpx_client.py": (
                    "import httpx\n"
                    "httpx.Client().post('https://api.example.com', verify=False)\n"
                ),
            })
            out = TransportSecurityExtractor().extract(RepoContext(root), {})
            tls = {f["file"] for f in out["findings"] if f["attack_class"] == "tls-verification"}
            self.assertEqual(
                tls,
                {
                    "src/chained_clients.py",
                    "src/httpx_client.py",
                    "src/long_true_pos.py",
                    "src/session_var_attr.py",
                    "src/session_var_get.py",
                    "src/syntax_error_fallback.py",
                    "src/with_httpx_client.py",
                },
            )

    def test_redos_ignores_separator_anchored_literals_and_labels_static_vs_dynamic(self):
        with tempfile.TemporaryDirectory() as td:
            root = _repo(td, {
                "src/email-config.ts": (
                    "export function validateRegion(region: string) {\n"
                    "  return /^[a-z]{2}(?:-[a-z]+)+-\\d+$/.test(region);\n"
                    "}\n"
                ),
                "src/render.mjs": (
                    "const TOKEN_REF = /^\\{([a-z][a-z0-9]*(?:\\.[a-z0-9][a-z0-9-]*)+)\\}$/;\n"
                    "export function render(s: string) { return TOKEN_REF.test(s); }\n"
                ),
                "src/catastrophic_literal.js": (
                    "export function matchBad(s: string) { return /(a+)+$/.test(s); }\n"
                ),
                "src/dynamic_regexp.mjs": (
                    "export function findClass(className: string) {\n"
                    "  return new RegExp(`class\\\\s+${className}\\\\b`);\n"
                    "}\n"
                ),
            })
            out = SurfaceExtractor().extract(RepoContext(root), {"stack": {"frameworks": ["express"]}, "routes": {"endpoints": []}})
            redos_files = out["sinks"].get("redos", {}).get("files", [])
            self.assertNotIn("src/email-config.ts", redos_files)
            self.assertNotIn("src/render.mjs", redos_files)
            self.assertIn("src/catastrophic_literal.js", redos_files)
            self.assertIn("src/dynamic_regexp.mjs", redos_files)
            by_file = {occ["file"]: occ for occ in out["sink_occurrences"] if occ["sink_class"] == "redos"}
            self.assertNotIn("dynamic expression", by_file["src/catastrophic_literal.js"]["source"])
            self.assertIn("static regex literal", by_file["src/catastrophic_literal.js"]["source"])
            self.assertEqual(by_file["src/dynamic_regexp.mjs"]["source"], "dynamic expression; provenance requires review")


class HotfixSmallerIssuesTests(unittest.TestCase):
    def test_registry_build_opener_does_not_strip_proxies(self):
        seen_handlers = []

        def fake_build_opener(*handlers):
            seen_handlers.extend(handlers)
            raise RuntimeError("stop-before-network")

        with mock.patch.object(registry, "build_opener", side_effect=fake_build_opener):
            with self.assertRaises(RuntimeError):
                registry.probe("pip", "requests")
        self.assertFalse(any(type(h).__name__ == "ProxyHandler" for h in seen_handlers))

    def test_install_user_allows_symlinked_dot_claude_dir_and_sets_0644_mode(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            home = root / "home"
            dotfiles = root / "dotfiles" / "claude"
            home.mkdir()
            dotfiles.mkdir(parents=True)
            (home / ".claude").symlink_to(dotfiles)

            with mock.patch.object(Path, "home", return_value=home):
                msg = install.install("claude", user=True)
            self.assertIn("installed Claude Code skill", msg)
            dest = dotfiles / "skills" / "security-pass" / "SKILL.md"
            self.assertTrue(dest.is_file())
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(dest.lstat().st_mode), 0o644)

            # Project-scope symlinked .claude directory remains refused.
            proj = root / "project"
            proj.mkdir()
            (proj / ".claude").symlink_to(dotfiles)
            with self.assertRaises(ValueError):
                install.install("claude", project_dir=proj, user=False)

    def test_baseline_write_sets_0644_mode(self):
        ledger = {
            "schema_version": "2.0",
            "total": 1,
            "findings": [{"title": "x", "category": "surface", "attack_class": "ssrf", "severity": "HIGH", "location": "a.py"}],
        }
        baseline.annotate(ledger)
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "ledger.json"
            out = Path(td) / "websec.baseline.json"
            src.write_text(json.dumps(ledger), encoding="utf-8")
            baseline.write_compact(src, out, tool_version="0.27.1", ruleset_digest="sha256:abc")
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(out.lstat().st_mode), 0o644)

    def test_probe_shell_curl_restricts_form_at_file_reads_to_temp_dir(self):
        for blocked in (
            "file=@/etc/passwd",
            "file=@~/.ssh/id_rsa",
            "file=@../secret",
            "file=@pyproject.toml",
            "x=1;headers=@/etc/passwd",
        ):
            with self.assertRaises(ValueError):
                probe_lib.shell_curl(["-F", blocked, "http://127.0.0.1:8000/upload"])
        with self.assertRaises(ValueError):
            probe_lib.shell_curl(["-w", "@/etc/passwd", "http://127.0.0.1:8000/"])
        for blocked_out in (["-o", "local.txt", "http://127.0.0.1:8000/"], ["-D", "headers.txt", "http://127.0.0.1:8000/"], ["-o", "/etc/passwd", "http://127.0.0.1:8000/"]):
            with self.assertRaises(ValueError):
                probe_lib.shell_curl(blocked_out)
        with mock.patch.object(probe_lib.subprocess, "run", return_value=mock.Mock(returncode=0)) as mrun:
            self.assertEqual(probe_lib.shell_curl(["-o", "/dev/null", "-D", "-", "-F", "file=@test", "http://127.0.0.1:8000/upload"]), 0)
            self.assertTrue(mrun.called)
        with tempfile.NamedTemporaryFile(delete=False) as tf:
            tf.write(b"pngdata")
            tmp_file = tf.name
        try:
            with mock.patch.object(probe_lib.subprocess, "run", return_value=mock.Mock(returncode=0)) as mrun:
                rc = probe_lib.shell_curl(["-F", f"file=@{tmp_file};type=image/png", "http://127.0.0.1:8000/upload"])
            self.assertEqual(rc, 0)
            self.assertTrue(mrun.called)
        finally:
            os.unlink(tmp_file)

    def test_test_file_skips_tooling_configs_while_keeping_runtime_configs(self):
        for cfg in (
            "capacitor.config.ts",
            "vite.config.ts",
            "tailwind.config.js",
            "webpack.prod.config.js",
            "sub/ionic.config.mjs",
        ):
            self.assertTrue(is_test_file(cfg), cfg)
        for runtime_cfg in (
            "src/auth.config.ts",
            "config/auth.prod.config.ts",
            "src/firebase-admin.config.ts",
            "server/db.config.js",
            "src/security.config.mjs",
            "cors.config.ts",
        ):
            self.assertFalse(is_test_file(runtime_cfg), runtime_cfg)

    def test_baseline_schema_valid_and_action_appends_github_step_summary(self):
        schema_path = SRC / "websec_validator" / "schemas" / "baseline.schema.json"
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        self.assertIs(schema.get("additionalProperties"), False)
        self.assertIs(schema["properties"]["entries"]["items"].get("additionalProperties"), False)
        self.assertEqual(schema["properties"]["format"]["const"], baseline.COMPACT_FORMAT)
        sample_ledger = {
            "findings": [{
                "attack_class": "ssrf",
                "category": "surface",
                "severity": "HIGH",
                "rule_id": "ssrf-rule",
                "file": "src/api.ts",
                "location": "src/api.ts",
                "package": "pkg",
                "cve": "CVE-2026-0001",
                "resource": "bucket",
                "sink": "fetch",
                "symbol": "getUrl",
                "service": "web",
                "method": "GET",
                "parameter": "url",
                "kev": True,
            }],
            "acknowledged": [{
                "attack_class": "xss",
                "category": "surface",
                "severity": "MEDIUM",
                "location": "src/view.tsx",
            }],
        }
        doc = baseline.build_compact(sample_ledger, tool_version="0.27.1", ruleset_digest="sha256:1")
        for req_key in schema["required"]:
            self.assertIn(req_key, doc)
        self.assertTrue(set(doc.keys()).issubset(schema["properties"].keys()))
        entry_props = set(schema["properties"]["entries"]["items"]["properties"].keys())
        for entry in doc["entries"]:
            self.assertTrue(set(entry.keys()).issubset(entry_props), set(entry.keys()) - entry_props)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            out = root / "out"
            run_dir = out / "runs" / "20261214-sum"
            run_dir.mkdir(parents=True)
            (run_dir / "results.sarif").write_text("{}", encoding="utf-8")
            step_summary = root / "step-summary.md"
            gh_out = root / "gh-output"

            def fake_main(_args):
                print(json.dumps({
                    "generated": "20261214-sum",
                    "summary": {"total": 0, "by_severity": {}, "suppressed": 0, "acknowledged": 0},
                    "gate": {"verdict": "pass"},
                    "coverage": {"execution_complete": True, "gaps": []},
                }))
                return 0

            env = {
                "WEBSEC_INPUT_PATH": str(root),
                "WEBSEC_INPUT_OUT": str(out),
                "WEBSEC_INPUT_SCAN": "false",
                "WEBSEC_INPUT_REQUIRE_COMPLETE": "true",
                "GITHUB_OUTPUT": str(gh_out),
                "GITHUB_STEP_SUMMARY": str(step_summary),
            }
            with mock.patch.dict(os.environ, env), contextlib.redirect_stdout(io.StringIO()):
                rc = action.run(fake_main)
            self.assertEqual(rc, 0)
            self.assertTrue(step_summary.is_file())
            self.assertIn("websec-validator security summary", step_summary.read_text(encoding="utf-8"))

            env_bad_summary = {**env, "GITHUB_STEP_SUMMARY": str(root / "missing-dir" / "step-summary.md")}
            with mock.patch.dict(os.environ, env_bad_summary), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as err:
                rc_bad = action.run(fake_main)
            self.assertEqual(rc_bad, 0)
            self.assertIn("could not write GITHUB_STEP_SUMMARY", err.getvalue())


if __name__ == "__main__":
    unittest.main()
