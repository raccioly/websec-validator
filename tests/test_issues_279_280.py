"""Regression and contract tests for issues #279 (compact baseline) and #280 (Action parity & summary)."""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from websec_validator import baseline, cli, formats  # noqa: E402

_ACTION_SPEC = importlib.util.spec_from_file_location("websec_action_280", ROOT / "scripts" / "run-action.py")
action = importlib.util.module_from_spec(_ACTION_SPEC)
_ACTION_SPEC.loader.exec_module(action)


def _sample_ledger() -> dict:
    f1 = {
        "title": "Command injection in worker",
        "category": "surface",
        "attack_class": "command-injection",
        "severity": "HIGH",
        "confidence": "HIGH",
        "location": "src/worker.py:12",
        "rule_id": "cmd-shell",
        "evidence": [{"layer": "surface", "detail": "sensitive detail that must stay out"}],
        "remediation": "sensitive remediation text",
    }
    f2 = {
        "title": "SSRF via fetch",
        "category": "surface",
        "attack_class": "ssrf",
        "severity": "MEDIUM",
        "confidence": "MEDIUM",
        "location": "src/api.ts:40",
        "rule_id": "ssrf-fetch",
        "evidence": [{"layer": "surface", "detail": "do not leak"}],
    }
    ack = {
        "title": "Missing CSP header",
        "category": "transport",
        "attack_class": "missing-csp",
        "severity": "LOW",
        "confidence": "LOW",
        "location": "(response headers)",
        "status": "acknowledged",
    }
    ledger = {
        "schema_version": "2.0",
        "total": 2,
        "by_severity": {"HIGH": 1, "MEDIUM": 1},
        "findings": [f1, f2],
        "acknowledged": [ack],
        "coverage": {"execution_complete": True, "detector_revision": "sha256:" + ("1" * 64)},
    }
    baseline.annotate(ledger)
    return ledger


class CompactBaselineTests(unittest.TestCase):
    def test_cli_writes_deterministic_secret_free_compact_baseline_and_loads_both(self):
        ledger = _sample_ledger()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src = root / "findings-ledger.json"
            src.write_text(json.dumps(ledger), encoding="utf-8")
            out1 = root / "websec.baseline.json"
            out2 = root / "websec2.baseline.json"

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc1 = cli.main(["baseline", "write", "--from", str(src), "--out", str(out1)])
                rc2 = cli.main(["baseline", "write", "--from", str(src), "--out", str(out2)])
            self.assertEqual(rc1, 0)
            self.assertEqual(rc2, 0)
            raw1 = out1.read_text(encoding="utf-8")
            raw2 = out2.read_text(encoding="utf-8")
            self.assertEqual(raw1, raw2)
            self.assertNotIn("sensitive detail that must stay out", raw1)
            self.assertNotIn("sensitive remediation text", raw1)

            compact = json.loads(raw1)
            self.assertEqual(compact["format"], baseline.COMPACT_FORMAT)
            self.assertEqual(len(compact["entries"]), 3)
            self.assertTrue(compact["tool_version"])
            self.assertTrue(compact["ruleset_digest"])

            # Loading either form produces the exact same baseline matching behavior.
            loaded_compact = baseline.load_baseline(out1)
            loaded_full = baseline.load_baseline(src)
            self.assertEqual(loaded_compact.errors, [])
            self.assertEqual(set(loaded_compact), set(loaded_full))

            new_finding = {
                "title": "New SQL injection",
                "category": "surface",
                "attack_class": "sqli",
                "severity": "HIGH",
                "location": "src/db.py:9",
            }
            current = {
                "findings": [dict(ledger["findings"][0], location="src/worker.py:99"), new_finding],
                "acknowledged": [dict(ledger["acknowledged"][0])],
                "coverage": {"execution_complete": True, "detector_revision": compact["ruleset_digest"]},
            }
            diff_compact = baseline.diff(
                json.loads(json.dumps(current)),
                loaded_compact,
                current_ruleset_digest=compact["ruleset_digest"],
                current_tool_version=compact["tool_version"],
            )
            self.assertEqual(diff_compact["unchanged_count"], 1)
            self.assertEqual(diff_compact["new_count"], 1)
            self.assertFalse(diff_compact["ruleset_changed"])
            self.assertEqual(diff_compact["added_rule_findings_count"], 0)

    def test_ruleset_bump_reports_added_rule_findings_separately(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            compact = {
                "schema_version": baseline.COMPACT_SCHEMA_VERSION,
                "format": baseline.COMPACT_FORMAT,
                "fingerprint_version": baseline.FINGERPRINT_VERSION,
                "tool_version": "0.26.0",
                "ruleset_digest": "sha256:" + ("0" * 64),
                "known_attack_classes": ["sqli"],
                "known_rule_ids": ["existing-rule"],
                "entries": [],
            }
            path = root / "websec.baseline.json"
            path.write_text(json.dumps(compact), encoding="utf-8")
            loaded = baseline.load_baseline(path)
            cur = {
                "findings": [
                    {
                        "title": "TLS check",
                        "category": "transport",
                        "attack_class": "tls-verification",
                        "severity": "HIGH",
                        "location": "src/client.ts",
                    },
                    {
                        "title": "SQLi",
                        "category": "surface",
                        "attack_class": "sqli",
                        "severity": "HIGH",
                        "location": "src/q.py",
                    },
                ],
                "coverage": {"execution_complete": True, "detector_revision": "sha256:" + ("f" * 64)},
            }
            res = baseline.diff(
                cur,
                loaded,
                current_ruleset_digest="sha256:" + ("f" * 64),
                current_tool_version="0.27.0",
            )
            self.assertTrue(res["ruleset_changed"])
            self.assertEqual(res["new_count"], 2)
            self.assertEqual(res["added_rule_findings_count"], 1)
            self.assertEqual(res["added_rule_findings"][0]["attack_class"], "tls-verification")
            by_cls = {f["attack_class"]: f for f in cur["findings"]}
            self.assertTrue(by_cls["tls-verification"].get("from_added_rule"))
            self.assertNotIn("from_added_rule", by_cls["sqli"])

    def test_baseline_write_refuses_symlink_output(self):
        ledger = _sample_ledger()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src = root / "ledger.json"
            src.write_text(json.dumps(ledger), encoding="utf-8")
            target = root / "real.json"
            target.write_text("keep", encoding="utf-8")
            link = root / "websec.baseline.json"
            link.symlink_to(target)
            with contextlib.redirect_stderr(io.StringIO()):
                rc = cli.main(["baseline", "write", "--from", str(src), "--out", str(link)])
            self.assertEqual(rc, 2)
            self.assertEqual(target.read_text(encoding="utf-8"), "keep")


class ActionParityAndSummaryTests(unittest.TestCase):
    def test_action_passes_diff_sbom_sarif_import_and_writes_summary(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            out = root / "out"
            sarif_dir = out / "runs" / "20261214-test"
            sarif_dir.mkdir(parents=True)
            (sarif_dir / "results.sarif").write_text("{}", encoding="utf-8")
            gh_out = root / "github-output"
            captured: list[str] = []

            def fake_main(argv):
                captured.extend(argv)
                env = {
                    "generated": "20261214-test",
                    "summary": {"total": 2, "by_severity": {"HIGH": 1, "LOW": 1}, "suppressed": 1, "acknowledged": 0},
                    "gate": {"verdict": "fail", "threshold": "high", "failure_kind": "findings"},
                    "baseline": {
                        "new_count": 1, "unchanged_count": 1, "changed_count": 0,
                        "reopened_count": 0, "no_longer_observed_count": 0,
                        "ruleset_changed": True,
                        "ruleset_mismatch": {"baseline_version": "0.26.0", "current_version": "0.27.0"},
                        "added_rule_findings_count": 1,
                    },
                    "coverage": {"execution_complete": False, "gaps": [{"kind": "sbom", "detail": "trivy absent"}]},
                }
                print(json.dumps(env))
                return 1

            env_vars = {
                "WEBSEC_INPUT_PATH": str(root),
                "WEBSEC_INPUT_OUT": str(out),
                "WEBSEC_INPUT_SCAN": "false",
                "WEBSEC_INPUT_REQUIRE_COMPLETE": "true",
                "WEBSEC_INPUT_FAIL_ON": "high",
                "WEBSEC_INPUT_BASELINE": "websec.baseline.json",
                "WEBSEC_INPUT_DIFF": "origin/main",
                "WEBSEC_INPUT_SBOM": "cyclonedx",
                "WEBSEC_INPUT_SARIF_IMPORT": "a.sarif, b.sarif",
                "WEBSEC_INPUT_SCANNERS": "",
                "GITHUB_OUTPUT": str(gh_out),
            }
            with unittest.mock.patch.dict(os.environ, env_vars), contextlib.redirect_stdout(io.StringIO()):
                rc = action.run(fake_main)

            self.assertEqual(rc, 1)
            self.assertIn("--diff", captured)
            self.assertEqual(captured[captured.index("--diff") + 1], "origin/main")
            self.assertIn("--sbom", captured)
            self.assertEqual(captured[captured.index("--sbom") + 1], "cyclonedx")
            sarif_vals = [captured[i + 1] for i, tok in enumerate(captured) if tok == "--sarif"]
            self.assertEqual(sarif_vals, ["a.sarif", "b.sarif"])

            outputs = dict(line.split("=", 1) for line in gh_out.read_text(encoding="utf-8").splitlines())
            summary_path = Path(outputs["summary_markdown"])
            self.assertTrue(summary_path.is_file())
            self.assertEqual(summary_path.name, "websec-summary.md")
            md = summary_path.read_text(encoding="utf-8")
            self.assertIn("`fail`", md)
            self.assertIn("exit `1`", md)
            self.assertIn("New: **1**", md)
            self.assertIn("trivy absent", md)
            self.assertIn(str(sarif_dir), md)

    def test_action_rejects_invalid_sbom_or_excess_sarif_imports(self):
        with tempfile.TemporaryDirectory() as td:
            base_env = {
                "WEBSEC_INPUT_PATH": td,
                "WEBSEC_INPUT_OUT": td,
                "WEBSEC_INPUT_SCAN": "false",
                "WEBSEC_INPUT_REQUIRE_COMPLETE": "true",
            }
            with unittest.mock.patch.dict(os.environ, {**base_env, "WEBSEC_INPUT_SBOM": "invalid"}), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(action.run(lambda _: self.fail("should not execute")), 2)
            nine = ",".join(f"r{i}.sarif" for i in range(9))
            with unittest.mock.patch.dict(os.environ, {**base_env, "WEBSEC_INPUT_SARIF_IMPORT": nine}), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(action.run(lambda _: self.fail("should not execute")), 2)

    def test_tarball_install_runs_without_docker_or_git(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            tarball = tmp / "websec.tar.gz"
            with tarfile.open(tarball, "w:gz") as tf:
                tf.add(ROOT / "pyproject.toml", arcname="websec/pyproject.toml")
                src_dir = ROOT / "src" / "websec_validator"
                for p in sorted(src_dir.rglob("*")):
                    if "__pycache__" in p.parts or p.is_symlink():
                        continue
                    tf.add(p, arcname=f"websec/src/websec_validator/{p.relative_to(src_dir).as_posix()}")

            unpack = tmp / "unpacked"
            unpack.mkdir()
            with tarfile.open(tarball, "r:gz") as tf:
                tf.extractall(unpack, filter="data")

            repo = tmp / "target"
            repo.mkdir()
            (repo / "app.py").write_text("def ok(x):\n    return x + 1\n", encoding="utf-8")
            out = tmp / "out"
            empty_bin = tmp / "no-git-bin"
            empty_bin.mkdir()

            proc = subprocess.run(
                [sys.executable, "-m", "websec_validator", "run", str(repo), "--out", str(out), "--require-complete", "--format", "json"],
                env={"PATH": str(empty_bin), "PYTHONPATH": str(unpack / "websec" / "src"), "HOME": str(tmp)},
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                timeout=60,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            env = json.loads(proc.stdout)
            self.assertTrue(env["coverage"]["execution_complete"])
            self.assertTrue((out / "latest" / "results.sarif").is_file())


if __name__ == "__main__":
    unittest.main()
