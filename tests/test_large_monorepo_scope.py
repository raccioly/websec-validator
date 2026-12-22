"""Spec 003: a narrowed scan, the read budget, and a baseline read by a narrowed scan."""
import contextlib
import importlib.util
import io
import json
import os
import re
import shlex
import shutil
import subprocess
import unittest
import unittest.mock

from _jvm_repo import ROOT, SECURITY_DEP, TempRepo
from websec_validator import baseline, cli, coverage, scoping
from websec_validator.extractors import run_all
from websec_validator.findings import build_ledger

GUARD = """package com.acme;
@Configuration
public class SecurityConfig {
    @Bean SecurityFilterChain api(HttpSecurity http) throws Exception {
        return http.authorizeHttpRequests(a -> a.anyRequest().authenticated()).build();
    }
}
"""
CONTROLLER = """package com.acme;
@RestController
public class %(name)s {
    @PostMapping("/%(path)s") public String create(@RequestBody String body) { return body; }
}
"""
SQLI = 'const r = db.query("SELECT * FROM t WHERE id = " + req.query.id);\n'
SRC = "svc/src/main/java/com/acme/"


class CliRepo(TempRepo):
    def git(self, *args):
        # The developer's own Git configuration (signing, hooks, line endings) must not reach the fixture.
        subprocess.run(["git", "-c", "user.email=t@example.com", "-c", "user.name=t", "-c", "commit.gpgsign=false",
                        "-c", "core.hooksPath=/dev/null", "-c", "core.autocrlf=false", *args], cwd=self.root,
                       check=True, capture_output=True)

    def commit(self, message="c"):
        self.git("add", "-A")
        self.git("commit", "-qm", message)

    def run_cli(self, *args):
        out = self.root.parent / (self.root.name + "-out")
        self.addCleanup(lambda: shutil.rmtree(out, ignore_errors=True))
        text = io.StringIO()
        # The CLI passes read limits through the environment; keep them out of the next test.
        with unittest.mock.patch.dict(os.environ), contextlib.redirect_stdout(text), contextlib.redirect_stderr(text):
            code = cli.main(["run", str(self.root), "--out", str(out), "--format", "json", *args])
        runs = sorted((out / "runs").glob("*")) if (out / "runs").is_dir() else []
        ledger = json.loads((runs[-1] / "findings-ledger.json").read_text()) if runs else None
        return code, text.getvalue(), ledger


class NarrowedScanTests(TempRepo):
    # @req specs/003-large-monorepo-scans/spec.md#FR-001
    # @req specs/003-large-monorepo-scans/spec.md#FR-002

    def repo(self):
        self.pom("svc/pom.xml", artifact="svc", extra=SECURITY_DEP)
        self.write(SRC + "SecurityConfig.java", GUARD)
        for name in ("Alpha", "Beta"):
            self.write(SRC + name + "Controller.java", CONTROLLER % {"name": name + "Controller", "path": name.lower()})
        self.pom("open/pom.xml", artifact="open")
        self.write("open/src/main/java/com/acme/OpenController.java",
                   CONTROLLER % {"name": "OpenController", "path": "open"})
        self.write("web/a.js", SQLI)
        self.write("web/b.js", SQLI)

    def narrowed(self, *only):
        facts = run_all(self.root, "t", only=list(only))
        ledger = build_ledger(facts, None)
        return facts, ledger, scoping.narrow(ledger, facts)

    def test_the_guard_of_an_unselected_file_still_counts(self):
        self.repo()
        facts, ledger, _ = self.narrowed(SRC + "AlphaController.java")
        self.assertEqual([row["path"] for row in facts["authz"]["endpoint_guards"]], ["/alpha"])
        self.assertTrue(facts["authz"]["endpoint_guards"][0]["guarded"])
        self.assertEqual([f for f in ledger["findings"] if f["attack_class"] == "missing-auth"], [])

    def test_only_the_selected_files_are_reported_and_the_rest_is_counted(self):
        self.repo()
        full = build_ledger(run_all(self.root, "t"), None)["findings"]
        _facts, ledger, outside = self.narrowed("web/a.js")
        self.assertTrue(ledger["findings"])
        self.assertTrue(all("web/a.js" in json.dumps(f) for f in ledger["findings"]))
        self.assertTrue(any("web/b.js" in json.dumps(f) for f in full))
        self.assertGreater(outside["routes"], 0)
        self.assertEqual(ledger["total"], len(ledger["findings"]))

    def test_an_unguarded_selected_route_is_still_reported(self):
        self.repo()
        _facts, ledger, _ = self.narrowed("open/src/main/java/com/acme/OpenController.java")
        self.assertEqual([(f["location"], f["severity"]) for f in ledger["findings"] if f["attack_class"] == "missing-auth"],
                         [("/open", "HIGH")])

    def test_a_directory_selects_what_is_below_it(self):
        self.repo()
        facts, _ledger, _ = self.narrowed("svc/")
        self.assertEqual(sorted(row["path"] for row in facts["routes"]["endpoints"]), ["/alpha", "/beta"])

    def test_an_empty_selection_analyzes_nothing_and_says_so(self):
        self.repo()
        facts, ledger, _ = self.narrowed()
        self.assertEqual(ledger["findings"], [])
        self.assertIn("NOTHING SELECTED", coverage.render_md(facts))

    def test_an_absence_is_decided_on_the_whole_tree(self):
        """A masker used by another file is not dead, and a CSP in another file is a CSP."""
        self.write("src/mask.ts", "export function maskPhoneNumber(v: string) { return v.slice(-4); }\n")
        self.write("src/use.ts", "import { maskPhoneNumber } from './mask';\nexport const show = (v) => maskPhoneNumber(v);\n")
        self.assertEqual(run_all(self.root, "t", only=["src/mask.ts"])["pii_exposure"]["findings"], [])


class OnlyChangedTests(CliRepo):
    # @req specs/003-large-monorepo-scans/spec.md#FR-003

    def setUp(self):
        super().setUp()
        self.git("init", "-qb", "main")
        self.write("web/a.js", SQLI)
        self.write("web/b.js", "export const b = 1;\n")
        self.commit()
        self.git("checkout", "-qb", "feature")

    def test_only_the_changed_file_is_reported(self):
        self.write("web/b.js", SQLI)
        self.commit()
        code, _text, ledger = self.run_cli("--diff", "main", "--only-changed")
        self.assertEqual(code, 0)
        self.assertTrue(ledger["findings"])
        self.assertFalse(any("web/a.js" in json.dumps(f) for f in ledger["findings"]))

    def test_an_unknown_ref_is_an_error_not_a_full_scan(self):
        code, text, ledger = self.run_cli("--diff", "origin/nowhere", "--only-changed")
        self.assertEqual((code, ledger), (2, None))
        self.assertIn("fetch-depth: 0", text)

    def test_it_needs_a_diff_ref(self):
        self.assertEqual(self.run_cli("--only-changed")[0], 2)

    def test_no_change_analyzes_nothing(self):
        code, _text, ledger = self.run_cli("--diff", "main", "--only-changed")
        self.assertEqual((code, ledger["findings"]), (0, []))


class ReadBudgetTests(CliRepo):
    # @req specs/003-large-monorepo-scans/spec.md#FR-004
    # @req specs/003-large-monorepo-scans/spec.md#FR-005

    def test_the_warning_comes_first_and_names_the_flag_and_value(self):
        for index in range(4):
            self.write(f"src/f{index}.js", "// filler\n" * 100 + SQLI)
        code, text, ledger = self.run_cli("--max-source-bytes", "2000")
        self.assertIn("PARTIAL SCAN: 3 file(s) were not read", text)
        self.assertIn("--max-source-bytes 64M", text)
        self.assertLess(text.index("PARTIAL SCAN"), text.index("finding"))
        self.assertEqual(ledger["coverage"]["files"]["budget_advice"][0]["value"], "64M")
        self.assertEqual(code, 0)

    def test_a_file_over_the_size_limit_is_named_and_can_be_excluded(self):
        self.write("report/graph.html", "<p>x</p>\n" * 300_000)
        self.write("src/a.js", "const a = 1\n")
        code, text, _ledger = self.run_cli("--fail-on", "high", "--require-complete")
        self.assertIn("over the size limit for one file and were not read: report/graph.html", text)
        self.assertEqual(code, 3)
        code, text, _ledger = self.run_cli("--fail-on", "high", "--require-complete", "--exclude", "report/graph.html")
        self.assertNotIn("PARTIAL SCAN", text)
        self.assertEqual(code, 0)

    def test_the_advised_value_completes_the_scan(self):
        self.write("src/a.js", SQLI)
        _code, text, ledger = self.run_cli("--max-source-bytes", "64M")
        self.assertNotIn("PARTIAL SCAN", text)
        self.assertEqual(ledger["coverage"]["files"]["byte_budget_exceeded"], [])

    def test_a_guard_that_was_not_read_makes_the_route_undecided(self):
        self.pom("svc/pom.xml", artifact="svc")
        self.write(SRC + "AController.java", CONTROLLER % {"name": "AController", "path": "a"})
        self.write(SRC + "ZSecurity.java", "// filler\n" * 400 + GUARD)
        facts = run_all(self.root, "t")
        self.assertTrue(facts["authz"]["endpoint_guards"][0]["guarded"])
        with unittest.mock.patch("websec_validator.extractors.base.MAX_SOURCE_BYTES", 3000):
            partial = run_all(self.root, "t")
        row = partial["authz"]["endpoint_guards"][0]
        self.assertFalse(row["guarded"])
        self.assertIn("not read", row["central_auth_note"])
        finding = next(f for f in build_ledger(partial, None)["findings"] if f["attack_class"] == "missing-auth")
        self.assertEqual((finding["severity"], finding["confidence"]), ("MEDIUM", "LOW"))


class MobileManifestTests(TempRepo):
    # @req specs/003-large-monorepo-scans/spec.md#FR-005

    ANDROID = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    <application android:allowBackup="true" android:usesCleartextTraffic="true" android:label="@string/app_name">
        <activity android:name=".MainActivity" android:exported="true"/>
    </application>
</manifest>
"""
    IOS = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>CFBundleDisplayName</key><string>app</string>
<key>NSAppTransportSecurity</key><dict><key>NSAllowsArbitraryLoads</key><true/></dict></dict></plist>
"""

    def shell(self):
        self.write("package.json", '{"dependencies": {"@capacitor/core": "6.0.0"}}')
        self.write("android/app/src/main/AndroidManifest.xml", self.ANDROID)
        self.write("ios/App/App/Info.plist", self.IOS)

    def test_capacitor_manifests_are_checked(self):
        self.shell()
        facts = self.facts()
        self.assertEqual(facts["coverage"]["profile_errors"], [])
        rules = {f.get("rule_id") for f in self.ledger(facts)}
        self.assertLessEqual({"android-explicit-cleartext", "ios-explicit-ats-exception"}, rules)

    def test_an_unread_manifest_is_not_called_a_parse_error(self):
        self.shell()
        with unittest.mock.patch("websec_validator.extractors.base.MAX_SOURCE_BYTES", 10):
            errors = self.facts()["coverage"]["profile_errors"]
        self.assertTrue(errors)
        self.assertEqual({row["error"] for row in errors}, {"not read: byte budget exceeded"})


class NarrowedBaselineTests(TempRepo):
    # @req specs/003-large-monorepo-scans/spec.md#FR-011

    def ledgers(self):
        self.write("web/a.js", SQLI)
        self.write("web/b.js", SQLI)
        full = baseline.annotate(build_ledger(run_all(self.root, "t"), None))
        facts = run_all(self.root, "t", only=["web/a.js"])
        narrowed = build_ledger(facts, None)
        scoping.narrow(narrowed, facts)
        return full, narrowed, facts

    def test_a_finding_outside_the_selection_is_not_evaluated(self):
        full, narrowed, facts = self.ledgers()
        known = baseline.Baseline(full["findings"])
        result = baseline.diff(narrowed, known, scope=scoping.selection(facts))
        self.assertEqual(result["new_count"] if "new_count" in result else len(result["new"]), 0)
        self.assertEqual(result["no_longer_observed_count"], 0)
        self.assertEqual(result["not_evaluated_count"], len(known) - len(narrowed["findings"]))
        self.assertGreater(result["not_evaluated_count"], 0)

    def test_a_repaired_selected_file_is_still_seen_as_gone(self):
        full, _narrowed, _facts = self.ledgers()
        self.write("web/a.js", "export const a = 1;\n")
        facts = run_all(self.root, "t", only=["web/a.js"])
        ledger = build_ledger(facts, None)
        scoping.narrow(ledger, facts)
        result = baseline.diff(ledger, baseline.Baseline(full["findings"]), scope=scoping.selection(facts))
        self.assertGreater(result["no_longer_observed_count"], 0)

    def test_a_baseline_is_never_written_from_a_narrowed_run(self):
        _full, narrowed, facts = self.ledgers()
        narrowed["coverage"] = facts["coverage"]
        source = self.write("ledger.json", json.dumps(narrowed))
        with self.assertRaisesRegex(ValueError, "narrowed run"):
            baseline.write_compact(source, self.root / "baseline.json")


class ActionInputTests(TempRepo):
    # @req specs/003-large-monorepo-scans/spec.md#FR-012

    def action(self, **inputs):
        spec = importlib.util.spec_from_file_location("run_action", ROOT / "scripts" / "run-action.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        attempt = self.root / "out" / "runs" / "r1"
        attempt.mkdir(parents=True, exist_ok=True)
        (attempt / "results.sarif").write_text("{}")
        seen = []

        def main(argv):
            seen.append(argv)
            print(json.dumps({"generated": "r1", "summary": {}, "coverage": {"execution_complete": True},
                              "baseline": {"not_evaluated_count": 7}}))
            return 0

        env = {"WEBSEC_INPUT_OUT": str(self.root / "out"),
               **{"WEBSEC_INPUT_" + key.upper(): value for key, value in inputs.items()}}
        with unittest.mock.patch.dict(os.environ, env), contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(io.StringIO()):
            return module.run(main), seen, attempt / "websec-summary.md"

    def test_the_large_repository_inputs_reach_the_cli(self):
        code, seen, summary = self.action(diff="origin/main", only_changed="true", only="a/, b.py", exclude="gen/*.html", max_source_bytes="1G")
        self.assertEqual(code, 0)
        argv = " ".join(seen[0])
        for part in ("--diff origin/main", "--only-changed", "--only a/", "--only b.py", "--exclude gen/*.html", "--max-source-bytes 1G"):
            self.assertIn(part, argv)
        cli.build_parser().parse_args(seen[0])
        self.assertIn("not evaluated: 7", summary.read_text())

    def test_only_changed_without_a_ref_is_refused(self):
        self.assertEqual(self.action(only_changed="true")[:2], (2, []))
        self.assertEqual(self.action(diff="origin/main", only_changed="yes")[:2], (2, []))

    def test_the_action_declares_and_forwards_each_input(self):
        text = (ROOT / "action.yml").read_text()
        for name in ("only-changed", "only", "exclude", "max-source-bytes"):
            self.assertIn(f"\n  {name}:\n", text)
            self.assertIn("WEBSEC_INPUT_%s: ${{ inputs.%s }}" % (name.upper().replace("-", "_"), name), text)

    def test_the_documented_commands_are_valid(self):
        for page in ("README.md", "docs/guides/monorepo.md"):
            text = (ROOT / page).read_text()
            commands = re.findall(r"websec run \. (--(?:diff|baseline)[^\n`]*--out websec-out)", text)
            self.assertGreaterEqual(len(commands), 2, page)
            for command in commands:
                cli.build_parser().parse_args(["run", ".", *shlex.split(command)])


if __name__ == "__main__":
    unittest.main()
