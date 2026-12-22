"""Spec 003: the faster read path, lexers and pattern filter give the same results as before."""
from pathlib import Path
import importlib
import os
import pkgutil
import random
import re
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
import websec_validator.extractors as extractors  # noqa: E402
from websec_validator.extractors import StackExtractor, base, jvm, prefilter, routes, run_all, syntax  # noqa: E402
from websec_validator.extractors.prefilter import (  # noqa: E402
    MIN_TEXT, Alternatives, Prefiltered, _alternatives, filtered, prefiltered, required_literals)


class RepeatedReadTests(unittest.TestCase):
    # @req specs/003-large-monorepo-scans/spec.md#FR-006

    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._dir.cleanup)
        self.outer = Path(self._dir.name).resolve()
        self.root = self.outer / "repo"
        (self.root / "src").mkdir(parents=True)
        self.file = self.root / "src" / "app.py"
        self.file.write_text("inside = 1\n")
        self.ctx = base.RepoContext(self.root)

    def test_a_repeated_read_does_not_resolve_the_path_again(self):
        self.assertEqual(self.ctx.text(self.file), "inside = 1\n")
        with patch.object(Path, "resolve", side_effect=AssertionError("resolved again")):
            self.assertEqual(self.ctx.text(self.file), "inside = 1\n")

    def test_a_file_replaced_by_an_outside_symlink_is_refused(self):
        self.assertTrue(self.ctx.text(self.file))
        secret = self.outer / "secret.py"
        secret.write_text("outside = 1\n")
        self.file.unlink()
        self.file.symlink_to(secret)
        self.assertEqual(self.ctx.text(self.file), "")

    def test_a_swapped_parent_directory_is_refused(self):
        self.assertTrue(self.ctx.text(self.file))
        outside = self.outer / "outside"
        outside.mkdir()
        (outside / "app.py").write_text("outside = 1\n")
        (self.root / "src").rename(self.outer / "moved")
        (self.root / "src").symlink_to(outside, target_is_directory=True)
        self.assertEqual(self.ctx.text(self.file), "")

    def test_a_deleted_file_is_refused(self):
        self.assertTrue(self.ctx.text(self.file))
        self.file.unlink()
        self.assertEqual(self.ctx.text(self.file), "")

    def test_a_new_exclusion_applies_to_a_file_that_was_read(self):
        self.assertTrue(self.ctx.text(self.file))
        self.ctx.excludes.append("src")
        self.assertEqual(self.ctx.text(self.file), "")

    def test_a_walked_file_resolves_like_the_full_check(self):
        link_target = self.outer / "outside.py"
        link_target.write_text("secret = 1\n")
        (self.root / "src" / "alias.py").symlink_to(self.file)
        (self.root / "src" / "escape.py").symlink_to(link_target)
        (self.root / "linked").symlink_to(self.outer, target_is_directory=True)
        ctx = base.RepoContext(self.root)
        for path in ctx._files:
            self.assertEqual(ctx._verified[(path, True)][1], path.resolve(strict=True))
        names = {ctx.rel(path) for path in ctx._files}
        self.assertIn("src/alias.py", names)
        self.assertFalse({"src/escape.py", "linked/outside.py"} & names)

    def test_a_directory_swapped_after_the_walk_is_not_read(self):
        ctx = base.RepoContext(self.root)
        other = self.outer / "other"
        other.mkdir()
        os.link(self.file, other / "app.py")          # same inode, so only the path check can refuse it
        (self.root / "src").rename(self.outer / "old")
        (self.root / "src").symlink_to(other, target_is_directory=True)
        self.assertEqual(ctx.text(self.file), "")

    def test_glob_keeps_walk_order_and_path_semantics(self):
        for rel in ("b/Dockerfile", "a/x/Dockerfile", "Dockerfile", "a/Dockerfile.dev", "a/x/y.sql"):
            path = self.root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("x\n")
        ctx = base.RepoContext(self.root)
        for pattern in ("**/Dockerfile", "Dockerfile*", "a/**/*", "*.sql", "a/x/*", "**"):
            expected = [path for path in ctx._files
                        if base._glob_matches(path.relative_to(self.root), pattern)]
            self.assertEqual(ctx.glob(pattern), expected, pattern)


def _reference_mask(text: str) -> str:
    """The character-by-character definition that `jvm.mask_literals` must reproduce."""
    out, i = list(text), 0
    while i < len(text):
        if text.startswith('"""', i):
            end = text.find('"""', i + 3)
            end = len(text) if end < 0 else end
            for j in range(i + 3, end):
                if out[j] != "\n":
                    out[j] = " "
            i = end + 3
        elif text[i] in "\"'":
            quote, i = text[i], i + 1
            while i < len(text) and text[i] != quote and text[i] != "\n":
                step = 2 if text[i] == "\\" else 1
                for j in range(i, min(i + step, len(text))):
                    out[j] = " "
                i += step
            i += 1
        else:
            i += 1
    return "".join(out)


class LexerEquivalenceTests(unittest.TestCase):
    # @req specs/003-large-monorepo-scans/spec.md#SC-003

    TOKENS = ['"', "'", "`", "\\", "\n", "//", "/*", "*/", "#", "(", ")", "[", "]", "{", "}", "a", '"""', " ", "é"]

    def samples(self, count=4000):
        source = random.Random(3)
        return ("".join(source.choice(self.TOKENS) for _ in range(source.randint(1, 40))) for _ in range(count))

    def test_mask_literals_matches_its_definition(self):
        for text in self.samples():
            self.assertEqual(jvm.mask_literals(text), _reference_mask(text), repr(text))

    def test_comment_removal_keeps_length_and_newlines(self):
        for text in self.samples():
            for suffix in (".js", ".java", ".rb", ".php"):
                clean = syntax.without_comments(text, suffix)
                self.assertEqual(len(clean), len(text))
                self.assertEqual([i for i, c in enumerate(clean) if c == "\n"],
                                 [i for i, c in enumerate(text) if c == "\n"])

    def test_comment_markers_in_strings_stay(self):
        self.assertEqual(syntax.without_comments('a = "http://x"; // gone', ".js"), 'a = "http://x";        ')
        self.assertEqual(syntax.without_comments("a = 1 # gone\nb", ".rb"), "a = 1       \nb")

    def test_derived_results_are_reused_only_inside_a_scan(self):
        text = "function f() { return '" + "x" * 300 + "' }"

        @syntax.with_derived_text_cache
        def scan():
            return syntax.js_functions(text), syntax.js_functions(text)

        first, second = scan()
        self.assertIs(first, second)
        self.assertIsNot(syntax.js_functions(text), syntax.js_functions(text))


def _module_patterns():
    seen = set()

    def visit(name, value, depth=0):
        if isinstance(value, (re.Pattern, Prefiltered)):
            if id(value) not in seen:
                seen.add(id(value))
                yield name, getattr(value, "_pattern", value)
        elif depth < 3 and isinstance(value, dict):
            for key, item in value.items():
                yield from visit(f"{name}[{key!r}]", item, depth + 1)
        elif depth < 3 and isinstance(value, (tuple, list, set, frozenset)):
            for item in value:
                yield from visit(name, item, depth + 1)

    for info in pkgutil.iter_modules(extractors.__path__):
        module = importlib.import_module("websec_validator.extractors." + info.name)
        for name, value in list(vars(module).items()):
            yield from visit(f"{info.name}.{name}", value)


class ConcurrentNoirTests(unittest.TestCase):
    # @req specs/003-large-monorepo-scans/spec.md#FR-007

    def scan(self, noir):
        with tempfile.TemporaryDirectory() as td, patch.object(routes, "_noir_scan", noir):
            (Path(td) / "app.py").write_text("x = 1\n")
            return run_all(Path(td), "t")

    def test_noir_runs_while_the_other_extractors_run(self):
        stack_done = threading.Event()
        original = StackExtractor.extract

        def stack(extractor, ctx, facts):
            try:
                return original(extractor, ctx, facts)
            finally:
                stack_done.set()

        def noir(_root, _excludes=None, status=None):
            status.update(state="ok" if stack_done.wait(30) else "failed", reason="")
            return [{"url": "/from-noir", "method": "GET"}]

        with patch.object(StackExtractor, "extract", stack):
            facts = self.scan(noir)
        self.assertEqual([row["path"] for row in facts["routes"]["endpoints"]], ["/from-noir"])

    def test_a_crash_in_noir_is_an_error_of_the_routes_extractor(self):
        def noir(*_args):
            raise RuntimeError("boom")

        facts = self.scan(noir)
        self.assertIn("boom", facts["routes"]["error"])
        self.assertEqual(facts["coverage"]["extractors"]["routes"]["outcome"], "error")


class PrefilterTests(unittest.TestCase):
    # @req specs/003-large-monorepo-scans/spec.md#FR-007
    # @req specs/003-large-monorepo-scans/spec.md#SC-003

    def test_literals_come_from_the_pattern(self):
        cases = {
            r"\bfoo\s*\(": ("foo",), r"foo|barbaz": ("barbaz", "foo"), r"(?:abc|x)": (), r"(?:abc)?def": ("def",),
            r"(?:abc)*": (), r"\w+": (), r"(?=abc)\w": (), r"[a]bcd": ("abcd",), r"ab|cd": (),
        }
        for pattern, expected in cases.items():
            self.assertEqual(required_literals(re.compile(pattern)), expected, pattern)
        self.assertEqual(required_literals(re.compile("FooBar", re.I)), ("foobar",))
        self.assertEqual(required_literals(re.compile("(?i:FooBar)")), (), "scoped flags are not modeled")

    def test_case_folding_outside_ascii_is_never_filtered(self):
        rx = prefiltered("masking", re.I)
        text = "ma\u017fking " + "x" * MIN_TEXT        # the long s matches `s` case-insensitively
        self.assertIsNotNone(re.compile("masking", re.I).search(text))
        self.assertIsNotNone(rx.search(text))

    def test_only_four_characters_outside_ascii_match_an_ascii_letter(self):
        rx = re.compile(r"[\x00-\x7f]", re.I)
        found = {chr(code) for code in range(128, sys.maxunicode + 1) if rx.match(chr(code))}
        self.assertEqual(found, set(prefilter._FOLDS_TO_ASCII))

    def test_accented_text_is_filtered(self):
        rx = prefiltered("masking|redact", re.I)
        text = "configura\u00e7\u00e3o " * 60
        self.assertFalse(rx.possible(text))
        self.assertEqual([m[0] for m in rx.finditer(text + "MASKING")], ["MASKING"])

    def test_every_detector_pattern_agrees_with_the_unfiltered_search(self):
        texts = []
        for path in sorted([*(ROOT / "tests").glob("test_*.py"), *(ROOT / "src").rglob("*.py")])[::9]:
            text = path.read_text(encoding="utf-8")
            texts += [text[:6000], text[-6000:]]
        texts += [text.encode("ascii", "ignore").decode() for text in texts]
        texts = list(dict.fromkeys(texts))        # most samples are ASCII already
        checked = 0
        for name, pattern in _module_patterns():
            candidate = filtered(pattern)          # the form that the scanner uses
            if not isinstance(candidate, Prefiltered):
                continue
            checked += 1
            if isinstance(candidate, Alternatives):
                continue                          # the next test compares every match of these
            for text in texts:
                if not candidate.possible(text):
                    self.assertIsNone(pattern.search(text), name)
        self.assertGreater(checked, 200)

    def test_every_detector_pattern_finds_the_same_matches_with_fewer_alternatives(self):
        texts = []
        for path in sorted([*(ROOT / "tests").glob("test_*.py"), *(ROOT / "src").rglob("*.py")])[::9]:
            text = path.read_text(encoding="utf-8").encode("ascii", "ignore").decode()
            texts += [text[:4000], text[-4000:], "\u00e7\u00e3o " + text[2000:5000]]
        texts = list(dict.fromkeys(texts))
        checked = reduced = 0
        for name, pattern in _module_patterns():
            candidate = filtered(pattern)
            if not isinstance(candidate, Alternatives):
                continue
            checked += 1
            for text in texts:
                if candidate._select(text) is pattern:
                    continue                      # the original pattern runs: nothing to compare
                self.assertEqual([m.span() for m in candidate.finditer(text)],
                                 [m.span() for m in pattern.finditer(text)], name)
            reduced += len(candidate._reduced)
        self.assertGreater(checked, 100)
        self.assertGreater(reduced, 50)

    def test_alternatives_are_split_only_at_the_top_level(self):
        for pattern in (r"foo(?:a|b)|[|]bar|ba\|z", r"[]|]foo|[^]|]bar", r"(?i)Foo|Bar(?=x|y)"):
            parts = _alternatives(re.compile(pattern))
            self.assertEqual("|".join(parts), re.sub(r"^\(\?i\)", "", pattern))
            self.assertEqual(len(parts), 3 if "baz" in pattern.replace("\\|", "") else 2, pattern)
        self.assertEqual(_alternatives(re.compile(r"(a)|b")), [], "a group would be renumbered")
        rx = prefiltered("alpha|alphabet|beta", re.I)
        text = "Alphabet BETA " + "x" * MIN_TEXT
        self.assertEqual([m[0] for m in rx.finditer(text)], ["Alpha", "BETA"])
        self.assertEqual(rx.sub("-", text)[:6], "-bet -")

    def test_the_filter_is_built_on_first_use(self):
        with patch.object(prefilter, "filtered", wraps=prefilter.filtered) as build:
            rx = prefiltered("needle|thread")
            self.assertEqual(rx.pattern, "needle|thread")
            build.assert_not_called()
            self.assertFalse(rx.possible("x" * MIN_TEXT))
            self.assertIsNone(rx.search("x" * MIN_TEXT))
            build.assert_called_once()
        plain = prefiltered(r"\d+")
        self.assertEqual(plain.findall("1 22"), ["1", "22"])
        self.assertTrue(plain.possible("x" * MIN_TEXT), "a pattern with no literals is never skipped")

    def test_the_wrapper_keeps_the_pattern_interface(self):
        rx, text = prefiltered(r"needle(\d)"), "needle1 needle2 " + "x" * MIN_TEXT
        self.assertIsInstance(rx, Prefiltered)
        self.assertEqual(rx.findall(text), ["1", "2"])
        self.assertEqual([m[1] for m in rx.finditer(text)], ["1", "2"])
        self.assertEqual(rx.sub("n", text)[:4], "n n ")
        self.assertEqual(rx.pattern, r"needle(\d)")
        self.assertIsNotNone(rx.match(text))
        empty = "y" * MIN_TEXT
        self.assertEqual((rx.search(empty), list(rx.finditer(empty)), rx.findall(empty), rx.sub("n", empty)),
                         (None, [], [], empty))


if __name__ == "__main__":
    os.chdir(ROOT)
    unittest.main()
