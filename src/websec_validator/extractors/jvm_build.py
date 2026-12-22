"""Which modules of the repository are on a JVM module's runtime classpath (Maven and Gradle).

A shared library reaches a service by more roads than one `<dependency>`: through another library, from
a parent POM, from a root `subprojects {}` block or from a convention plugin. This reads the build
files of the whole tree once and follows those roads. It is not a build tool: properties, version
catalogs and plugins outside the repository are not resolved, and test-only dependencies are left out.
"""
# @implements websec.large-monorepo-scans#FR-008
from __future__ import annotations

import posixpath
import re

from .jvm import BUILD_FILES, balanced_end, mask_literals
from .syntax import without_comments

_XML_COMMENT = re.compile(r"<!--.*?-->", re.S)
_NOT_DEPENDENCIES = re.compile(r"<(dependencyManagement|build|reporting|pluginRepositories)\b.*?</\1>", re.S)
_DEPENDENCY = re.compile(r"<dependency>(.*?)</dependency>", re.S)
_EXCLUSIONS = re.compile(r"<exclusions>.*?</exclusions>", re.S)
_PARENT = re.compile(r"<parent>(.*?)</parent>", re.S)
_GRADLE_LINE = re.compile(r"^\s*[\"']?(\w+)[\"']?\s*[( ]\s*(.+)$", re.M)
_GRADLE_PROJECT = re.compile(r"project\s*\(\s*(?:path\s*[:=]\s*)?['\"]([^'\"]+)['\"]")
_GRADLE_ACCESSOR = re.compile(r"\bprojects((?:\.\w+)+)")
_GRADLE_COORDINATE = re.compile(r"['\"]([\w.-]+):([\w.-]+)(?::[^'\"]*)?['\"]")
_GRADLE_SHARED = re.compile(r"\b(?:subprojects|allprojects)\s*\{")
_GRADLE_PLUGIN = re.compile(r"\bid\s*\(?\s*['\"]([\w.-]+)['\"]|apply\s*\(?\s*plugin\s*[:=]\s*['\"]([\w.-]+)['\"]")


def _tag(text: str, name: str) -> str:
    match = re.search(rf"<{name}>\s*([^<]*?)\s*</{name}>", text)
    return match[1] if match else ""


class BuildGraph:
    """Modules by directory, with their dependencies as `(group, name, scope, optional)`."""

    def __init__(self, ctx):
        self.texts: dict[str, str] = {}
        self.dependencies: dict[str, list[tuple]] = {}
        self._names: dict[str, list[str]] = {}
        self._parents: dict[str, str] = {}
        self._classpath: dict[str, dict[str, str]] = {}
        self._module_of: dict[str, str] = {}
        plugins: dict[str, str] = {}
        for name in ("*.gradle", "*.gradle.kts"):
            for path in ctx.glob("**/" + name, limit=20_000):
                if path.name not in BUILD_FILES:
                    plugins[re.sub(r"\.gradle(?:\.kts)?$", "", path.name)] = without_comments(ctx.text(path), ".kts")
        for name in BUILD_FILES:
            for path in ctx.glob("**/" + name, limit=20_000):
                directory = posixpath.dirname(ctx.rel(path))
                if directory in self.texts:
                    continue
                raw = ctx.text(path)
                self.texts[directory] = (_XML_COMMENT.sub(" ", raw) if name == "pom.xml"
                                         else without_comments(raw, ".kts"))
        parents = {}
        for directory, text in self.texts.items():
            own_name = posixpath.basename(directory)
            if "<project" in text:
                parent = _PARENT.search(text)
                own_name = _tag(_DEPENDENCY.sub(" ", _NOT_DEPENDENCIES.sub(" ", _PARENT.sub(" ", text))), "artifactId") or own_name
                if parent:
                    parents[directory] = parent[1]
                self.dependencies[directory] = self._maven(text)
            else:
                self.dependencies[directory] = self._gradle(text, plugins)
            self._names.setdefault(own_name, []).append(directory)
        for directory, block in parents.items():
            relative = re.search(r"<relativePath>\s*([^<]*?)\s*</relativePath>", block)
            guess = relative[1] if relative else ".."
            guess = posixpath.normpath(posixpath.join(directory, guess[:-7] if guess.endswith("pom.xml") else guess))
            guess = "" if guess == "." else guess
            named = self._names.get(_tag(block, "artifactId"), [])
            if guess in named:
                self._parents[directory] = guess
            elif len(named) == 1 and named[0] != directory:
                self._parents[directory] = named[0]

    @staticmethod
    def _maven(text: str) -> list[tuple]:
        rows = []
        for block in _DEPENDENCY.findall(_NOT_DEPENDENCIES.sub(" ", text)):
            block = _EXCLUSIONS.sub(" ", block)
            scope = _tag(block, "scope") or "compile"
            if scope != "test":
                rows.append((_tag(block, "groupId"), _tag(block, "artifactId"), scope, _tag(block, "optional") == "true"))
        return rows

    @staticmethod
    def _gradle(text: str, plugins: dict[str, str]) -> list[tuple]:
        rows = []
        texts = [text] + [plugins[name] for match in _GRADLE_PLUGIN.finditer(text)
                          for name in (match[1] or match[2],) if name in plugins]
        for source in texts:
            for line in _GRADLE_LINE.finditer(source):
                if re.match(r"(?i)test|androidTest|integrationTest|classpath|id$", line[1]):
                    continue
                scope = "provided" if line[1] in ("compileOnly", "annotationProcessor", "kapt") else "compile"
                for project in _GRADLE_PROJECT.finditer(line[2]):
                    rows.append(("", project[1].strip(":").replace(":", "/"), scope, False))
                for accessor in _GRADLE_ACCESSOR.finditer(line[2]):
                    rows.append(("", re.sub(r"([a-z0-9])([A-Z])", r"\1-\2", accessor[1].strip(".")).lower().replace(".", "/"),
                                 scope, False))
                for coordinate in _GRADLE_COORDINATE.finditer(line[2]):
                    rows.append((coordinate[1], coordinate[2], scope, False))
        return rows

    # -- lookups -----------------------------------------------------------------------------------
    def module(self, rel: str) -> str:
        """Directory of the nearest build file above `rel` ("" for the root)."""
        directory = posixpath.dirname(rel.replace("\\", "/"))
        if directory not in self._module_of:
            found = directory
            while found and found not in self.texts:
                found = posixpath.dirname(found)
            self._module_of[directory] = found
        return self._module_of[directory]

    def _directories(self, name: str) -> list[str]:
        """Modules a dependency name can mean. A Gradle path names a directory; a bare name, a module."""
        base = posixpath.basename(name)
        named = [d for d in self._names.get(base, []) if "/" not in name or d == name or d.endswith("/" + name)]
        if named or "/" not in name:
            return named
        return self._names.get(base, [])

    def declared(self, module: str) -> list[tuple]:
        """The module's dependencies with those it inherits from a parent POM or a shared Gradle block."""
        rows, seen, current = list(self.dependencies.get(module, [])), {module}, module
        while (current := self._parents.get(current)) is not None and current not in seen:
            seen.add(current)
            rows += self.dependencies.get(current, [])
        directory = module
        while directory:
            directory = posixpath.dirname(directory)
            text = self.texts.get(directory, "")
            if text and "<project" not in text:
                masked = mask_literals(text)
                for block in _GRADLE_SHARED.finditer(masked):
                    rows += self._gradle(text[block.end():balanced_end(masked, block.end() - 1)], {})
        return rows

    def classpath(self, module: str) -> dict[str, str]:
        """Repository modules at runtime: directory → "direct" (declared or inherited) or "transitive"."""
        if module not in self._classpath:
            found: dict[str, str] = {}
            queue = [(row, "direct") for row in self.declared(module)]
            while queue:
                (_group, name, scope, optional), hop = queue.pop(0)
                if hop == "transitive" and (optional or scope == "provided"):
                    continue
                for directory in self._directories(name):
                    if directory != module and directory not in found:
                        found[directory] = hop
                        queue += [(row, "transitive") for row in self.declared(directory)]
            self._classpath[module] = found
        return self._classpath[module]

    def external(self, module: str) -> list[tuple]:
        """(group, name) of everything on the classpath that is not a module of this repository."""
        rows = []
        for directory in (module, *self.classpath(module)):
            rows += [(group, name) for group, name, _scope, _optional in self.declared(directory)
                     if not self._directories(name)]
        return rows
