"""Spring Security as route-guard evidence (#241).

Two independent sources of authorization, each credited only where it applies:

* **Filter chains.** A `SecurityFilterChain` bean (or a legacy `WebSecurityConfigurerAdapter`) lists
  request rules in order; the first rule whose matcher covers a request decides it. A route is
  guarded when that rule is `authenticated()`/`hasRole(...)`/`access(...)`/`denyAll()`, and public
  when it is `permitAll()`/`anonymous()`. A chain applies to routes in its own Maven/Gradle module,
  or in a module that has it on its classpath (the shared-security-library layout; see `jvm_build`).
  Chains are tried in Spring's order (`@Order`), a scoped chain before a general one, the service's
  own chain before a library's. A chain switched off by `@Profile` or `@ConditionalOnProperty` in the
  service's base configuration decides nothing: an open development chain is not production policy.
* **Method security.** `@PreAuthorize`/`@PostAuthorize` (and `@Secured`, `@RolesAllowed`) on the
  handler or its class guard that handler, but only when `@EnableMethodSecurity` /
  `@EnableGlobalMethodSecurity` turns that annotation family on. `@PreAuthorize("permitAll()")`
  is not a guard.

What stays unresolved is reported as such, never as a guard: matchers built from values this analysis
cannot compute, XML `<http>` configuration, a transitive library chain with no sign that the service
activates it, a private security dependency outside the repository, and a module that depends on Spring
Security with no chain this analysis can see (Spring Boot's default secures everything, but a library
chain may relax it).
"""
from __future__ import annotations

import re

from .jvm import JVM_SUFFIXES, balanced_end, handler_for, handlers, mask_literals, string_literals
from .jvm_build import BuildGraph
from .jvm_conditions import Conditions, annotations_before, conditions_at, order_of, parse_conditions, split_top_level
from .syntax import without_comments

_CHAIN_MARKER = re.compile(r"authorizeHttpRequests|authorizeRequests|authorizeExchange|\bauthorize\s*\(")
_BEAN = re.compile(r"\b(?:SecurityFilterChain|SecurityWebFilterChain)\s+\w+\s*\(|"
                   r"\bfun\s+\w+\s*\([^)]*\)\s*:\s*(?:SecurityFilterChain|SecurityWebFilterChain)|"
                   r"\bvoid\s+configure\s*\(\s*(?:final\s+)?HttpSecurity\b")
_MATCHER = re.compile(r"\.\s*(requestMatchers|antMatchers|mvcMatchers|regexMatchers|pathMatchers"
                      r"|anyRequest|anyExchange)\s*\(")
_DECISION = re.compile(r"\s*\.\s*(permitAll|anonymous|authenticated|fullyAuthenticated|rememberMe|hasRole"
                       r"|hasAnyRole|hasAuthority|hasAnyAuthority|hasIpAddress|access|denyAll)\s*\(")
_KOTLIN_RULE = re.compile(r"\bauthorize\s*\(\s*(?:(?:HttpMethod\.(\w+))\s*,\s*)?(\"(?:\\.|[^\"\\])*\"|anyRequest|anyExchange)"
                          r"\s*,\s*(permitAll|anonymous|authenticated|fullyAuthenticated|denyAll|hasRole|hasAnyRole"
                          r"|hasAuthority|hasAnyAuthority|access)")
_SECURITY_MATCHER = re.compile(r"\.\s*(?:securityMatcher|antMatcher|mvcMatcher|regexMatcher)\s*\(|\bsecurityMatcher\s*\(")
_SECURITY_MATCHERS = re.compile(r"\bsecurityMatchers\s*\(")
_VERB = re.compile(r"(?:[\w.]*\bHttpMethod\s*\.\s*)?\"?(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE)\"?$")
_MATCHER_CALL = re.compile(r"(?:new\s+)?[\w.\s()]*?(\w+)\s*\((.*)\)$", re.S)
_IGNORING = re.compile(r"\.\s*ignoring\s*\(\s*\)\s*\.\s*(?:requestMatchers|antMatchers|mvcMatchers)\s*\(")
_PUBLIC = {"permitAll", "anonymous"}
_DENY = {"denyAll"}

_METHOD_ANNOTATION = re.compile(r"@(PreAuthorize|PostAuthorize|Secured|RolesAllowed|DenyAll|PermitAll)\b")
_FAMILY = {"PreAuthorize": "prepost", "PostAuthorize": "prepost", "Secured": "secured",
           "RolesAllowed": "jsr250", "DenyAll": "jsr250", "PermitAll": "jsr250"}
_SPRING_SECURITY_DEP = re.compile(r"spring[-.]boot[-.]starter[-.](?:security|oauth2[-.](?:resource[-.]server|client))|"
                                  r"spring[-.]security[-.](?:config|web)")
# A security library that is not in this repository can bring its own chain. Well-known libraries that
# do not configure request authorization are not that.
_PRIVATE_SECURITY = re.compile(r"(?:^|[-_.])security(?:[-_.]|$)", re.I)
_PUBLIC_GROUPS = re.compile(r"(?:org\.springframework|org\.owasp|jakarta|javax|org\.apache|com\.google|io\.quarkus|io\.micronaut"
                            r"|org\.eclipse|org\.jboss|io\.jsonwebtoken|com\.nimbusds|org\.bouncycastle|androidx)(?:\.|$)")


def ant_regex(pattern: str) -> re.Pattern:
    """Spring path pattern → regex. A trailing `/**` also matches the bare prefix (PathPattern)."""
    pattern = "/" + pattern.strip().lstrip("/")
    out, i = "", 0
    while i < len(pattern):
        if pattern.startswith("/**", i):
            out += "(?:/.*)?"
            i += 3
        elif pattern.startswith("**", i):
            out += ".*"
            i += 2
        elif pattern[i] == "*":
            out += "[^/]*"
            i += 1
        elif pattern[i] == "?":
            out += "[^/]"
            i += 1
        elif pattern[i] == "{":
            close = pattern.find("}", i)
            close = len(pattern) - 1 if close < 0 else close
            out += "[^/]+"
            i = close + 1
        else:
            out += re.escape(pattern[i])
            i += 1
    return re.compile(out.rstrip("/") + "/?$" if out not in ("", "/") else "/?$")


def _route_sample(path: str) -> str:
    """A concrete request path for a route template: `{id}` becomes one segment."""
    return "/" + re.sub(r"\{[^}/]*\}", "_p_", (path or "").strip().strip("/"))


class PathMatcher(str):
    """A path pattern that is a regular expression, or that covers one HTTP method only."""

    regex = False
    method = None


def _path_matches(pattern: str, method: str, sample: str) -> bool:
    limited = getattr(pattern, "method", None)
    if limited and method not in (limited, "ANY", "ALL"):
        return False
    try:
        if getattr(pattern, "regex", False):
            return bool(re.fullmatch(pattern, sample))
        return bool(ant_regex(pattern).match(sample))
    except re.error:
        return False


def _patterns(args: str, resolve) -> tuple[list[str], bool, bool]:
    """(patterns, all resolved, any argument that is not an HTTP method) of a matcher's arguments."""
    patterns, complete, has_target = [], True, False
    for part in split_top_level(args):
        if _VERB.match(part):
            continue
        has_target = True
        values = resolve(part)
        # `withDefaults().matcher(...)`: an empty call before the matcher carries no pattern.
        call = _MATCHER_CALL.match(re.sub(r"\(\s*\)", "", part)) if values is None else None
        if call and "Negated" not in part and "->" not in part.split("(", 1)[0]:
            inner, inner_complete, _target = _patterns(call[2], resolve)
            if "EndpointRequest" in part:
                inner = [f"/actuator/{name}/**" for name in inner] or ["/actuator/**"]
                inner_complete = True
            if inner and inner_complete:
                verb = next((v for v in map(_VERB.match, split_top_level(call[2])) if v), None)
                regex = call[1] in ("regexMatcher", "RegexRequestMatcher")
                if verb or regex:
                    for index, pattern in enumerate(inner):
                        inner[index] = PathMatcher(pattern)
                        inner[index].regex = regex or getattr(pattern, "regex", False)
                        inner[index].method = verb[0].rsplit(".", 1)[-1] if verb else getattr(pattern, "method", None)
                values = inner
        if values is None:
            complete = False
        else:
            patterns += values
    return patterns, complete, has_target


def _chain_rules(text: str, masked: str, start: int, end: int, resolve) -> dict:
    rules, unresolved = [], []
    for matcher in _MATCHER.finditer(masked, start, end):
        close = balanced_end(masked, matcher.end() - 1)
        decision = _DECISION.match(masked, close)
        if not decision:
            continue
        args = text[matcher.end():close - 1]
        kind = matcher[1]
        method = None
        verb = next((v for v in (re.match(r"\s*(?:\w+\.)*HttpMethod\.(\w+)\s*$", part) for part in split_top_level(args)) if v), None)
        if verb:
            method = verb[1]
        if kind in ("anyRequest", "anyExchange"):
            patterns = ["/**"]
        else:
            patterns, complete, has_target = _patterns(args, resolve)
            if method and not has_target:
                patterns = ["/**"]           # `requestMatchers(HttpMethod.OPTIONS)` covers every path
            elif kind == "regexMatchers" or not complete or not patterns:
                unresolved.append(text[matcher.start():decision.end()].strip()[:120])
                if not patterns:
                    continue
        arg_close = balanced_end(masked, decision.end() - 1)
        verdict = decision[1]
        if verdict == "access" and "permitAll" in text[decision.end():arg_close]:
            verdict = "permitAll"
        rules.append({"method": method, "patterns": patterns, "decision": verdict,
                      "regex": kind == "regexMatchers", "pos": matcher.start(),
                      "evidence": re.sub(r"\s+", " ", text[matcher.start():arg_close]).strip()[:160]})
    for rule in _KOTLIN_RULE.finditer(masked, start, end):
        target = text[rule.start(2):rule.end(2)]
        patterns = ["/**"] if target in ("anyRequest", "anyExchange") else string_literals(target)
        rules.append({"method": rule[1], "patterns": patterns, "decision": rule[3], "regex": False,
                      "pos": rule.start(), "evidence": re.sub(r"\s+", " ", text[rule.start():rule.end()]).strip()[:160]})
    rules.sort(key=lambda row: row["pos"])  # Spring evaluates rules in declaration order
    scope, scope_unresolved = [], ""
    spans = [(masked.find("(", m.start()), m) for m in _SECURITY_MATCHER.finditer(masked, start, end)]
    for outer in _SECURITY_MATCHERS.finditer(masked, start, end):   # securityMatchers(m -> m.requestMatchers(...))
        spans += [(m.end() - 1, m) for m in _MATCHER.finditer(masked, outer.end(), balanced_end(masked, outer.end() - 1))]
    for opening, matcher in spans:
        close = balanced_end(masked, opening)
        patterns, complete, _target = _patterns(text[opening + 1:close - 1], resolve)
        scope.extend(patterns)
        if not complete or not patterns:
            scope_unresolved = re.sub(r"\s+", " ", text[matcher.start():close]).strip(" .")[:120]
    return {"rules": rules, "scope": scope, "scope_unresolved": scope_unresolved, "unresolved": unresolved}


def _chains_in(text: str, resolve) -> list[dict]:
    masked = mask_literals(text)
    chains = []
    for bean in _BEAN.finditer(masked):
        opening = masked.find("{", bean.end())
        if opening < 0:
            continue
        end = balanced_end(masked, opening)
        if not _CHAIN_MARKER.search(masked, opening, end):
            continue
        chain = _chain_rules(text, masked, opening, end, resolve)
        chain["line"] = text.count("\n", 0, bean.start()) + 1
        chain["conditions"], annotations = conditions_at(text, masked, bean.start())
        # The legacy adapter carries its order on the class and defaults to 100, before any plain bean.
        chain["order"] = 100 if "configure" in bean[0] and "@Order" not in text else order_of(
            text if "configure" in bean[0] else annotations)
        names = [match[1] for match in re.finditer(r"\bclass\s+(\w+)", masked[:bean.start()])]
        chain["classes"] = names
        chains.append(chain)
    ignored = []
    for ignoring in _IGNORING.finditer(masked):
        close = balanced_end(masked, ignoring.end() - 1)
        ignored.extend(_patterns(text[ignoring.end():close - 1], resolve)[0])
    if ignored:
        first = _IGNORING.search(masked)
        chains.append({"rules": [{"method": None, "patterns": ignored, "decision": "permitAll", "regex": False,
                                  "evidence": "web.ignoring() " + ", ".join(ignored)[:120]}],
                       "scope": ignored, "scope_unresolved": "", "unresolved": [], "line": 0, "ignoring": True, "order": 0,
                       "classes": [], "conditions": conditions_at(text, masked, first.start())[0]})
    return chains


def _rule_matches(rule: dict, method: str, sample: str) -> bool:
    if rule["method"] and method not in (rule["method"], "ANY", "ALL"):
        return False
    for pattern in rule["patterns"]:
        try:
            if re.fullmatch(pattern, sample) if rule["regex"] else _path_matches(pattern, method, sample):
                return True
        except re.error:
            continue
    return False


class SpringSecurity:
    """Repository-wide Spring Security facts, resolved per route on demand."""

    def __init__(self, ctx):
        self.ctx = ctx
        self.build = BuildGraph(ctx)
        self.conditions = Conditions(ctx)
        self.chains: list[dict] = []           # each with "file" and "module"
        self.method_security: list = []        # (module, enabled annotation families, conditions)
        self._handlers: dict = {}
        self._activated: dict = {}
        self._views: dict = {}
        for path in ctx.code_files:
            if path.suffix.lower() not in JVM_SUFFIXES:
                continue
            rel = ctx.rel(path)
            raw = ctx.text(path)
            if not raw or not re.search(r"springframework\.security|EnableMethodSecurity|"
                                        r"EnableGlobalMethodSecurity|SecurityFilterChain|HttpSecurity", raw):
                continue
            text = without_comments(raw, path.suffix.lower())
            module = self.build.module(rel)
            for chain in _chains_in(text, lambda value, rel=rel: self.conditions.strings(value, rel)):
                chain.update(file=rel, module=module, package=_package(text))
                self.chains.append(chain)
            for families, block in _enabled_families(text):
                self.method_security.append((module, families, parse_conditions(block)))

    # -- applicability ---------------------------------------------------------------------------
    def _relation(self, module: str, source_module: str) -> str:
        """"own" | "direct" | "transitive" | "" (not on this module's classpath)."""
        if module == source_module:
            return "own"
        if source_module and module.startswith(source_module + "/"):
            return ""  # a parent aggregator's code is not its children's classpath
        return self.build.classpath(module).get(source_module, "")

    def _activates(self, module: str, chain: dict) -> bool:
        """Does anything switch a transitive library's chain on in this service?

        Auto-configuration metadata of the library, an import by class name, or a component scan that
        reaches its package.
        """
        key = (module, chain["file"], chain["line"])
        if key not in self._activated:
            resources = self.ctx.root / chain["module"] / "src/main/resources/META-INF"
            metadata = "\n".join(self.ctx.text(resources / name) for name in (
                "spring.factories", "spring/org.springframework.boot.autoconfigure.AutoConfiguration.imports"))
            found = any(re.search(rf"\b{name}\b", metadata) for name in chain["classes"])
            prefix = module + "/" if module else ""
            for path in self.ctx.code_files if not found else ():
                rel = self.ctx.rel(path)
                if path.suffix.lower() not in JVM_SUFFIXES or not rel.startswith(prefix):
                    continue
                text = self.ctx.text(path)
                if "@Import" in text and any(re.search(rf"\b{name}\b", text) for name in chain["classes"]):
                    found = True
                elif "@SpringBootApplication" in text or "@ComponentScan" in text:
                    scanned = [_package(text), *string_literals(" ".join(
                        re.findall(r"@(?:SpringBootApplication|ComponentScan)\s*\(([^)]*)\)", text)))]
                    found = any(root and (chain["package"] + ".").startswith(root + ".") for root in scanned)
                if found:
                    break
            self._activated[key] = found
        return self._activated[key]

    def _view(self, module: str) -> dict:
        """The chains that decide requests of this module, in Spring's order, and what was set aside."""
        if module not in self._views:
            chains, off = [], []
            for index, chain in enumerate(self.chains):
                relation = self._relation(module, chain["module"])
                if not relation or (relation == "transitive" and not self._activates(module, chain)):
                    continue
                reason = self.conditions.inactive(chain["conditions"], module)
                if reason:
                    off.append(f"{chain['file']}:{chain['line']} applies only with {reason}")
                    continue
                chains.append((chain["order"], not (chain["scope"] or chain["scope_unresolved"]), relation != "own",
                               index, chain))
            own = any(not library and not chain.get("ignoring") for _o, _g, library, _i, chain in chains)
            ordered = [chain for _o, _g, library, _i, chain in sorted(chains, key=lambda row: row[:4])
                       if not (own and library and any(row["kind"] == "fallback" for row in chain["conditions"]))]
            families = set()
            for source_module, enabled, conditions in self.method_security:
                if self._relation(module, source_module) and not self.conditions.inactive(conditions, module):
                    families |= enabled
            self._views[module] = {"chains": ordered, "off": off, "families": families}
        return self._views[module]

    def unread(self, rel: str, skipped: set) -> set:
        """Files of this route's module and of its library modules that the read budget left out."""
        module = self.build.module(rel)
        modules = {module, *self.build.classpath(module)}
        return {path for path in skipped if self.build.module(path) in modules}

    def _handler_rows(self, rel: str) -> list[dict]:
        if rel not in self._handlers:
            path = self.ctx.root / rel
            raw = self.ctx.text(path)
            self._handlers[rel] = handlers(without_comments(raw, path.suffix.lower())) if raw else []
        return self._handlers[rel]

    # -- per route -------------------------------------------------------------------------------
    def route(self, rel: str, method: str, path: str) -> dict | None:
        """Guard evidence for one route in a JVM handler file, or None when Spring Security says nothing."""
        if not rel or ("." + rel.rsplit(".", 1)[-1]).lower() not in JVM_SUFFIXES:
            return None
        module = self.build.module(rel)
        view = self._view(module)
        method = (method or "").upper()
        result: dict = {"guarded": False, "evidence": [], "unverified": [], "public_rule": None}

        families = view["families"]
        for row in handler_for(self._handler_rows(rel), method, path):
            for scope, block in (("method", row["annotations"]), ("class", row["class_annotations"])):
                for annotation in _METHOD_ANNOTATION.finditer(block):
                    name = annotation[1]
                    value = block[annotation.end():annotation.end() + 200]
                    if name == "PermitAll" or (name in ("PreAuthorize", "PostAuthorize")
                                               and re.match(r"\s*\(\s*\"\s*permitAll\s*\(\s*\)\s*\"", value)):
                        continue
                    if _FAMILY[name] in families:
                        result["guarded"] = True
                        result["evidence"].append(f"@{name} on the {scope} ({row['class']}.{row['name']})")
                    else:
                        result["unverified"].append(
                            f"@{name} on the {scope} is not enforced unless method security enables it "
                            "(@EnableMethodSecurity" + ("" if _FAMILY[name] == "prepost" else
                                                         f"({_FAMILY[name]}Enabled = true)") + "); none was found")
                if result["guarded"]:
                    break

        sample = _route_sample(path)
        ordered = [chain for chain in view["chains"] if not chain.get("ignoring")]
        ignoring = [chain for chain in view["chains"] if chain.get("ignoring")]
        unclear = ""        # an open chain whose reach is unknown and that Spring tries first
        for chain in ignoring:
            if _rule_matches(chain["rules"][0], method, sample):
                result["public_rule"] = f"{chain['file']}: {chain['rules'][0]['evidence']} (security filters skipped)"
                return result if result["guarded"] else dict(result, decided=True)
        for chain in ordered:
            if chain["scope_unresolved"]:
                if any(rule["decision"] in _PUBLIC for rule in chain["rules"]):
                    unclear = unclear or (f"{chain['file']}:{chain['line']}: the reach of an open filter chain could not "
                                          f"be computed: {chain['scope_unresolved']}")
                continue
            if chain["scope"] and not any(_path_matches(p, method, sample) for p in chain["scope"]):
                continue
            for rule in chain["rules"]:
                if not _rule_matches(rule, method, sample):
                    continue
                where = f"{chain['file']}:{chain['line']}: {rule['evidence']}"
                if rule["decision"] in _PUBLIC:
                    result["public_rule"] = where
                elif unclear and not result["guarded"]:
                    result.update(central_unresolved=True, central_note=unclear)
                    result["unverified"].append(unclear)
                    return result
                else:
                    result["guarded"] = True
                    result["evidence"].append("Spring Security " + where)
                if chain["unresolved"] and rule["decision"] not in _PUBLIC:
                    result["unverified"].append("matchers with non-literal arguments precede or follow this rule: "
                                                + "; ".join(chain["unresolved"][:3]))
                result["decided"] = True
                return result
            break  # the first chain that handles the request decides it, even with no matching rule
        if result["guarded"]:
            result["decided"] = True
            return result
        reason = self._central_security(module)
        if reason or view["chains"] or view["off"]:
            result["central_unresolved"] = True
            result["central_note"] = unclear or "; ".join(view["off"][:3]) or (reason if reason != "dependency" else "")
            result["unverified"].append("Spring Security is on this module's classpath but no filter chain rule "
                                        "covering this route was resolved (shared/auto-configured chain or "
                                        "Spring Boot's default); verify the effective policy")
            return result
        return None if not result["unverified"] else result

    def _central_security(self, module: str) -> str:
        """"dependency" when Spring Security is on the classpath, a note for a private library, or ""."""
        directory = module
        while True:
            if _SPRING_SECURITY_DEP.search(self.build.texts.get(directory, "")):
                return "dependency"
            if not directory:
                break
            directory = directory.rsplit("/", 1)[0] if "/" in directory else ""
        external = self.build.external(module)
        if any(_SPRING_SECURITY_DEP.search(name) for _group, name in external):
            return "dependency"
        for group, name in external:
            if group and _PRIVATE_SECURITY.search(name) and not _PUBLIC_GROUPS.match(group):
                return f"the dependency {group}:{name} is not in this repository, so its security configuration was not read"
        return ""


def _package(text: str) -> str:
    match = re.search(r"(?m)^\s*package\s+([\w.]+)", text)
    return match[1] if match else ""


def _enabled_families(text: str) -> list[tuple[set, str]]:
    """(annotation families, annotations around the enabling one) for each method-security switch."""
    rows, masked = [], mask_literals(text)
    for match in re.finditer(r"@Enable(?:(?:Reactive)?MethodSecurity|(Global)MethodSecurity)\b(\s*\([^)]*\))?", text):
        args, families = match[2] or "", set()
        for flag, family in (("prePostEnabled", "prepost"), ("securedEnabled", "secured"), ("jsr250Enabled", "jsr250")):
            # @EnableMethodSecurity turns pre/post on by default; the older global one turns nothing on.
            default = family == "prepost" and not match[1]
            if re.search(flag + r"\s*=\s*true", args) or (default and not re.search(flag + r"\s*=\s*false", args)):
                families.add(family)
        declaration = re.compile(r"\b(?:class|object|interface)\s+\w+").search(masked, match.end())
        block = annotations_before(text, masked, declaration.start())[0] if declaration else ""
        rows.append((families, block if match[0] in block else ""))
    return rows
