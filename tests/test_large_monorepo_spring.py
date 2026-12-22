"""Spec 003: one security library shared by many Spring services."""
import unittest

from _jvm_repo import SECURITY_DEP, TempRepo
from websec_validator import baseline, gate
from websec_validator.extractors.hygiene_policy import agent_shell_environment
from websec_validator.extractors.jvm import mask_literals
from websec_validator.extractors.jvm_conditions import flatten_config, order_of, parse_conditions
from websec_validator.findings import GROUP_UNDECIDED_FROM, build_ledger

LIB = "libs/security/"
JAVA = "src/main/java/com/acme/"
CHAIN = """package com.acme.%(pkg)s;
%(annotations)s
public class %(name)s {
    static final String PREFIX = "/api/internal/";
    @Bean
    %(bean)s
    SecurityFilterChain chain(HttpSecurity http) throws Exception {
        http%(scope)s.authorizeHttpRequests(a -> a.anyRequest().%(decision)s);
        return http.build();
    }
}
"""
CONTROLLER = """package com.acme.orders;
@RestController
public class OrderController {
    @GetMapping("/api/orders/{id}") public String get(@PathVariable String id) { return id; }
    @PostMapping("/api/orders") public String create(@RequestBody String body) { return body; }
    @PostMapping("/api/internal/sync") public String sync(@RequestBody String body) { return body; }
}
"""


def dep(artifact, extra="", group="com.acme"):
    return f"<dependency><groupId>{group}</groupId><artifactId>{artifact}</artifactId>{extra}</dependency>"


class SharedSecurity(TempRepo):
    def chain(self, rel, name, decision="authenticated()", annotations="@Configuration", bean="", scope="", pkg="security"):
        self.write(rel + JAVA + name + ".java", CHAIN % dict(
            name=name, decision=decision, annotations=annotations, bean=bean, scope=scope, pkg=pkg))

    def library(self, **kwargs):
        self.pom(LIB + "pom.xml", artifact="acme-security", extra=SECURITY_DEP)
        self.chain(LIB, "SharedSecurity", **kwargs)

    def service(self, extra=None, controller=CONTROLLER):
        self.pom("svc/pom.xml", artifact="svc", extra=dep("acme-security") if extra is None else extra)
        self.write("svc/" + JAVA + "OrderController.java", controller)

    def autoconfigured(self, *names):
        self.write(LIB + "src/main/resources/META-INF/spring/org.springframework.boot.autoconfigure.AutoConfiguration.imports",
                   "".join(f"com.acme.security.{name}\n" for name in names))

    def rows(self):
        return {row["path"]: row for row in self.facts()["authz"]["endpoint_guards"]}

    def missing(self):
        return [f for f in self.ledger() if f["attack_class"] == "missing-auth"]


class ModuleGraphTests(SharedSecurity):
    # @req specs/003-large-monorepo-scans/spec.md#FR-008

    def test_a_shared_library_guards_a_plain_controller(self):
        self.library()
        self.service()
        self.assertEqual(self.missing(), [])
        self.assertTrue(self.rows()["/api/orders/{id}"]["guarded"])

    def test_a_service_that_really_is_open_is_reported(self):
        self.library()
        self.service()
        self.chain("svc/", "OpenSecurity", decision="permitAll()")
        found = self.missing()
        self.assertEqual({(f["location"], f["severity"]) for f in found if f["method"] == "POST"},
                         {("/api/orders", "HIGH"), ("/api/internal/sync", "HIGH")})
        self.assertIn("permitAll", found[0]["evidence"][-1]["detail"])

    def test_a_library_that_opens_everything_is_reported(self):
        self.library(decision="permitAll()")
        self.service()
        self.assertTrue(self.missing())

    def test_a_dependency_inherited_from_the_parent_pom(self):
        self.library()
        self.write("pom.xml", "<project><artifactId>parent</artifactId><dependencies>" + dep("acme-security")
                   + "</dependencies></project>")
        self.write("svc/pom.xml", "<project><parent><groupId>com.acme</groupId><artifactId>parent</artifactId></parent>"
                                  "<artifactId>svc</artifactId></project>")
        self.write("svc/" + JAVA + "OrderController.java", CONTROLLER)
        self.assertEqual(self.missing(), [])

    def test_a_managed_or_test_dependency_is_not_on_the_classpath(self):
        for block in ("<dependencyManagement><dependencies>" + dep("acme-security") + "</dependencies></dependencyManagement>",
                      "<dependencies>" + dep("acme-security", "<scope>test</scope>") + "</dependencies>"):
            with self.subTest(block=block[:20]):
                self.library()
                self.write("svc/pom.xml", f"<project><artifactId>svc</artifactId>{block}</project>")
                self.write("svc/" + JAVA + "OrderController.java", CONTROLLER)
                self.assertEqual({f["severity"] for f in self.missing() if f["method"] == "POST"}, {"HIGH"})

    def test_a_transitive_library_counts_when_something_activates_it(self):
        self.library()
        self.pom("libs/web/pom.xml", artifact="acme-web", extra=dep("acme-security"))
        self.service(extra=dep("acme-web"))
        row = self.rows()["/api/orders"]
        self.assertFalse(row["guarded"])
        self.assertTrue(row["central_auth_unresolved"])
        self.autoconfigured("SharedSecurity")
        self.assertTrue(self.rows()["/api/orders"]["guarded"])

    def test_gradle_projects_and_shared_blocks(self):
        for build, root in (("dependencies { implementation(project(\":libs:security\")) }", ""),
                            ("dependencies { implementation(projects.libs.security) }", ""),
                            ("", "subprojects {\n  dependencies {\n    implementation project(':libs:security')\n  }\n}\n")):
            with self.subTest(build=build, root=root[:11]):
                self.write("build.gradle.kts", root)
                self.write(LIB + "build.gradle.kts", 'dependencies { api("org.springframework.boot:spring-boot-starter-security") }')
                self.chain(LIB, "SharedSecurity")
                self.write("svc/build.gradle.kts", "plugins { java }\n" + build)
                self.write("svc/" + JAVA + "OrderController.java", CONTROLLER)
                self.assertTrue(self.rows()["/api/orders"]["guarded"])

    def test_a_private_security_library_outside_the_repository_is_undecided(self):
        self.service(extra=dep("shared-security-starter", group="com.acme.shared"))
        found = self.missing()
        self.assertEqual({f["confidence"] for f in found}, {"LOW"})
        self.assertIn("not in this repository", str(found[0]["evidence"]))


class ChainSelectionTests(SharedSecurity):
    # @req specs/003-large-monorepo-scans/spec.md#FR-008

    OFF = '@Configuration\n@ConditionalOnProperty(name = "acme.security.enabled", havingValue = "false")'
    ON = '@Configuration\n@ConditionalOnProperty(name = "acme.security.enabled", havingValue = "true", matchIfMissing = true)'

    def test_an_open_development_chain_does_not_decide(self):
        self.library(annotations=self.ON)
        self.chain(LIB, "DevSecurity", decision="permitAll()", annotations=self.OFF)   # sorts first
        self.service()
        self.assertEqual(self.missing(), [])

    def test_it_does_decide_when_the_service_switches_security_off(self):
        self.library(annotations=self.ON)
        self.chain(LIB, "DevSecurity", decision="permitAll()", annotations=self.OFF)
        self.service()
        self.write("svc/src/main/resources/application.yml", "acme:\n  security:\n    enabled: false\n")
        self.assertEqual({f["severity"] for f in self.missing() if f["method"] == "POST"}, {"HIGH"})

    def test_a_setting_of_a_development_profile_is_not_the_default(self):
        self.library(annotations=self.ON)
        self.chain(LIB, "DevSecurity", decision="permitAll()", annotations=self.OFF)
        self.service()
        self.write("svc/src/main/resources/application.yml",
                   "server:\n  port: 1\n---\nspring:\n  config:\n    activate:\n      on-profile: local\n"
                   "acme:\n  security:\n    enabled: false\n")
        self.assertEqual(self.missing(), [])

    def test_only_a_development_chain_leaves_the_routes_undecided_not_guarded(self):
        self.library(decision="authenticated()", annotations='@Configuration\n@Profile("local")')
        self.service()
        row = self.rows()["/api/orders"]
        self.assertFalse(row["guarded"])
        self.assertIn("applies only with profile local", row["central_auth_note"])

    def test_a_scope_built_from_a_constant_opens_only_that_scope(self):
        self.library()
        self.service()
        self.chain("svc/", "InternalSecurity", decision="permitAll()", bean="@Order(1)", scope='.securityMatcher(PREFIX + "**")')
        rows = self.rows()
        self.assertTrue(rows["/api/orders"]["guarded"])
        self.assertFalse(rows["/api/internal/sync"]["guarded"])
        self.assertEqual([f["location"] for f in self.missing()], ["/api/internal/sync"])

    def test_a_matcher_builder_opens_only_its_path_and_method(self):
        self.library()
        self.service()
        self.chain("svc/", "WebhookSecurity", decision="permitAll()", bean="@Order(1)",
                   scope='.securityMatcher(PathPatternRequestMatcher.withDefaults()\n'
                         '                .matcher(HttpMethod.POST, "/api/orders"))')
        rows = self.rows()
        self.assertTrue(rows["/api/orders/{id}"]["guarded"])
        self.assertEqual([(f["method"], f["location"]) for f in self.missing()], [("POST", "/api/orders")])

    def test_a_guarded_scope_for_one_method_does_not_guard_the_others(self):
        self.library(decision="permitAll()")
        self.service()
        self.chain("svc/", "ReadSecurity", decision="authenticated()", bean="@Order(1)",
                   scope='.securityMatcher(antMatcher(HttpMethod.GET, "/api/orders"))')
        self.assertIn(("POST", "/api/orders"), [(f["method"], f["location"]) for f in self.missing()])

    def test_a_regular_expression_scope_is_a_regular_expression(self):
        self.library()
        self.service()
        self.chain("svc/", "InternalSecurity", decision="permitAll()", bean="@Order(1)",
                   scope='.securityMatcher(new OrRequestMatcher(\n                RegexRequestMatcher.regexMatcher(".*/internal/.*"),\n'
                         '                RegexRequestMatcher.regexMatcher("/error")))')
        self.assertTrue(self.rows()["/api/orders"]["guarded"])
        self.assertEqual([f["location"] for f in self.missing()], ["/api/internal/sync"])

    def test_an_open_scope_that_cannot_be_computed_is_undecided(self):
        self.library()
        self.service()
        self.chain("svc/", "InternalSecurity", decision="permitAll()", bean="@Order(1)", scope=".securityMatcher(paths.open())")
        row = self.rows()["/api/orders"]
        self.assertFalse(row["guarded"])
        self.assertTrue(row["central_auth_unresolved"])
        self.assertIn("could not be computed", row["central_auth_note"])

    def test_the_own_chain_comes_before_the_library_chain(self):
        self.library()
        self.service()
        self.chain("svc/", "ZOwnSecurity", decision="permitAll()")
        self.assertTrue(self.missing())

    def test_condition_order_and_configuration_parsers(self):
        rows = parse_conditions('@ConditionalOnProperty(prefix = "a.b", name = {"c", "d"}, havingValue = "x")')
        self.assertEqual(rows, [{"kind": "property", "names": ["a.b.c", "a.b.d"], "having": "x", "if_missing": False}])
        self.assertLess(order_of("@Order(Ordered.HIGHEST_PRECEDENCE + 20)"), order_of("@Order(5)"))
        self.assertLess(order_of("@Order(5)"), order_of("@Bean"))
        self.assertEqual(flatten_config("a:\n  my-key: x # note\n  b: 'y'\n", "yml"), {"a.mykey": "x", "a.b": "y"})
        self.assertEqual(flatten_config("a.my-key=x\n#c=1\n", "properties"), {"a.mykey": "x"})


class UndecidedGroupTests(SharedSecurity):
    # @req specs/003-large-monorepo-scans/spec.md#FR-009

    def many(self, count, extra=""):
        routes = "\n".join(f'    @PostMapping("/r{i}") public String r{i}(@RequestBody String b) {{ return b; }}' for i in range(count))
        self.service(extra=SECURITY_DEP, controller="@RestController\npublic class OrderController {\n" + routes + extra + "\n}\n")

    def test_undecided_routes_become_one_finding_for_each_service(self):
        self.many(12)
        found = self.missing()
        self.assertEqual(len(found), 1)
        self.assertEqual((found[0]["severity"], found[0]["confidence"], len(found[0]["members"])), ("MEDIUM", "LOW", 12))
        self.assertIn("svc", found[0]["location"])

    def test_a_few_routes_stay_a_list(self):
        self.many(GROUP_UNDECIDED_FROM - 1)
        self.assertEqual(len(self.missing()), GROUP_UNDECIDED_FROM - 1)

    def test_an_open_route_is_never_grouped(self):
        self.many(12)
        self.chain("svc/", "OpenSecurity", decision="permitAll()", scope='.securityMatcher("/r1")')
        found = self.missing()
        self.assertEqual(sorted((f["location"], f["severity"]) for f in found if not f.get("members")), [("/r1", "HIGH")])
        self.assertEqual([len(f["members"]) for f in found if f.get("members")], [11])

    def test_a_changed_handler_file_puts_the_group_in_the_change(self):
        self.many(12)
        found = self.missing()[0]
        handler = "svc/" + JAVA + "OrderController.java"
        self.assertEqual(gate.scope_state(found, [handler], self.root), "in-scope")
        self.assertEqual({row["file"] for row in found["members"]}, {handler})

    def test_a_known_set_of_routes_is_a_known_group_and_a_new_route_is_new(self):
        self.many(12)
        ledger = build_ledger(self.facts(), None)
        group = next(f for f in ledger["findings"] if f.get("members"))
        old = [{"attack_class": "missing-auth", "fingerprint": row["fingerprint"], "fingerprint_version": 2,
                "severity": "MEDIUM", "location": row["path"], "method": row["method"], "file": row["file"],
                "category": "access-control", "rule_id": "missing-route-guard", "service_id": group["service_id"]}
               for row in group["members"]]
        compact = baseline.build_compact(baseline.annotate(ledger))["entries"]
        for known in (old, compact):
            self.many(12)
            state = baseline.diff(build_ledger(self.facts(), None), baseline.Baseline(known))
            self.assertEqual([f["title"] for f in state["new"] if f.get("members")], [])
            self.many(13)
            state = baseline.diff(build_ledger(self.facts(), None), baseline.Baseline(known))
            self.assertEqual(len([f for f in state["new"] if f.get("members")]), 1)

    def test_a_route_that_leaves_a_known_group_is_known_unless_it_became_worse(self):
        self.many(12)
        compact = baseline.build_compact(baseline.annotate(build_ledger(self.facts(), None)))["entries"]
        self.many(GROUP_UNDECIDED_FROM - 1)                       # most of the routes are gone
        state = baseline.diff(build_ledger(self.facts(), None), baseline.Baseline(compact))
        states = [f["baseline_state"] for f in state["unchanged"] if f["attack_class"] == "missing-auth"]
        self.assertEqual(states, ["unchanged"] * (GROUP_UNDECIDED_FROM - 1))
        self.assertFalse([f for f in state["new"] if f["attack_class"] == "missing-auth"])
        self.chain("svc/", "OpenSecurity", decision="permitAll()", scope='.securityMatcher("/r1")')
        ledger = build_ledger(self.facts(), None)
        baseline.diff(ledger, baseline.Baseline(compact))
        open_route = next(f for f in ledger["findings"] if f["location"] == "/r1")
        self.assertEqual((open_route["severity"], open_route["baseline_state"]), ("HIGH", "changed"))

    def test_a_route_is_compared_with_its_own_severity_and_not_with_the_worst_of_its_group(self):
        self.many(12, extra='\n    @GetMapping("/read") public String read() { return ""; }')
        compact = baseline.build_compact(baseline.annotate(build_ledger(self.facts(), None)))["entries"]
        group = next(row for row in compact if row.get("members"))
        self.assertEqual((group["severity"], sorted({row["severity"] for row in group["members"]})), ("MEDIUM", ["LOW", "MEDIUM"]))
        self.chain("svc/", "OpenSecurity", decision="permitAll()", scope='.securityMatcher("/read")')
        ledger = build_ledger(self.facts(), None)
        baseline.diff(ledger, baseline.Baseline(compact))
        route = next(f for f in ledger["findings"] if f["location"] == "/read")
        self.assertEqual((route["severity"], route["baseline_state"]), ("MEDIUM", "changed"))

    def test_an_acknowledged_route_keeps_its_own_record(self):
        self.many(12)
        facts = self.facts()
        member = next(f for f in build_ledger(facts, None)["findings"] if f.get("members"))["members"][0]
        ledger = build_ledger(facts, None, None, [], {member["fingerprint"]: {"reason": "public by design", "expires": "2999-01-01"}})
        self.assertEqual([f["location"] for f in ledger["acknowledged"]], [member["path"]])
        self.assertEqual([len(f["members"]) for f in ledger["findings"] if f.get("members")], [11])


class AgentShellTests(unittest.TestCase):
    # @req specs/003-large-monorepo-scans/spec.md#FR-010

    def found(self, source, rel="src/main/java/com/acme/agent/ShellTool.java", suffix=".java"):
        return agent_shell_environment(rel, source, mask_literals(source), suffix, True)

    def test_a_number_is_not_a_command(self):
        self.assertEqual(self.found("""public class ShellTool {
    // llm agent tool
    void executeKill(long pgid) throws Exception {
        new ProcessBuilder("/bin/sh", "-c", "kill -9 -" + pgid).start();
    }
}"""), [])

    def test_a_typescript_number_is_not_a_command(self):
        self.assertEqual(self.found("function execute(pid: number) {\n  child_process.exec('kill -9 ' + pid);\n}\n",
                                    "src/tools/shell.ts", ".ts"), [])

    def test_text_beside_a_number_is_still_reported(self):
        for parameters, command in (("String command", "command"), ("long pgid, String command", '"kill " + pgid + command')):
            with self.subTest(parameters=parameters):
                rows = self.found("public class ShellTool {\n    void execute(" + parameters + ") throws Exception {\n"
                                  '        new ProcessBuilder("/bin/sh", "-c", ' + command + ").start();\n    }\n}\n")
                self.assertEqual([row["severity"] for row in rows], ["CRITICAL"])


if __name__ == "__main__":
    unittest.main()
