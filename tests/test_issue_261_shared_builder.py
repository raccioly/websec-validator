"""#261: a shared HTTP client builder bean mutated in place leaks a header into every client."""
import unittest

from _jvm_repo import TempRepo

CONFIG = '''package com.acme.demo;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.client.RestClient;
@Configuration
class HttpConfig {
    @Bean
    RestClient.Builder sharedBuilder() { return RestClient.builder(); }
}
'''
INTERNAL = '''package com.acme.demo;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;
@Component
class InternalClient {
    private final RestClient client;
    InternalClient(RestClient.Builder builder) {
        this.client = %s.defaultHeader("X-Internal-Auth", secret).build();
    }
}
'''


class SharedBuilderTests(TempRepo):
    def setUp(self):
        super().setUp()
        self.pom()

    def hits(self):
        return [row for row in self.ledger() if row.get("attack_class") == "shared-client-state"]

    def test_mutating_the_shared_singleton_is_flagged_high_for_a_credential_header(self):
        self.write("src/main/java/com/acme/demo/HttpConfig.java", CONFIG)
        self.write("src/main/java/com/acme/demo/InternalClient.java", INTERNAL % "builder.baseUrl(\"http://orders.internal\")")
        rows = self.hits()
        self.assertTrue(rows, "mutation of the shared builder must be reported")
        self.assertIn("HIGH", {r["severity"] for r in rows})   # the credential header; baseUrl alone is MEDIUM
        self.assertTrue(all(r["location"].endswith(":" + str(r["line"])) for r in rows))

    def test_clone_or_mutate_first_is_clean(self):
        self.write("src/main/java/com/acme/demo/HttpConfig.java", CONFIG)
        self.write("src/main/java/com/acme/demo/InternalClient.java", INTERNAL % "builder.clone()")
        self.assertEqual(self.hits(), [])

    def test_prototype_scoped_bean_is_clean(self):
        self.write("src/main/java/com/acme/demo/HttpConfig.java",
                   CONFIG.replace("    @Bean\n", "    @Bean\n    @org.springframework.context.annotation.Scope(\"prototype\")\n"))
        self.write("src/main/java/com/acme/demo/InternalClient.java", INTERNAL % "builder")
        self.assertEqual(self.hits(), [])

    def test_no_singleton_bean_means_the_autoconfigured_prototype_is_assumed(self):
        self.write("src/main/java/com/acme/demo/InternalClient.java", INTERNAL % "builder")
        self.assertEqual(self.hits(), [])

    def test_base_url_only_is_medium(self):
        self.write("src/main/java/com/acme/demo/HttpConfig.java", CONFIG)
        self.write("src/main/java/com/acme/demo/Orders.java", '''package com.acme.demo;
import org.springframework.web.client.RestClient;
class Orders { Orders(RestClient.Builder builder) { this.c = builder.baseUrl("http://orders.internal").build(); } Object c; }
''')
        self.assertEqual({r["severity"] for r in self.hits()}, {"MEDIUM"})

    def test_kotlin_property_form(self):
        self.write("src/main/java/com/acme/demo/HttpConfig.java", CONFIG)
        self.write("src/main/kotlin/com/acme/demo/Partner.kt", '''package com.acme.demo
import org.springframework.web.reactive.function.client.WebClient
class Partner(private val builder: WebClient.Builder) {
    val client = builder.defaultHeader("Authorization", token).build()
}
''')
        self.assertTrue(self.hits())

    def test_local_builder_is_not_shared(self):
        self.write("src/main/java/com/acme/demo/HttpConfig.java", CONFIG)
        self.write("src/main/java/com/acme/demo/Local.java", '''package com.acme.demo;
import org.springframework.web.client.RestClient;
class Local { void f() { RestClient.Builder b = RestClient.builder(); b.defaultHeader("X-Internal-Auth", s).build(); } }
''')
        self.assertEqual(self.hits(), [])

    def test_a_singleton_in_another_module_does_not_govern_this_one(self):
        self.write("svc-a/pom.xml", "<project><artifactId>svc-a</artifactId></project>")
        self.write("svc-b/pom.xml", "<project><artifactId>svc-b</artifactId></project>")
        self.write("svc-a/src/main/java/com/acme/demo/HttpConfig.java", CONFIG)
        self.write("svc-b/src/main/java/com/acme/demo/InternalClient.java", INTERNAL % "builder")
        self.assertEqual(self.hits(), [])
        self.write("svc-b/src/main/java/com/acme/demo/HttpConfig.java", CONFIG)
        self.assertTrue(self.hits())


if __name__ == "__main__":
    unittest.main()
