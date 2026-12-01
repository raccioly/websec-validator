"""#268: a property placeholder gives a secret a non-empty default."""
import unittest

from _jvm_repo import TempRepo

JAVA = '''package com.acme.demo;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
@Component
class TokenConfig {
    @Value("${internal.token:changeme}")
    private String internalToken;
    @Value("${jwt.secret:dev-only}")
    private String jwtSecret;
    @Value("${internal.token.header:X-Internal-Auth}")
    private String header;
    @Value("${other.password:}")
    private String blankIsTheOtherRule;
    @Value("${token.ttl.seconds:3600}")
    private int ttl;
}
'''


class SecretPlaceholderDefaultTests(TempRepo):
    def setUp(self):
        super().setUp()
        self.pom()

    def hits(self):
        return [r for r in self.ledger() if r.get("attack_class") == "insecure-secret-default"
                and "secret-placeholder-default" in r["title"]]

    def test_java_value_defaults(self):
        self.write("src/main/java/com/acme/demo/TokenConfig.java", JAVA)
        rows = self.hits()
        self.assertEqual(sorted(r["severity"] for r in rows), ["HIGH", "HIGH"])   # token + jwt.secret only

    def test_yaml_placeholders(self):
        self.write("src/main/resources/application.yml",
                   "internal:\n  token: ${INTERNAL_TOKEN:dev-secret}\nsecurity:\n  signing-key: ${SIGNING_KEY:0123456789abcdef}\n"
                   "  # old: ${LEGACY_TOKEN:abc}\n  mode: ${MODE:strict}\n")
        self.assertEqual(len(self.hits()), 2)

    def test_dev_profile_is_downgraded(self):
        self.write("src/main/resources/application-local.yml", "jwt:\n  secret: ${JWT_SECRET:local-secret}\n")
        self.assertEqual([r["severity"] for r in self.hits()], ["LOW"])

    def test_example_file_stays_info(self):
        self.write("src/main/resources/application.yml.example", "jwt:\n  secret: ${JWT_SECRET:<your-key>}\n")
        self.write("config/application.example.properties", "jwt.secret=${JWT_SECRET:<your-key>}\n")
        rows = self.hits()
        self.assertTrue(all(r["severity"] == "INFO" for r in rows), rows)

    def test_properties_files(self):
        self.write("src/main/resources/application.properties", "app.api-key=${API_KEY:letmein}\n")
        self.assertEqual([r["severity"] for r in self.hits()], ["MEDIUM"])

    def test_kotlin_escaped_dollar(self):
        self.write("src/main/kotlin/com/acme/demo/Cfg.kt", 'class Cfg(@Value("\\${svc.token:changeme}") val t: String)\n')
        self.assertEqual(len(self.hits()), 1)

    def test_test_sources_are_ignored(self):
        self.write("src/test/java/com/acme/demo/TokenConfigTest.java", JAVA)
        self.assertEqual(self.hits(), [])

    def test_secret_names_and_embedded_templates_are_not_secrets(self):
        self.write("src/main/java/com/acme/demo/Names.java", """package com.acme.demo;
class Names {
    @Value("${acme.image-pull-secret:ghcr-pull-secret}") private String pull;
    static final String H = "{\\"Authorization\\":\\"Bearer ${sftoken:salesforce_crm}\\"}";
}
""")
        self.assertEqual(self.hits(), [])

    def test_nested_placeholder_default_is_reported(self):
        self.write("src/main/java/com/acme/demo/Nested.java", """package com.acme.demo;
class Nested {
    Nested(@Value("${acme.clm.token:${acme.internal.token:dev-internal}}") String token) {}
}
""")
        self.assertEqual(len(self.hits()), 1)


if __name__ == "__main__":
    unittest.main()
