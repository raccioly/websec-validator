"""#262: a stored, editable URL fetched server-side with a stored credential."""
import unittest

from _jvm_repo import TempRepo

CONTROLLER = '''package com.acme.demo;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.client.RestClient;
@RestController
@RequestMapping("/api/integrations")
class IntegrationController {
    private final IntegrationRepository repo;
    private final RestClient http = RestClient.create();
    IntegrationController(IntegrationRepository repo) { this.repo = repo; }
    @PutMapping("/{id}")
    Integration update(@PathVariable long id, @RequestBody Integration body) { return repo.save(body); }
    @PostMapping("/{id}/test")
    String test(@PathVariable long id) {
        Integration cfg = repo.findById(id).orElseThrow();
        %s
    }
}
'''
FETCH = '''return http.get().uri(cfg.getBaseUrl() + "/health")
                .header("Authorization", "Bearer " + cfg.getApiToken())
                .retrieve().body(String.class);'''


class StoredSsrfTests(TempRepo):
    def setUp(self):
        super().setUp()
        self.pom()

    def hits(self):
        return [r for r in self.ledger() if r.get("attack_class") == "ssrf" and "stored-url" in r["title"]]

    def test_stored_url_with_stored_credential_is_high(self):
        self.write("src/main/java/com/acme/demo/IntegrationController.java", CONTROLLER % FETCH)
        rows = self.hits()
        self.assertEqual([r["severity"] for r in rows], ["HIGH"])
        self.assertIn("credential", rows[0]["evidence"][0]["detail"])

    def test_stored_url_without_a_credential_is_a_lower_lead(self):
        self.write("src/main/java/com/acme/demo/IntegrationController.java",
                   CONTROLLER % 'return http.get().uri(cfg.getBaseUrl() + "/health").retrieve().body(String.class);')
        rows = self.hits()
        self.assertEqual([r["severity"] for r in rows], ["MEDIUM"])
        self.assertEqual(rows[0]["confidence"], "LOW")

    def test_validation_in_the_fetch_path_clears_it(self):
        self.write("src/main/java/com/acme/demo/IntegrationController.java",
                   CONTROLLER % ("validator.assertAllowed(cfg.getBaseUrl());\n        " + FETCH))
        self.assertEqual(self.hits(), [])

    def test_no_write_route_for_the_entity_means_the_url_is_not_user_editable(self):
        self.write("src/main/java/com/acme/demo/IntegrationController.java",
                   (CONTROLLER % FETCH).replace("@RequestBody Integration body", "@RequestBody String body"))
        self.assertEqual(self.hits(), [])

    def test_a_constant_url_is_clean(self):
        self.write("src/main/java/com/acme/demo/IntegrationController.java",
                   CONTROLLER % 'return http.get().uri("https://api.partner.example/health").retrieve().body(String.class);')
        self.assertEqual(self.hits(), [])


if __name__ == "__main__":
    unittest.main()
