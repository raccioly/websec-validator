"""#265: mutating routes on configured entities that never reach the configured audit sink."""
import json
import unittest

from _jvm_repo import TempRepo

CONTROLLER = '''package com.acme.demo;
import org.springframework.web.bind.annotation.*;
@RestController
@RequestMapping("/api/integrations")
class IntegrationAdminController {
    private final IntegrationRepository repo;
    private final AuditLog audit;
    IntegrationAdminController(IntegrationRepository repo, AuditLog audit) { this.repo = repo; this.audit = audit; }
    @PostMapping
    Integration create(@RequestBody Integration body) {
        Integration saved = repo.save(body);
        audit.record("integration.create", saved.getId());
        return saved;
    }
    @PutMapping("/{id}")
    Integration update(@PathVariable long id, @RequestBody Integration body) { return repo.save(body); }
    @DeleteMapping("/{id}")
    void delete(@PathVariable long id) { repo.deleteById(id); }
    @GetMapping("/{id}")
    Integration read(@PathVariable long id) { return repo.findById(id).orElseThrow(); }
}
'''
CONFIG = {"audit": {"sinks": ["AuditLog.record", "auditService.log"], "entities": ["Integration", "Credential"]}}


class AuditCoverageTests(TempRepo):
    def setUp(self):
        super().setUp()
        self.pom()
        self.write("src/main/java/com/acme/demo/IntegrationAdminController.java", CONTROLLER)

    def hits(self, facts=None):
        return [r for r in self.ledger(facts) if r.get("attack_class") == "missing-audit-log"]

    def test_unconfigured_rule_is_silent_and_says_so(self):
        facts = self.facts()
        self.assertEqual(self.hits(facts), [])
        self.assertFalse(facts["coverage"]["optional_rules"]["audit"]["configured"])
        self.assertIn("audit rule not configured", facts["coverage"]["optional_rules"]["audit"]["note"])

    def test_configured_rule_flags_only_the_unaudited_mutations(self):
        self.write(".websec.json", json.dumps(CONFIG))
        facts = self.facts()
        rows = self.hits(facts)
        self.assertEqual(len(rows), 2)   # update and delete; create audits, read is not a mutation
        self.assertEqual({r["severity"] for r in rows}, {"MEDIUM"})
        self.assertTrue(facts["coverage"]["optional_rules"]["audit"]["configured"])

    def test_sink_reached_through_a_helper_method(self):
        self.write(".websec.json", json.dumps(CONFIG))
        self.write("src/main/java/com/acme/demo/IntegrationAdminController.java", CONTROLLER.replace(
            "{ return repo.save(body); }\n    @DeleteMapping",
            "{ Integration s = repo.save(body); log(s); return s; }\n    private void log(Integration s) { audit.record(\"u\", s.getId()); }\n    @DeleteMapping"))
        self.assertEqual(len(self.hits()), 1)   # only delete remains

    def test_entity_severity_can_be_lowered(self):
        self.write(".websec.json", json.dumps({"audit": {"sinks": ["AuditLog.record"],
                                                         "entities": [{"name": "Integration", "severity": "low"}]}}))
        self.assertEqual({r["severity"] for r in self.hits()}, {"LOW"})

    def test_bad_config_is_reported_not_guessed(self):
        self.write(".websec.json", json.dumps({"audit": {"sinks": [], "entities": []}}))
        facts = self.facts()
        self.assertEqual(self.hits(facts), [])
        self.assertIn("audit rule not configured", facts["coverage"]["optional_rules"]["audit"]["note"])


if __name__ == "__main__":
    unittest.main()
