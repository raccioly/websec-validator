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
        by_route = {r["evidence"][0]["detail"].split("(`")[1].split("`)")[0] if "Mutating route" in r["evidence"][0]["detail"]
                    else "delete": r["severity"] for r in self.hits()}
        self.assertEqual(by_route["update"], "LOW")
        self.assertEqual(by_route["delete"], "MEDIUM")   # a hard delete is never in the LOW band

    def test_bad_config_is_reported_not_guessed(self):
        self.write(".websec.json", json.dumps({"audit": {"sinks": [], "entities": []}}))
        facts = self.facts()
        self.assertEqual(self.hits(facts), [])
        self.assertIn("audit rule not configured", facts["coverage"]["optional_rules"]["audit"]["note"])

    REPORT = """package com.acme.demo;
import jakarta.persistence.*;
import java.util.List;
import org.springframework.web.bind.annotation.*;
@Entity
class Report {
    @Id Long id;
    String tenantId;
    @OneToMany(mappedBy = "report", cascade = CascadeType.REMOVE, orphanRemoval = true)
    List<Section> sections;
}
@RestController
@RequestMapping("/api/reports")
class ReportController {
    private final ReportRepository repo;
    private final TenantGuard tenants;
    ReportController(ReportRepository repo, TenantGuard tenants) { this.repo = repo; this.tenants = tenants; }
    @DeleteMapping("/{id}")
    void delete(@PathVariable long id) {
        tenants.requireMember(id);
        repo.deleteById(id);
    }
}
"""

    def test_hard_delete_with_cascade_is_raised_and_explained(self):
        self.write(".websec.json", json.dumps({"audit": {"sinks": ["AuditLog.record"],
                                                         "entities": [{"name": "Report", "severity": "low"}]}}))
        self.write("src/main/java/com/acme/demo/ReportController.java", self.REPORT)
        rows = [r for r in self.hits() if "Report" in r["evidence"][0]["detail"]]
        self.assertEqual([r["severity"] for r in rows], ["HIGH"])   # LOW floor lifted to MEDIUM, cascade +1
        detail = rows[0]["evidence"][0]["detail"]
        self.assertIn("Hard delete on `Report` cascades to child rows and writes no audit record", detail)
        self.assertIn("No soft-delete path", detail)

    def test_soft_delete_entity_keeps_the_configured_severity(self):
        self.write(".websec.json", json.dumps({"audit": {"sinks": ["AuditLog.record"],
                                                         "entities": [{"name": "Report", "severity": "low"}]}}))
        self.write("src/main/java/com/acme/demo/ReportController.java",
                   self.REPORT.replace("@Entity", "@Entity\n@org.hibernate.annotations.SQLDelete(sql = \"update report set deleted_at = now()\")"))
        rows = [r for r in self.hits() if "Report" in r["evidence"][0]["detail"]]
        self.assertEqual([r["severity"] for r in rows], ["LOW"])

    def test_destructive_any_covers_unconfigured_entities(self):
        self.write(".websec.json", json.dumps({"audit": {"sinks": ["AuditLog.record"], "entities": ["Integration"],
                                                         "destructive": "any"}}))
        self.write("src/main/java/com/acme/demo/ReportController.java", self.REPORT)
        self.assertEqual([r["severity"] for r in self.hits() if "Report" in r["evidence"][0]["detail"]], ["HIGH"])

    def test_unconfigured_entity_delete_is_ignored_by_default(self):
        self.write(".websec.json", json.dumps(CONFIG))
        self.write("src/main/java/com/acme/demo/ReportController.java", self.REPORT)
        self.assertEqual([r for r in self.hits() if "Report" in r["evidence"][0]["detail"]], [])

    def test_on_delete_cascade_in_schema_counts(self):
        self.write(".websec.json", json.dumps({"audit": {"sinks": ["AuditLog.record"], "entities": ["Report"]}}))
        self.write("src/main/java/com/acme/demo/ReportController.java",
                   self.REPORT.replace('cascade = CascadeType.REMOVE, orphanRemoval = true', ''))
        self.write("db/schema.sql", "create table section (report_id bigint references report(id) on delete cascade);")
        self.assertEqual([r["severity"] for r in self.hits() if "Report" in r["evidence"][0]["detail"]], ["HIGH"])

    def test_bad_destructive_value_is_reported(self):
        self.write(".websec.json", json.dumps({"audit": {"sinks": ["A.b"], "entities": ["X"], "destructive": "sometimes"}}))
        self.assertIn("destructive", self.facts()["coverage"]["optional_rules"]["audit"]["note"])


if __name__ == "__main__":
    unittest.main()
