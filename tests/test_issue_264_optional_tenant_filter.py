"""#264: the tenant predicate is added only when the tenant argument is present."""
import unittest

from _jvm_repo import TempRepo

SEARCH = '''package com.acme.demo;
import java.util.*;
import org.springframework.jdbc.core.JdbcTemplate;
class InvoiceSearch {
    private final JdbcTemplate jdbc;
    InvoiceSearch(JdbcTemplate jdbc) { this.jdbc = jdbc; }
    List<Map<String, Object>> search(String clientId, String status) {
        %s
        StringBuilder sql = new StringBuilder("SELECT * FROM invoice WHERE 1=1");
        List<Object> args = new ArrayList<>();
        if (clientId != null) {
            sql.append(" AND client_id = ?");
            args.add(clientId);
        }%s
        if (status != null) {
            sql.append(" AND status = ?");
            args.add(status);
        }
        return jdbc.queryForList(sql.toString(), args.toArray());
    }
}
'''


class OptionalTenantFilterTests(TempRepo):
    def setUp(self):
        super().setUp()
        self.pom()

    def hits(self):
        return [r for r in self.ledger() if "optional-tenant-filter" in r["title"]]

    def put(self, guard="", tail=""):
        self.write("src/main/java/com/acme/demo/InvoiceSearch.java", SEARCH % (guard, tail))

    def test_conditional_tenant_filter_is_high(self):
        self.put()
        rows = self.hits()
        self.assertEqual([(r["severity"], r["attack_class"]) for r in rows], [("HIGH", "bola")])
        self.assertTrue(rows[0]["location"].endswith("InvoiceSearch.java:11"), rows[0]["location"])

    def test_status_filter_is_not_a_tenant_key(self):
        self.put()
        self.assertEqual(len(self.hits()), 1)   # only clientId, never `status`

    def test_earlier_null_guard_clears_it(self):
        self.put(guard='if (clientId == null) { throw new IllegalArgumentException("clientId required"); }')
        self.assertEqual(self.hits(), [])

    def test_require_non_null_clears_it(self):
        self.put(guard="java.util.Objects.requireNonNull(clientId);")
        self.assertEqual(self.hits(), [])

    def test_else_branch_that_decides_the_missing_case_clears_it(self):
        self.put(tail=' else { throw new IllegalStateException("tenant required"); }')
        self.assertEqual(self.hits(), [])

    def test_optional_request_param_is_critical(self):
        text = (SEARCH % ("", "")).replace(
            "List<Map<String, Object>> search(String clientId, String status)",
            "List<Map<String, Object>> search(@org.springframework.web.bind.annotation.RequestParam(required = false) String clientId, String status)")
        self.write("src/main/java/com/acme/demo/InvoiceController.java", text.replace("class InvoiceSearch", "class InvoiceController"))
        self.assertEqual({r["severity"] for r in self.hits()}, {"CRITICAL"})

    def test_python_orm_chain(self):
        self.write("app/views.py", '''def invoices(qs, tenant_id=None, status=None):
    if tenant_id:
        qs = qs.filter(tenant_id=tenant_id)
    if status:
        qs = qs.filter(status=status)
    return qs
''')
        self.assertEqual(len(self.hits()), 1)

    def test_python_with_a_raise_guard_is_clean(self):
        self.write("app/views.py", '''def invoices(qs, tenant_id=None):
    if not tenant_id:
        raise PermissionError("tenant required")
    if tenant_id:
        qs = qs.filter(tenant_id=tenant_id)
    return qs
''')
        self.assertEqual(self.hits(), [])

    def test_typescript_query_builder(self):
        self.write("src/invoices.ts", '''export function search(qb: any, clientId?: string, status?: string) {
  if (clientId) {
    qb.andWhere('client_id = :clientId', { clientId });
  }
  if (status) { qb.andWhere('status = :status', { status }); }
  return qb;
}
''')
        self.assertEqual(len(self.hits()), 1)

    def test_else_after_a_comment_still_counts(self):
        self.write("src/dlp.ts", """export function f(groupId?: string, groupIds?: string[]) {
  const f: string[] = [];
  if (groupId) {
    f.push('#groupId = :groupId');
  }
  // multiple groups for managers
  else if (groupIds && groupIds.length > 0) { f.push('#groupId IN (:g)'); }
  return f;
}
""")
        self.assertEqual(self.hits(), [])

    def test_url_query_builder_is_not_a_predicate(self):
        self.write("src/main/java/com/acme/demo/Client.java", """package com.acme.demo;
class Client {
    String q(String clientId) {
        StringBuilder q = new StringBuilder("/api/kit");
        if (clientId != null) { q.append("?clientId=").append(clientId); }
        return q.toString();
    }
}
""")
        self.assertEqual(self.hits(), [])

    def test_optional_narrowing_inside_a_mandatory_tenant_is_clean(self):
        self.write("src/main/java/com/acme/demo/Store.java", """package com.acme.demo;
class Store {
    String list(String tenant, String clientId) {
        StringBuilder w = new StringBuilder("tenant_id = :t");
        if (clientId != null) { w.append(" AND client_id = :c"); }
        return w.toString();
    }
}
""")
        self.assertEqual(self.hits(), [])

    def test_python_header_is_not_a_filter(self):
        self.write("app/gw.py", """def headers(tenant_id=None):
    h = {}
    if tenant_id:
        h["X-Tenant-Id"] = tenant_id
    return h
""")
        self.assertEqual(self.hits(), [])


if __name__ == "__main__":
    unittest.main()
