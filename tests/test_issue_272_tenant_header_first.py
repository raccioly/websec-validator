"""#272: tenant id read from a request header before the verified token claim."""
import unittest

from _jvm_repo import TempRepo

RESOLVER = """package com.acme.api;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.oauth2.jwt.Jwt;
class TenantResolver {
    String resolve(HttpServletRequest request, Jwt jwt) {
        %s
    }
}
"""
BAD = """String tenant = request.getHeader("X-Tenant-Id");
        if (tenant == null) { tenant = jwt.getClaimAsString("tenant_id"); }
        return tenant;"""


class HeaderFirstTenantTests(TempRepo):
    def hits(self):
        return [r for r in self.ledger() if r.get("attack_class") == "tenant-header-trust"]

    def test_header_first_is_high(self):
        self.pom()
        self.write("src/main/java/com/acme/api/TenantResolver.java", RESOLVER % BAD)
        self.assertEqual([r["severity"] for r in self.hits()], ["HIGH"])

    def test_header_compared_to_the_claim_is_clean(self):
        self.pom()
        self.write("src/main/java/com/acme/api/TenantResolver.java", RESOLVER % (
            'String claim = jwt.getClaimAsString("tenant_id");\n        String tenant = request.getHeader("X-Tenant-Id");\n'
            '        if (tenant != null && !tenant.equals(claim)) { throw new SecurityException("mismatch"); }\n        return claim;'))
        self.assertEqual(self.hits(), [])

    def test_claim_first_is_clean(self):
        self.pom()
        self.write("src/main/java/com/acme/api/TenantResolver.java", RESOLVER % (
            'String tenant = jwt.getClaimAsString("tenant_id");\n        if (tenant == null) { tenant = request.getHeader("X-Tenant-Id"); }\n        return tenant;'))
        self.assertEqual(self.hits(), [])

    def test_header_without_a_claim_is_not_this_rule(self):
        self.pom()
        self.write("src/main/java/com/acme/api/TenantResolver.java", RESOLVER % 'return request.getHeader("X-Tenant-Id");')
        self.assertEqual(self.hits(), [])

    def test_python_header_or_claim(self):
        self.write("app/tenant.py", 'def resolve(request, claims):\n    tenant = request.headers.get("X-Tenant-Id") or claims["tenant_id"]\n    return tenant\n')
        self.assertEqual(len(self.hits()), 1)

    def test_python_claim_only_is_clean(self):
        self.write("app/tenant.py", 'def resolve(request, claims):\n    return claims["tenant_id"]\n')
        self.assertEqual(self.hits(), [])

    def test_typescript_header_first(self):
        self.write("src/tenant.ts", "export function resolve(req: any, claims: any) {\n  const t = req.headers['x-tenant-id'] ?? claims['tenant_id'];\n  return t;\n}\n")
        self.assertEqual(len(self.hits()), 1)


if __name__ == "__main__":
    unittest.main()
