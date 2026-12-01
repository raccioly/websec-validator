"""#267: an unset or blank expected token skips service-to-service authentication."""
import unittest

from _jvm_repo import TempRepo

FILTER = '''package com.acme.demo;
import jakarta.servlet.*;
import jakarta.servlet.http.*;
import java.io.IOException;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.web.filter.OncePerRequestFilter;
class InternalTokenFilter extends OncePerRequestFilter {
    @Value("${internal.token:}")
    private String expected;
    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)
            throws ServletException, IOException {
        %s
        if (!expected.equals(req.getHeader("X-Internal-Auth"))) { res.sendError(401); return; }
        chain.doFilter(req, res);
    }
}
'''
OPEN = "if (expected == null || expected.isBlank()) { chain.doFilter(req, res); return; }"


class FailOpenTokenFilterTests(TempRepo):
    def setUp(self):
        super().setUp()
        self.pom()

    def hits(self):
        return [r for r in self.ledger() if r.get("attack_class") == "fail-open-auth" and "token-filter" in r["title"]]

    def test_blank_expected_token_skips_authentication(self):
        self.write("src/main/java/com/acme/demo/InternalTokenFilter.java", FILTER % OPEN)
        self.assertEqual([r["severity"] for r in self.hits()], ["HIGH"])

    def test_failing_closed_is_clean(self):
        self.write("src/main/java/com/acme/demo/InternalTokenFilter.java",
                   FILTER % "if (expected == null || expected.isBlank()) { res.sendError(500); return; }")
        self.assertEqual(self.hits(), [])

    def test_startup_assertion_is_clean(self):
        self.write("src/main/java/com/acme/demo/InternalTokenFilter.java",
                   (FILTER % OPEN).replace("    @Override", "    @jakarta.annotation.PostConstruct void check() { if (expected == null) throw new IllegalStateException(); }\n    @Override", 1))
        self.assertEqual(self.hits(), [])

    def test_missing_request_header_is_not_the_configured_token(self):
        self.write("src/main/java/com/acme/demo/InternalTokenFilter.java", (FILTER % "").replace(
            "if (!expected.equals", "String token = req.getHeader(\"X-Internal-Auth\");\n        if (token == null || token.isBlank()) { chain.doFilter(req, res); return; }\n        if (!expected.equals"))
        self.assertEqual(self.hits(), [])

    def test_interceptor_returning_true(self):
        self.write("src/main/java/com/acme/demo/TokenInterceptor.java", '''package com.acme.demo;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.web.servlet.HandlerInterceptor;
class TokenInterceptor implements HandlerInterceptor {
    @Value("${svc.secret:}") private String secret;
    public boolean preHandle(javax.servlet.http.HttpServletRequest request, javax.servlet.http.HttpServletResponse response, Object h) {
        if (secret.isEmpty()) { return true; }
        return secret.equals(request.getHeader("X-Svc"));
    }
}
''')
        self.assertEqual(len(self.hits()), 1)

    def test_a_class_that_is_not_a_filter_is_ignored(self):
        self.write("src/main/java/com/acme/demo/Plain.java", (FILTER % OPEN).replace("extends OncePerRequestFilter", ""))
        self.assertEqual(self.hits(), [])


if __name__ == "__main__":
    unittest.main()
