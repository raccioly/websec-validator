"""#271: a wildcard authorization exemption silently covers routes added later."""
import unittest

from _jvm_repo import TempRepo

INTERCEPTOR = """package com.acme.api;
import jakarta.servlet.http.*;
import java.util.List;
import org.springframework.stereotype.Component;
import org.springframework.util.AntPathMatcher;
import org.springframework.web.servlet.HandlerInterceptor;
@Component
class AccountScopeInterceptor implements HandlerInterceptor {
    private static final List<String> EXEMPT = List.of("/v1/me/**", "/v1/profile/**", "/health");
    private final AntPathMatcher matcher = new AntPathMatcher();
    private final ScopeService scopes;
    AccountScopeInterceptor(ScopeService scopes) { this.scopes = scopes; }
    @Override
    public boolean preHandle(HttpServletRequest req, HttpServletResponse res, Object h) {
        String path = req.getRequestURI();
        if (EXEMPT.stream().anyMatch(p -> matcher.match(p, path))) return true;
        if (!scopes.callerMayAccess(req.getUserPrincipal(), req.getParameter("clientId"))) { res.setStatus(403); return false; }
        return true;
    }
}
"""
CONTROLLER = """package com.acme.api;
import org.springframework.web.bind.annotation.*;
@RestController
@RequestMapping("/v1/me")
class MeController {
    @PostMapping("/exports")
    Export create(@RequestBody ExportRequest body) { return exports.create(body.clientId()); }
    @GetMapping("/name")
    String name() { return "x"; }
}
"""


class WildcardExemptionTests(TempRepo):
    def setUp(self):
        super().setUp()
        self.pom()
        self.write("src/main/java/com/acme/api/AccountScopeInterceptor.java", INTERCEPTOR)

    def hits(self):
        return [r for r in self.ledger() if r.get("attack_class") == "authz-allowlist-wildcard"]

    def test_mutating_route_under_the_exemption_is_high(self):
        self.write("src/main/java/com/acme/api/MeController.java", CONTROLLER)
        rows = self.hits()
        self.assertEqual([r["severity"] for r in rows], ["HIGH"])
        detail = rows[0]["evidence"][0]["detail"]
        self.assertIn("/v1/me/**", detail)
        self.assertIn("POST /v1/me/exports", detail)

    def test_read_only_route_without_parameters_is_medium(self):
        self.write("src/main/java/com/acme/api/MeController.java", CONTROLLER.split("    @PostMapping")[0]
                   + '    @GetMapping("/name")\n    String name() { return "x"; }\n}\n')
        self.assertEqual([r["severity"] for r in self.hits()], ["MEDIUM"])

    def test_no_route_under_the_exemption_is_silent(self):
        self.write("src/main/java/com/acme/api/OtherController.java", CONTROLLER.replace("/v1/me", "/v1/other"))
        self.assertEqual(self.hits(), [])

    def test_public_paths_are_not_reported(self):
        self.write("src/main/java/com/acme/api/AccountScopeInterceptor.java",
                   INTERCEPTOR.replace('"/v1/me/**", "/v1/profile/**", "/health"', '"/actuator/**", "/swagger-ui/**", "/health"'))
        self.write("src/main/java/com/acme/api/HealthController.java", CONTROLLER.replace("/v1/me", "/actuator"))
        self.assertEqual(self.hits(), [])

    def test_prefix_startswith_exemption(self):
        self.write("src/main/java/com/acme/api/AccountScopeInterceptor.java", INTERCEPTOR.replace(
            "if (EXEMPT.stream().anyMatch(p -> matcher.match(p, path))) return true;",
            'if (path.startsWith("/v1/me/")) { return true; }'))
        self.write("src/main/java/com/acme/api/MeController.java", CONTROLLER)
        self.assertEqual([r["severity"] for r in self.hits()], ["HIGH"])

    def test_exclude_path_patterns_on_an_authorization_interceptor(self):
        self.write("src/main/java/com/acme/api/WebConfig.java", """package com.acme.api;
import org.springframework.web.servlet.config.annotation.*;
class WebConfig implements WebMvcConfigurer {
    public void addInterceptors(InterceptorRegistry registry) {
        registry.addInterceptor(new AccountScopeInterceptor(null)).excludePathPatterns("/v1/me/**");
    }
}
""")
        self.write("src/main/java/com/acme/api/MeController.java", CONTROLLER)
        self.assertTrue(self.hits())


if __name__ == "__main__":
    unittest.main()
