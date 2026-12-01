"""#275: deactivating a user flips a local flag; the identity provider keeps the session alive."""
import unittest

from _jvm_repo import TempRepo

CONTROLLER = """package com.acme.admin;
import org.springframework.web.bind.annotation.*;
@RestController
@RequestMapping("/admin/users")
class UserAdminController {
    private final UserRepository users;
    private final KeycloakAdmin keycloak;
    UserAdminController(UserRepository users, KeycloakAdmin keycloak) { this.users = users; this.keycloak = keycloak; }
    @PostMapping("/{id}/deactivate")
    void deactivate(@PathVariable long id) {
        User u = users.findById(id).orElseThrow();
        u.setActive(false);
        users.save(u);
        %s
    }
}
"""


class IncompleteDeactivationTests(TempRepo):
    def setUp(self):
        super().setUp()
        self.pom()

    def hits(self):
        return [r for r in self.ledger() if r.get("attack_class") == "incomplete-deactivation"]

    def test_local_flag_only_is_high_without_a_per_request_check(self):
        self.write("src/main/java/com/acme/admin/UserAdminController.java", CONTROLLER % "")
        self.assertEqual([r["severity"] for r in self.hits()], ["HIGH"])

    def test_per_request_flag_check_lowers_it(self):
        self.write("src/main/java/com/acme/admin/UserAdminController.java", CONTROLLER % "")
        self.write("src/main/java/com/acme/admin/ActiveFilter.java", """package com.acme.admin;
import org.springframework.web.filter.OncePerRequestFilter;
class ActiveFilter extends OncePerRequestFilter {
    protected void doFilterInternal(javax.servlet.http.HttpServletRequest r, javax.servlet.http.HttpServletResponse s, javax.servlet.FilterChain c) {
        if (!users.find(r.getRemoteUser()).isActive()) { s.setStatus(401); return; }
    }
}
""")
        self.assertEqual([r["severity"] for r in self.hits()], ["MEDIUM"])

    def test_identity_provider_call_clears_it(self):
        self.write("src/main/java/com/acme/admin/UserAdminController.java", CONTROLLER % "keycloak.users().get(String.valueOf(id)).logout();")
        self.assertEqual(self.hits(), [])

    def test_identity_provider_call_one_hop_away_clears_it(self):
        self.write("src/main/java/com/acme/admin/UserAdminController.java", CONTROLLER % "endSessions(id);")
        self.write("src/main/java/com/acme/admin/UserAdminController.java",
                   (CONTROLLER % "endSessions(id);").replace("}\n", "    private void endSessions(long id) { keycloak.users().get(String.valueOf(id)).logout(); }\n}\n", 1)
                   if False else (CONTROLLER % "endSessions(id);")[:-2] + "    private void endSessions(long id) { keycloak.users().get(String.valueOf(id)).logout(); }\n}\n")
        self.assertEqual(self.hits(), [])

    def test_unrelated_method_names_are_ignored(self):
        self.write("src/main/java/com/acme/admin/UserAdminController.java",
                   (CONTROLLER % "").replace("deactivate", "rename"))
        self.assertEqual(self.hits(), [])

    def test_python_function(self):
        self.write("app/admin.py", "def deactivate_user(user_id):\n    user = User.objects.get(pk=user_id)\n    user.is_active = False\n    user.save()\n")
        self.assertEqual(len(self.hits()), 1)

    def test_python_with_cognito_is_clean(self):
        self.write("app/admin.py", "def disable_user(user_id):\n    cognito.admin_disable_user(UserPoolId=P, Username=user_id)\n    user = User.objects.get(pk=user_id)\n    user.is_active = False\n    user.save()\n")
        self.assertEqual(self.hits(), [])


if __name__ == "__main__":
    unittest.main()
