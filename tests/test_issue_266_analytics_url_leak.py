"""#266: token-bearing routes plus full-URL analytics page views."""
import unittest

from _jvm_repo import TempRepo

GA = '''<script async src="https://www.googletagmanager.com/gtag/js?id=G-ABC123XYZ"></script>
<script>
  window.dataLayer = window.dataLayer || [];
  function gtag(){ dataLayer.push(arguments); }
  gtag('js', new Date());
  gtag('config', 'G-ABC123XYZ'%s);
</script>
'''
ROUTER = '''const routes = [
  { path: '/reset/:token', component: ResetPassword },
  { path: '/oauth/callback', component: Callback },
];
'''


class AnalyticsUrlLeakTests(TempRepo):
    def hits(self):
        return [r for r in self.ledger() if r.get("attack_class") == "analytics-url-leak"]

    def test_reset_route_with_ga4_is_high(self):
        self.write("index.html", GA % "")
        self.write("src/router.ts", ROUTER)
        rows = self.hits()
        self.assertEqual([r["severity"] for r in rows], ["HIGH"])
        self.assertEqual(rows[0]["confidence"], "MEDIUM")

    def test_send_page_view_false_clears_it(self):
        self.write("index.html", GA % ", { send_page_view: false }")
        self.write("src/router.ts", ROUTER)
        self.assertEqual(self.hits(), [])

    def test_rewritten_page_location_clears_it(self):
        self.write("index.html", GA % ", { page_location: location.origin + location.pathname }")
        self.write("src/router.ts", ROUTER)
        self.assertEqual(self.hits(), [])

    def test_no_analytics_tag_is_clean(self):
        self.write("src/router.ts", ROUTER)
        self.assertEqual(self.hits(), [])

    def test_analytics_without_a_token_route_is_clean(self):
        self.write("index.html", GA % "")
        self.write("src/router.ts", "const routes = [{ path: '/dashboard', component: D }];\n")
        self.assertEqual(self.hits(), [])

    def test_query_string_token_read_in_the_browser(self):
        self.write("index.html", GA % "")
        self.write("src/Magic.tsx", "const t = new URLSearchParams(location.search).get('token');\n"
                                    "const p = useSearchParams(); const q = searchParams.get('token');\n")
        self.assertTrue(self.hits())

    def test_oauth_code_needs_an_oauth_context(self):
        self.write("index.html", GA % "")
        self.write("src/Pager.tsx", "const c = searchParams.get('code');\n")
        self.assertEqual(self.hits(), [])
        self.write("src/OauthCallback.tsx", "const c = searchParams.get('code'); // oauth callback\n")
        self.assertTrue(self.hits())

    def test_server_api_route_is_not_a_page_view(self):
        self.write("index.html", GA % "")
        self.write("server/api/verify.ts", "router.get('/api/verify/:token', handler);\nconst t = req.query.token;\n")
        self.assertEqual(self.hits(), [])

    def test_a_cli_in_another_app_is_not_a_page_view(self):
        self.write("web/package.json", "{}")
        self.write("web/index.html", GA % "")
        self.write("cli/package.json", "{}")
        self.write("cli/src/auth.js", "const code = new URL(u).searchParams.get('code'); // oauth\n")
        self.write("cli/src/reset.ts", "const t = new URLSearchParams(location.search).get('token');\n")
        self.assertEqual(self.hits(), [])
        self.write("web/src/Reset.tsx", "const t = new URLSearchParams(location.search).get('token');\n")
        self.assertEqual(len(self.hits()), 1)


if __name__ == "__main__":
    unittest.main()
