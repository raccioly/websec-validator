"""#263: host validated on one string, request built from another."""
import unittest

from _jvm_repo import TempRepo

FETCHER = '''package com.acme.demo;
import java.net.URI;
import java.util.Set;
import org.springframework.web.client.RestClient;
class FeedFetcher {
    private static final Set<String> ALLOWED = Set.of("api.partner.example");
    private final RestClient http = RestClient.create();
    String fetch(String baseUrl, String storedPath) {
        String host = URI.create(baseUrl).getHost();
        if (!ALLOWED.contains(host)) { throw new IllegalArgumentException("host not allowed"); }
        %s
    }
}
'''
BAD = '''URI target = URI.create(baseUrl).resolve(storedPath);
        return http.get().uri(target).retrieve().body(String.class);'''


class AllowlistBypassTests(TempRepo):
    def setUp(self):
        super().setUp()
        self.pom()

    def hits(self):
        return [r for r in self.ledger() if "allowlist-checked-on-other-string" in r["title"]]

    def test_resolve_after_host_check_is_flagged(self):
        self.write("src/main/java/com/acme/demo/FeedFetcher.java", FETCHER % BAD)
        rows = self.hits()
        self.assertEqual([(r["severity"], r["attack_class"]) for r in rows], [("HIGH", "ssrf")])

    def test_concatenation_is_flagged(self):
        self.write("src/main/java/com/acme/demo/FeedFetcher.java",
                   FETCHER % "return http.get().uri(baseUrl + storedPath).retrieve().body(String.class);")
        self.assertTrue(self.hits())

    def test_sending_the_parsed_string_is_clean(self):
        self.write("src/main/java/com/acme/demo/FeedFetcher.java",
                   FETCHER % "return http.get().uri(baseUrl).retrieve().body(String.class);")
        self.assertEqual(self.hits(), [])

    def test_rechecking_the_resolved_host_is_clean(self):
        self.write("src/main/java/com/acme/demo/FeedFetcher.java", FETCHER % (
            "URI target = URI.create(baseUrl).resolve(storedPath);\n"
            "        if (!ALLOWED.contains(target.getHost())) { throw new IllegalArgumentException(); }\n"
            "        return http.get().uri(target).retrieve().body(String.class);"))
        self.assertEqual(self.hits(), [])

    def test_rejecting_network_path_references_is_clean(self):
        self.write("src/main/java/com/acme/demo/FeedFetcher.java", FETCHER % (
            'if (storedPath.startsWith("//")) { throw new IllegalArgumentException(); }\n'
            "        return http.get().uri(baseUrl + storedPath).retrieve().body(String.class);"))
        self.assertEqual(self.hits(), [])

    def test_python_urljoin_after_hostname_check(self):
        self.write("app/feed.py", '''import requests
from urllib.parse import urlparse, urljoin
ALLOWED = {"api.partner.example"}
def fetch(base, path):
    host = urlparse(base).hostname
    if host not in ALLOWED:
        raise ValueError("no")
    return requests.get(urljoin(base, path))
''')
        self.assertTrue(self.hits())

    def test_python_without_an_allowlist_is_not_this_rule(self):
        self.write("app/feed.py", '''import requests
from urllib.parse import urljoin
def fetch(base, path):
    return requests.get(urljoin(base, path))
''')
        self.assertEqual(self.hits(), [])


if __name__ == "__main__":
    unittest.main()
