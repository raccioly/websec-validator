"""#270: a gateway path check on pathWithinApplication() while forwarded headers are trusted."""
import unittest

from _jvm_repo import TempRepo

GATEWAY_POM = """<project><modelVersion>4.0.0</modelVersion><groupId>com.acme</groupId><artifactId>edge</artifactId><version>1</version>
<dependencies><dependency><groupId>org.springframework.cloud</groupId><artifactId>spring-cloud-starter-gateway</artifactId></dependency></dependencies></project>"""
FILTER = """package com.acme.edge;
import org.springframework.cloud.gateway.filter.*;
import org.springframework.core.Ordered;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;
@Component
class InternalPathBlockFilter implements GlobalFilter, Ordered {
    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
        String path = exchange.getRequest().getPath().pathWithinApplication().value();
        if (path.startsWith("/internal/")) {
            exchange.getResponse().setStatusCode(HttpStatus.NOT_FOUND);
            return exchange.getResponse().setComplete();
        }
        return chain.filter(exchange);
    }
    @Override public int getOrder() { return -1; }
}
"""


class ForwardedPrefixTests(TempRepo):
    def setUp(self):
        super().setUp()
        self.write("pom.xml", GATEWAY_POM)
        self.write("src/main/java/com/acme/edge/InternalPathBlockFilter.java", FILTER)

    def hits(self):
        return [r for r in self.ledger() if r.get("attack_class") == "forwarded-header-trust"]

    def test_framework_strategy_with_a_path_check_is_high(self):
        self.write("src/main/resources/application.yml", "server:\n  forward-headers-strategy: framework\n")
        rows = self.hits()
        self.assertEqual([r["severity"] for r in rows], ["HIGH"])
        self.assertIn("/internal/", rows[0]["evidence"][0]["detail"])

    def test_native_in_properties(self):
        self.write("src/main/resources/application.properties", "server.forward-headers-strategy=native\n")
        self.assertEqual(len(self.hits()), 1)

    def test_no_strategy_and_no_kubernetes_is_silent(self):
        self.assertEqual(self.hits(), [])

    def test_kubernetes_manifests_make_the_platform_default_a_lower_lead(self):
        self.write("k8s/deploy.yaml", "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: edge\n")
        rows = self.hits()
        self.assertEqual([(r["severity"], r["confidence"]) for r in rows], [("MEDIUM", "LOW")])

    def test_stripping_forwarded_headers_clears_it(self):
        self.write("src/main/resources/application.yml",
                   "server:\n  forward-headers-strategy: framework\nspring:\n  cloud:\n    gateway:\n      default-filters:\n"
                   "        - RemoveRequestHeader=X-Forwarded-Prefix\n")
        self.assertEqual(self.hits(), [])

    def test_a_filter_on_the_raw_uri_is_clean(self):
        self.write("src/main/resources/application.yml", "server:\n  forward-headers-strategy: framework\n")
        self.write("src/main/java/com/acme/edge/InternalPathBlockFilter.java",
                   FILTER.replace("getPath().pathWithinApplication().value()", "getURI().getRawPath()"))
        self.assertEqual(self.hits(), [])

    def test_a_non_gateway_module_is_ignored(self):
        self.write("pom.xml", GATEWAY_POM.replace("spring-cloud-starter-gateway", "spring-boot-starter-web"))
        self.write("src/main/resources/application.yml", "server:\n  forward-headers-strategy: framework\n")
        self.assertEqual(self.hits(), [])


if __name__ == "__main__":
    unittest.main()
