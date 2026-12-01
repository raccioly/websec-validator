"""#276: Kubernetes allow-all ingress, sandbox workloads without egress policy, loose egress ipBlock."""
import unittest

from _jvm_repo import TempRepo

ALLOW_ALL = """apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: { name: allow-same-namespace, namespace: tenant-a }
spec:
  podSelector: {}
  policyTypes: [Ingress]
  ingress:
    - from:
        - podSelector: {}
"""
SANDBOX_EGRESS = """apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: { name: sandbox-internet, namespace: tenant-a }
spec:
  podSelector: { matchLabels: { role: sandbox } }
  policyTypes: [Egress]
  egress:
    - to:
        - ipBlock:
            cidr: 0.0.0.0/0
            except: [10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16]
"""
RUNNER = """apiVersion: apps/v1
kind: Deployment
metadata: { name: code-runner, namespace: tenant-a }
spec:
  template:
    metadata: { labels: { role: sandbox } }
    spec: { containers: [ { name: runner, image: registry.example/code-runner:1 } ] }
"""


class KubernetesNetworkTests(TempRepo):
    def hits(self):
        return [r for r in self.ledger() if r.get("attack_class") == "network-segmentation"]

    def kinds(self):
        return sorted(r["title"].split(":")[0] for r in self.hits())

    def test_allow_all_ingress(self):
        self.write("k8s/np.yaml", ALLOW_ALL)
        self.assertEqual(self.kinds(), ["allow-all-ingress-policy"])

    def test_ingress_with_ports_is_clean(self):
        self.write("k8s/np.yaml", ALLOW_ALL + "      ports:\n        - port: 8080\n")
        self.assertEqual(self.hits(), [])

    def test_ingress_scoped_to_one_app_is_clean(self):
        self.write("k8s/np.yaml", ALLOW_ALL.replace("  podSelector: {}\n  policyTypes", "  podSelector: { matchLabels: { app: api } }\n  policyTypes"))
        self.assertEqual(self.hits(), [])

    def test_the_three_defects_from_the_issue(self):
        self.write("k8s/all.yaml", "\n---\n".join([ALLOW_ALL, SANDBOX_EGRESS, RUNNER]))
        self.assertEqual(self.kinds(), ["allow-all-ingress-policy", "egress-ipblock-without-metadata-exception"])
        # the sandbox IS selected by an Egress policy (the loose one), so only the policy defects remain
        rows = {r["title"].split(":")[0]: r for r in self.hits()}
        self.assertIn("169.254", rows["egress-ipblock-without-metadata-exception"]["evidence"][0]["detail"])

    def test_sandbox_workload_without_any_egress_policy_is_high(self):
        self.write("k8s/runner.yaml", RUNNER)
        rows = self.hits()
        self.assertEqual([(r["severity"], r["title"].split(":")[0]) for r in rows], [("HIGH", "sandbox-workload-without-egress-policy")])

    def test_default_deny_egress_covers_the_workload(self):
        self.write("k8s/all.yaml", "\n---\n".join([RUNNER, """apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: { name: default-deny-egress, namespace: tenant-a }
spec:
  podSelector: {}
  policyTypes: [Egress]
"""]))
        self.assertEqual(self.hits(), [])

    def test_metadata_exception_present_is_clean(self):
        self.write("k8s/np.yaml", SANDBOX_EGRESS.replace("192.168.0.0/16]", "192.168.0.0/16, 169.254.0.0/16]"))
        self.assertEqual(self.hits(), [])

    def test_other_namespace_policy_does_not_cover(self):
        self.write("k8s/all.yaml", "\n---\n".join([RUNNER, SANDBOX_EGRESS.replace("tenant-a", "other").replace("169.254", "x")]))
        self.assertIn("sandbox-workload-without-egress-policy", self.kinds())

    def test_helm_template_with_braces_is_read(self):
        self.write("chart/templates/np.yaml", ALLOW_ALL.replace("tenant-a", "{{ .Release.Namespace }}"))
        self.assertEqual(self.kinds(), ["allow-all-ingress-policy"])

    def test_plain_deployment_is_ignored(self):
        self.write("k8s/web.yaml", RUNNER.replace("code-runner", "web").replace("sandbox", "frontend").replace("runner", "web"))
        self.assertEqual(self.hits(), [])


if __name__ == "__main__":
    unittest.main()
