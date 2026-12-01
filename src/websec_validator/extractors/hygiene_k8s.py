"""Kubernetes network-segmentation leads (#276): text-level, no rendering, Helm templates included.

The IaC checks cover GitHub Actions, Dockerfiles, Compose and Terraform state; this adds the three
network defects that repeat in Kubernetes manifests:

1. a namespace-wide allow-all ingress policy (`podSelector: {}` selecting every pod, from every pod,
   on every port);
2. a workload that runs third-party or model-generated code (sandbox, runner, executor, agent,
   untrusted, plugin) in a namespace with no Egress policy that selects it;
3. an egress `ipBlock` of `0.0.0.0/0` whose `except` list omits the link-local metadata range.

Documents are split on `---` and read with regular expressions, so templated Helm files work; what a
template renders is not evaluated, and a policy that selects pods through templated labels is not
resolved. Those limits are stated in the finding, never guessed around.
"""
from __future__ import annotations

import re

from .hygiene_code import _row

MAX_DOCS = 4000
_KIND = re.compile(r"(?m)^kind:\s*([A-Za-z]+)")
_NAME = re.compile(r"(?m)^metadata:\s*\n(?:[ \t]+.*\n)*?[ \t]+name:\s*['\"]?([^\s'\"#,}]+)|^metadata:\s*\{[^}\n]*?\bname:\s*['\"]?([^\s'\",}]+)")
_NAMESPACE = re.compile(r"(?m)^metadata:\s*\n(?:[ \t]+.*\n)*?[ \t]+namespace:\s*['\"]?([^\s'\"#,}]+)|^metadata:\s*\{[^}\n]*?\bnamespace:\s*['\"]?([^\s'\",}]+)")
_WORKLOAD = {"Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "Pod", "ReplicaSet"}
_STRONG = re.compile(r"(?i)sandbox|untrusted|executor|code-?runner|code-?exec|\bmodel\b|\bllm\b|ai-agent|agent-?runner|jupyter")
_WEAK = re.compile(r"(?i)\brunner\b|\bagent\b|\bplugin\b|\bworker-?exec")
_ALL_PODS = re.compile(r"podSelector:\s*\{\s*\}")


def _first(match, default: str) -> str:
    return next((g for g in (match.groups() if match else ()) if g), default)


def _split(text: str) -> list[tuple[str, int]]:
    docs, line, current = [], 0, []
    start = 0
    for number, row in enumerate(text.split("\n")):
        if re.match(r"^---\s*$", row):
            docs.append(("\n".join(current), start))
            current, start = [], number + 1
        else:
            current.append(row)
    docs.append(("\n".join(current), start))
    return [(doc, offset) for doc, offset in docs if doc.strip()]


def _line(doc: str, offset: int, pattern: str) -> int:
    m = re.search(pattern, doc)
    return offset + (doc.count("\n", 0, m.start()) if m else 0) + 1


def _labels(doc: str) -> dict[str, str]:
    out = {}
    for m in re.finditer(r"(?m)^\s+([\w./-]+):\s*['\"]?([\w./{}\- ]+?)['\"]?\s*$", doc):
        out[m[1]] = m[2]
    for flow in re.finditer(r"labels:\s*\{([^}]*)\}", doc):
        for k, v in re.findall(r"([\w./-]+):\s*['\"]?([^,'\"}]+)", flow[1]):
            out[k] = v.strip()
    return out


def _policy_types(doc: str) -> set[str]:
    types = set()
    inline = re.search(r"policyTypes:\s*\[([^\]]*)\]", doc)
    if inline:
        types |= {t.strip(" '\"") for t in inline[1].split(",")}
    block = re.search(r"policyTypes:\s*\n((?:\s*-\s*\w+\s*\n?)+)", doc)
    if block:
        types |= set(re.findall(r"-\s*(\w+)", block[1]))
    if re.search(r"(?m)^\s*egress:", doc):
        types.add("Egress")
    return types


def _selected_labels(doc: str) -> dict[str, str] | None:
    """None = every pod; otherwise the matchLabels of spec.podSelector."""
    spec = re.search(r"(?m)^spec:\s*\n((?:[ \t]+.*\n?)*)", doc)
    body = spec[1] if spec else doc
    if re.search(r"(?m)^[ \t]+podSelector:\s*\{\s*\}", body):
        return None
    m = re.search(r"podSelector:\s*\n\s+matchLabels:\s*\n((?:[ \t]+[\w./-]+:\s*.*\n?)+)", body)
    labels = {}
    if m:
        for k, v in re.findall(r"([\w./-]+):\s*['\"]?([^'\"\n]+?)['\"]?\s*$", m[1], re.M):
            labels[k] = v
    inline = re.search(r"matchLabels:\s*\{([^}]*)\}", body)
    if inline:
        for k, v in re.findall(r"([\w./-]+):\s*['\"]?([^,'\"}]+)", inline[1]):
            labels[k] = v.strip()
    return labels


def scan(files: list[tuple[str, str]]) -> list[dict]:
    """`files`: [(rel, text)] of Kubernetes/Helm YAML. Returns finding rows."""
    rows: list[dict] = []
    policies: dict[str, list[tuple[set, dict | None]]] = {}
    workloads = []
    count = 0
    for rel, text in files:
        for doc, offset in _split(text):
            count += 1
            if count > MAX_DOCS:
                break
            kind = _KIND.search(doc)
            if not kind:
                continue
            namespace = _first(_NAMESPACE.search(doc), "default")
            if kind[1] == "NetworkPolicy":
                types = _policy_types(doc)
                selected = _selected_labels(doc)
                policies.setdefault(namespace, []).append((types, selected))
                spec_all = bool(re.search(r"(?m)^spec:\s*\n(?:[ \t]+#.*\n)*[ \t]+podSelector:\s*\{\s*\}", doc))
                from_all = bool(re.search(r"from:\s*\n\s*-\s*podSelector:\s*\{\s*\}\s*(?:\n|$)", doc)
                                or re.search(r"from:\s*\[\s*\{\s*podSelector:\s*\{\s*\}\s*\}\s*\]", doc)
                                or re.search(r"ingress:\s*\n\s*-\s*\{\s*\}", doc)
                                or (re.search(r"ingress:\s*\n\s*-\s*\n", doc) and not re.search(r"from:", doc)))
                if "ingress:" in doc and spec_all and from_all and not re.search(r"(?m)^\s*-?\s*ports:|ports:\s*\[", doc) \
                        and not re.search(r"namespaceSelector|ipBlock", doc):
                    rows.append(_row(
                        "allow-all-ingress-policy", "network-segmentation", "MEDIUM", "MEDIUM", rel, text,
                        _offset(text, doc, "ingress:"),
                        f"NetworkPolicy `{_first(_NAME.search(doc), '?')}` in namespace `{namespace}` selects every pod "
                        "(`podSelector: {}`) and allows ingress from every pod on every port, so one compromised pod reaches "
                        "all the others (CWE-284/CWE-923). Add a default-deny policy and allow only named peers and ports.",
                        namespace=namespace))
                for ip in re.finditer(r"ipBlock:\s*\n?\s*cidr:\s*['\"]?0\.0\.0\.0/0['\"]?", doc):
                    after = doc[ip.end():ip.end() + 500]
                    block = re.match(r"\s*\n?\s*except:\s*(\[[^\]]*\]|(?:\n\s*-\s*[\d./]+)+)", after)
                    excepts = re.findall(r"\d+\.\d+\.\d+\.\d+/\d+", block[1]) if block else []
                    if "Egress" in types and not any(e in ("169.254.0.0/16", "169.254.169.254/32") for e in excepts):
                        rows.append(_row(
                            "egress-ipblock-without-metadata-exception", "network-segmentation", "MEDIUM", "MEDIUM", rel, text,
                            _offset(text, doc, "0.0.0.0/0"),
                            f"Egress rule in NetworkPolicy `{_first(_NAME.search(doc), '?')}` allows `0.0.0.0/0` "
                            + (f"except {', '.join(excepts[:4])}" if excepts else "with no `except` list")
                            + ", so the link-local metadata address (169.254.169.254) stays reachable, and a Service CIDR "
                              "outside the excluded ranges cannot be shown to be blocked (unverified: it depends on the cluster). "
                              "Add `169.254.0.0/16` and the cluster's Service and pod CIDRs to `except` (CWE-284/CWE-923).",
                            namespace=namespace))
            elif kind[1] in _WORKLOAD:
                name = _first(_NAME.search(doc), "?")
                tokens = " ".join([name, *re.findall(r"image:\s*['\"]?([^\s,'\"}\]]+)", doc),
                                   *(f"{k}={v}" for k, v in _labels(doc).items() if k in ("app", "role", "component", "tier",
                                                                                          "app.kubernetes.io/name"))])
                strong, weak = bool(_STRONG.search(tokens)), bool(_WEAK.search(tokens))
                if strong or weak:
                    workloads.append((rel, text, doc, offset, namespace, name, _labels(doc), strong))
    for rel, text, doc, offset, namespace, name, labels, strong in workloads:
        covered = any("Egress" in types and (selected is None or all(labels.get(k) == v for k, v in selected.items()))
                      for types, selected in policies.get(namespace, []))
        if covered:
            continue
        rows.append(_row(
            "sandbox-workload-without-egress-policy", "network-segmentation", "HIGH" if strong else "LOW",
            "MEDIUM" if strong else "LOW", rel, text, _offset(text, doc, r"kind:"),
            f"`{name}` looks like a workload that runs third-party or model-generated code, and namespace `{namespace}` has "
            "no Egress NetworkPolicy that selects it (and no default-deny policy). A compromised sandbox can reach databases, "
            "the cluster API and neighboring pods (CWE-284/CWE-923). Add a default-deny egress policy and allow only the named "
            "peers and ports. A policy that selects pods through templated labels is not resolved here.",
            namespace=namespace, workload=name))
    return rows


def _offset(text: str, doc: str, pattern: str) -> int:
    base = text.find(doc[:80]) if doc else 0
    base = max(base, 0)
    m = re.search(pattern, doc)
    return base + (m.start() if m else 0)
