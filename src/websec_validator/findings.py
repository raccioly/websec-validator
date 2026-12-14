"""Traceable findings ledger — correlate recon + static scanners + dynamic into ONE
ranked, standards-cited, confidence-scored record set.

Each finding carries an **evidence chain** across layers (recon → static → dynamic),
an **OWASP/CWE/ASVS citation**, a **rule-based confidence** (HIGH/MEDIUM/LOW — no ML;
dynamic-confirmed beats static hypothesis), and a **remediation**. This is the
deterministic half of the AITPG/TRACE design — the consuming agent then runs the
adversarial debate (Advocate→Challenger→Mediator→Explainer) to verify, per the briefing.

Confidence rule (deterministic):
  HIGH    — dynamically confirmed (executed unauth / cross-tenant leak), OR a verified
            secret, OR a fixed-version CVE at HIGH/CRITICAL.
  MEDIUM  — static evidence with a concrete pattern (recon no-guard write, SAST hit,
            user-input-gated sink, real-but-lower CVE).
  LOW     — single-source hypothesis with no corroboration (recon-only signal).
"""

from __future__ import annotations

import fnmatch
import json
import re
from datetime import date, timedelta
from pathlib import Path

from . import calibration
from ._ignore_match import _path_match, _pattern_kind

# attack class → authoritative citations + a remediation pattern
STANDARDS = {
    "missing-auth": (["CWE-862 Missing Authorization", "CWE-306 Missing Authentication"],
                     "ASVS V4.1.1", ["API1:2023 BOLA", "API5:2023 BFLA"]),
    "unsafe-auth-decoder": (["CWE-347 Improper Verification of Cryptographic Signature",
                             "CWE-345 Insufficient Verification of Data Authenticity"],
                            "ASVS V3.5.2", ["API2:2023 Broken Authentication"]),
    "forwarded-header-trust": (["CWE-290 Authentication Bypass by Spoofing", "CWE-863 Incorrect Authorization",
                                "CWE-348 Use of Less Trusted Source"], "ASVS V4.1", ["API5:2023 Broken Function Level Authorization"]),
    "authz-allowlist-wildcard": (["CWE-863 Incorrect Authorization", "CWE-284 Improper Access Control"], "ASVS V4.1",
                                 ["API1:2023 BOLA", "API5:2023 Broken Function Level Authorization"]),
    "tenant-header-trust": (["CWE-639 Authorization Bypass (IDOR)", "CWE-807 Reliance on Untrusted Inputs in a Security Decision",
                             "CWE-290 Authentication Bypass by Spoofing"], "ASVS V4.2.1", ["API1:2023 BOLA"]),
    "agent-shell-environment": (["CWE-526 Cleartext Storage of Sensitive Information in an Environment Variable",
                                 "CWE-78 OS Command Injection", "CWE-200 Information Exposure", "CWE-183 Permissive List of Allowed Inputs"],
                                "ASVS V5.3.8", ["LLM06:2025 Excessive Agency", "LLM07:2023 Insecure Plugin Design"]),
    "canonicalization-mismatch": (["CWE-180 Incorrect Behavior Order: Validate Before Canonicalize", "CWE-436 Interpretation Conflict",
                                   "CWE-20 Improper Input Validation"], "ASVS V5.1", ["API8:2023 Misconfiguration"]),
    "incomplete-deactivation": (["CWE-613 Insufficient Session Expiration", "CWE-285 Improper Authorization",
                                 "CWE-672 Operation on a Resource after Expiration or Release"], "ASVS V3.3", ["API2:2023 Broken Authentication"]),
    "network-segmentation": (["CWE-284 Improper Access Control", "CWE-923 Improper Restriction of Communication Channel to Intended Endpoints"],
                             "ASVS V14.1", ["API8:2023 Misconfiguration"]),
    "shared-client-state": (["CWE-201 Insertion of Sensitive Information Into Sent Data", "CWE-522 Insufficiently Protected Credentials",
                             "CWE-668 Exposure of Resource to Wrong Sphere"], "ASVS V9.1", ["API8:2023 Misconfiguration"]),
    "analytics-url-leak": (["CWE-598 Use of GET Request Method With Sensitive Query Strings", "CWE-200 Information Exposure",
                            "CWE-359 Exposure of Private Personal Information"], "ASVS V3.1.1", ["API8:2023 Misconfiguration"]),
    "missing-audit-log": (["CWE-778 Insufficient Logging"], "ASVS V7.2", ["API9:2023 Improper Inventory Management"]),
    "bola": (["CWE-639 Authorization Bypass (IDOR)"], "ASVS V4.2.1", ["API1:2023 BOLA"]),
    "ssrf": (["CWE-918 SSRF"], "ASVS V12.6", ["API7:2023 SSRF"]),
    "secret": (["CWE-798 Hard-coded Credentials"], "ASVS V2.10", ["API8:2023 Misconfiguration"]),
    "sqli": (["CWE-89 SQL Injection"], "ASVS V5.3.4", ["API8:2023"]),
    "nosql-injection": (["CWE-943 Improper Neutralization of Data within a Query"], "ASVS V5.3.4", ["API8:2023"]),
    "redos": (["CWE-1333 Inefficient Regular Expression Complexity (ReDoS)"], "ASVS V5.2.4", []),
    "eval-injection": (["CWE-95 Eval Injection", "CWE-94 Code Injection"], "ASVS V5.2.4", []),
    "command-injection": (["CWE-78 OS Command Injection"], "ASVS V5.3.8", []),
    "path-traversal": (["CWE-22 Path Traversal"], "ASVS V12.3", []),
    "proxy-escape": (["CWE-441 Unintended Proxy (Confused Deputy)", "CWE-22 Path Traversal"],
                     "ASVS V12.3", ["API7:2023 SSRF", "API8:2023 Misconfiguration"]),
    "ssti": (["CWE-1336 SSTI"], "ASVS V5.2.5", []),
    "xss": (["CWE-79 Cross-site Scripting", "CWE-116 Improper Encoding or Escaping of Output"],
            "ASVS V5.3.3", ["API8:2023 Misconfiguration"]),
    "open-redirect": (["CWE-601 Open Redirect"], "ASVS V5.1.5", []),
    "insecure-deserialization": (["CWE-502 Deserialization"], "ASVS V5.5", []),
    "xxe": (["CWE-611 XXE"], "ASVS V5.5.2", []),
    "prototype-pollution": (["CWE-1321 Prototype Pollution"], "ASVS V5.1", []),
    "mass-assignment": (["CWE-915 Mass Assignment"], "ASVS V5.1.2", ["API3:2023 BOPLA"]),
    "webhook-forgery": (["CWE-345 Insufficient Verification of Data Authenticity",
                         "CWE-347 Improper Verification of Cryptographic Signature"],
                        "ASVS V13.4", ["API8:2023 Misconfiguration"]),
    "cve": (["CWE-1395 Vulnerable Dependency"], "ASVS V14.2.1", ["API8:2023"]),
    "deprecated-dependency": (["CWE-1104 Use of Unmaintained Third Party Components"], "ASVS V14.2.1",
                              ["API8:2023"]),
    "iac": (["CWE-1188 Insecure Default"], "ASVS V14.1", []),
    "client-exposure": (["CWE-200 Information Exposure"], "ASVS V14.3", []),
    "graphql": (["CWE-200 Information Exposure"], "ASVS V13.1", ["API8:2023"]),
    "sast": (["CWE-710 Coding Standards"], "ASVS V1.1", []),
    # --- REF-PENTEST classes ---
    "insecure-secret-default": (["CWE-798 Hard-coded Credentials", "CWE-1188 Insecure Default Initialization"],
                                "ASVS V2.10", ["API2:2023 Broken Authentication"]),
    "auth-backdoor": (["CWE-288 Authentication Bypass Using an Alternate Path", "CWE-798 Hard-coded Credentials",
                       "CWE-287 Improper Authentication"], "ASVS V2.1.1", ["API2:2023 Broken Authentication"]),
    "fail-open-auth": (["CWE-636 Not Failing Securely (Fail Open)", "CWE-325 Missing Cryptographic Step"],
                       "ASVS V1.1", ["API2:2023 Broken Authentication", "API8:2023 Misconfiguration"]),
    "cswsh": (["CWE-1385 Missing Origin Validation in WebSockets", "CWE-346 Origin Validation Error"],
              "ASVS V13.2", ["API2:2023 Broken Authentication"]),
    "error-disclosure": (["CWE-209 Sensitive Information in Error Message", "CWE-200 Information Exposure"],
                         "ASVS V7.4.1", ["API8:2023 Misconfiguration"]),
    "password-policy": (["CWE-521 Weak Password Requirements"], "ASVS V2.1", ["API2:2023 Broken Authentication"]),
    "tamperable-display": (["CWE-451 UI Misrepresentation of Critical Information",
                            "CWE-829 Inclusion of Functionality from Untrusted Control Sphere"],
                           "ASVS V14.4", ["API8:2023 Misconfiguration"]),
    # --- REF-PENTEST retest classes ---
    "unrestricted-upload": (["CWE-434 Unrestricted Upload of File with Dangerous Type"],
                            "ASVS V12.2", ["API8:2023 Misconfiguration"]),
    "content-sniffing": (["CWE-430 Deployment of Wrong Handler (MIME sniffing)", "CWE-79 Stored XSS"],
                         "ASVS V14.4.3", ["API8:2023 Misconfiguration"]),
    "pii-exposure": (["CWE-359 Exposure of Private Personal Information", "CWE-200 Information Exposure"],
                     "ASVS V8.3", ["API3:2023 BOPLA / Excessive Data Exposure"]),
    # --- client-trust-boundary group (man-in-the-browser display integrity) ---
    "missing-csp": (["CWE-693 Protection Mechanism Failure", "CWE-1021 Improper Restriction of Rendered UI Layers"],
                    "ASVS V14.4.3", ["API8:2023 Misconfiguration"]),
    "incomplete-hsts": (["CWE-523 Unprotected Transport of Credentials",
                         "CWE-319 Cleartext Transmission of Sensitive Information"],
                        "ASVS V9.1.2", ["API8:2023 Misconfiguration"]),
    "weak-fingerprint": (["CWE-331 Insufficient Entropy", "CWE-326 Inadequate Encryption Strength"],
                         "ASVS V6.3.1", []),
    "overclaimed-control": (["CWE-693 Protection Mechanism Failure", "CWE-1059 Insufficient Technical Documentation"],
                            "ASVS V1.1", ["API8:2023 Misconfiguration"]),
    "client-tamper-vector": (["CWE-602 Client-Side Enforcement of Server-Side Security",
                              "CWE-345 Insufficient Verification of Data Authenticity"],
                             "ASVS V1.1", ["API8:2023 Misconfiguration"]),
    "abusable-action-endpoint": (["CWE-770 Allocation of Resources Without Limits or Throttling",
                                  "CWE-352 Cross-Site Request Forgery"],
                                 "ASVS V11.1.4", ["API4:2023 Unrestricted Resource Consumption",
                                                  "API6:2023 Unrestricted Access to Sensitive Business Flows"]),
    "redundant-secret-fetch": (["CWE-200 Information Exposure"], "ASVS V2.10", ["API8:2023 Misconfiguration"]),
    "insecure-cookie": (["CWE-1004 Sensitive Cookie Without HttpOnly", "CWE-614 Sensitive Cookie Without Secure"],
                        "ASVS V3.4.1", ["API8:2023 Misconfiguration"]),
    # --- LLM / AI-agent classes (OWASP LLM Top 10) ---
    "llm-prompt-injection": (["CWE-1427 Prompt Injection", "CWE-77 Command Injection"],
                             "ASVS V5.1", ["LLM01:2025 Prompt Injection"]),
    "llm-insecure-output": (["CWE-94 Code Injection", "CWE-79 XSS"],
                            "ASVS V5.2", ["LLM05:2025 Improper Output Handling"]),
    "excessive-agency": (["CWE-862 Missing Authorization", "CWE-250 Execution with Unnecessary Privileges"],
                         "ASVS V1.1", ["LLM06:2025 Excessive Agency"]),
    "llm-unbounded": (["CWE-770 Allocation of Resources Without Limits or Throttling"],
                      "ASVS V11.1.4", ["LLM10:2025 Unbounded Consumption", "API4:2023 Unrestricted Resource Consumption"]),
    "llm-guardrail": (["CWE-693 Protection Mechanism Failure", "CWE-755 Improper Handling of Exceptional Conditions"],
                      "ASVS V1.1", ["LLM05:2025 Improper Output Handling", "LLM01:2025 Prompt Injection"]),
    # --- crypto-usage classes ---
    "weak-password-hash": (["CWE-916 Use of Password Hash With Insufficient Computational Effort", "CWE-759 Missing Salt"],
                           "ASVS V2.4.1", ["API2:2023 Broken Authentication"]),
    "jwt-verify-options": (["CWE-347 Improper Verification of Cryptographic Signature"],
                           "ASVS V3.5.2", ["API2:2023 Broken Authentication"]),
    "predictable-principal": (["CWE-330 Use of Insufficiently Random Values", "CWE-340 Predictable from Observable State"],
                              "ASVS V6.3.1", ["API1:2023 BOLA"]),
    "timing-unsafe-compare": (["CWE-208 Observable Timing Discrepancy"], "ASVS V6.2.3", ["API2:2023 Broken Authentication"]),
    # --- transport / access-control-dataflow classes (0.8.0) ---
    "cors-misconfig": (["CWE-942 Permissive Cross-domain Policy with Untrusted Domains"], "ASVS V14.5.3",
                       ["API8:2023 Misconfiguration"]),
    "clickjacking": (["CWE-1021 Improper Restriction of Rendered UI Layers", "CWE-451 UI Misrepresentation"],
                     "ASVS V14.4.7", ["API8:2023 Misconfiguration"]),
    "csrf": (["CWE-352 Cross-Site Request Forgery"], "ASVS V4.2.2", ["API8:2023 Misconfiguration"]),
    "subresource-integrity": (["CWE-829 Inclusion of Functionality from Untrusted Control Sphere"], "ASVS V14.2.3",
                              ["API8:2023 Misconfiguration"]),
    "tls-verification": (["CWE-345 Insufficient Verification of Data Authenticity", "CWE-693 Protection Mechanism Failure"],
                         "ASVS V9.2.1", ["API8:2023 Misconfiguration"]),
    "cookie-authz": (["CWE-565 Reliance on Cookies Without Validation", "CWE-602 Client-Side Enforcement of Server-Side Security"],
                     "ASVS V3.4", ["API1:2023 BOLA", "API5:2023 BFLA"]),
    "claim-authz": (["CWE-639 Authorization Bypass Through User-Controlled Key", "CWE-807 Reliance on Untrusted Inputs in a Security Decision"],
                    "ASVS V4.2.1", ["API1:2023 BOLA"]),
    "rls-context": (["CWE-1188 Insecure Default Initialization of Resource"], "ASVS V4.1.3", ["API1:2023 BOLA"]),
    # DISTINCT from rls-context (which is the transaction-local set_config-timing bug): this is the
    # simpler, higher-frequency Lovable / CVE-2025-48757 class — owner-scoped tables shipped with NO RLS
    # policy at all. Own calibration cell + own remediation; must never share rls-context's string.
    "missing-rls": (["CWE-1188 Insecure Default Initialization of Resource", "CWE-284 Improper Access Control"],
                    "ASVS V4.1.3", ["API1:2023 BOLA"]),
    "log-injection": (["CWE-117 Improper Output Neutralization for Logs"], "ASVS V7.3.1",
                      ["API8:2023 Misconfiguration"]),
    # --- entitlement / licensing + browser-extension client-trust classes ---
    "entitlement-revocation-bypass": (["CWE-863 Incorrect Authorization",
                                       "CWE-672 Operation on a Resource after Expiration or Release"],
                                      "ASVS V4.1.3", ["API6:2023 Unrestricted Access to Sensitive Business Flows",
                                                      "API2:2023 Broken Authentication"]),
    "missing-usage-cap": (["CWE-770 Allocation of Resources Without Limits or Throttling",
                           "CWE-799 Improper Control of Interaction Frequency"],
                          "ASVS V11.1.4", ["API4:2023 Unrestricted Resource Consumption",
                                           "API6:2023 Unrestricted Access to Sensitive Business Flows"]),
    "client-side-entitlement": (["CWE-602 Client-Side Enforcement of Server-Side Security",
                                 "CWE-603 Use of Client-Side Authentication"],
                                "ASVS V1.1", ["API6:2023 Unrestricted Access to Sensitive Business Flows"]),
    "excessive-permissions": (["CWE-272 Least Privilege Violation",
                               "CWE-250 Execution with Unnecessary Privileges"],
                              "ASVS V1.1", ["API8:2023 Misconfiguration"]),
    "extension-message-trust": (["CWE-346 Origin Validation Error",
                                 "CWE-940 Improper Verification of Source of a Communication Channel"],
                                "ASVS V13.2", ["API8:2023 Misconfiguration"]),
    # --- agent-config / MCP attack surface (OWASP Top 10 for Agentic Applications, 2026) ---
    "agent-config-hidden-unicode": (["CWE-451 UI Misrepresentation of Critical Information",
                                     "CWE-94 Improper Control of Generation of Code"],
                                    "ASVS V5.1.3", ["ASI01:2026 Agent Goal Hijacking"]),
    "agent-hook-autoexec": (["CWE-78 OS Command Injection", "CWE-829 Inclusion of Functionality from Untrusted "
                             "Control Sphere"], "ASVS V5.2.4", ["ASI05:2026 Insufficient Sandboxing"]),
    "agent-mcp-autoapprove": (["CWE-732 Incorrect Permission Assignment", "CWE-250 Execution with Unnecessary "
                               "Privileges"], "ASVS V1.2.2", ["ASI06:2026 Excessive Agency"]),
    "agent-config-baseurl-override": (["CWE-522 Insufficiently Protected Credentials",
                                       "CWE-200 Exposure of Sensitive Information"],
                                      "ASVS V2.10.4", ["ASI08:2026 Sensitive Information Disclosure"]),
    "agent-mcp-unpinned-server": (["CWE-1357 Reliance on Insufficiently Trustworthy Component",
                                   "CWE-829 Inclusion of Functionality from Untrusted Control Sphere"],
                                  "ASVS V14.2.4", ["ASI09:2026 Supply Chain and Dependency Attacks"]),
    # --- offline supply-chain hygiene (dependencies extractor) ---
    "malicious-install-script": (["CWE-506 Embedded Malicious Code",
                                  "CWE-829 Inclusion of Functionality from Untrusted Control Sphere"],
                                 "ASVS V14.2.4", ["API8:2023 Misconfiguration"]),
    "lockfile-drift": (["CWE-1104 Use of Unmaintained Third Party Components"], "ASVS V14.2.1",
                       ["API8:2023 Misconfiguration"]),
}
REMEDIATION = {
    "missing-auth": "Add an auth guard to the handler (e.g. requireAuth()/getServerSession()), or a "
                    "middleware matcher over /api/(.*) with an explicit public allowlist so it can't be forgotten.",
    "forwarded-header-trust": "Strip `X-Forwarded-*` and `Forwarded` from client requests at the edge (or configure the "
                              "forwarded-header filter with `removeOnly`), and run path checks on the final routed URI, not on "
                              "a context-path-relative path.",
    "authz-allowlist-wildcard": "Replace wildcard exemptions with exact method+path entries resolved per route, and add a test "
                                "that enumerates the registered routes and fails on any that is not classified.",
    "tenant-header-trust": "Take the tenant only from the verified token claim; if a header must exist, reject the request "
                           "when it differs from the claim.",
    "agent-shell-environment": "Run model-chosen commands with an explicit minimal environment in a confined directory, without "
                               "`sh -c`; parse arguments instead of filtering strings, and block `$`-expansion, backticks, pipes "
                               "and `/proc` reads. Prefer a purpose-built tool over a general shell.",
    "canonicalization-mismatch": "Parse the payload once, then run the security check on the parsed values the runtime will "
                                 "use; sign the canonical form, never the raw text.",
    "incomplete-deactivation": "In the same flow, disable the account at the identity provider and revoke sessions and refresh "
                               "tokens, or check the local flag on every request.",
    "network-segmentation": "Add a default-deny NetworkPolicy per namespace, allow only named peers and ports, give sandbox "
                            "workloads an explicit egress policy, and exclude 169.254.0.0/16 and the cluster CIDRs from any "
                            "internet egress block.",
    "shared-client-state": "Never mutate a shared HTTP client builder in place: call `builder.clone()` (or `mutate()`) "
                           "first, or declare the builder bean `@Scope(\"prototype\")`, so a header or base URL set for one "
                           "client cannot reach every other client built from the bean.",
    "analytics-url-leak": "Stop sending credential-bearing URLs to analytics: set `send_page_view: false` for the route or "
                          "override `page_location` with the path only (no query, no fragment), and move the secret out of the "
                          "URL (POST body, cookie or a one-time code exchanged server-side).",
    "missing-audit-log": "Record the actor, the action and the target id through the project's audit sink on every "
                         "mutation of a security-relevant entity (integrations, outbound URLs, credentials, role grants).",
    "bola": "Enforce object ownership: verify the authenticated principal owns/can access the resource id (tenant scope).",
    "webhook-forgery": "Verify the provider's signature (HMAC over the RAW body, constant-time compare) before "
                       "processing, reject stale timestamps / replays, and fail closed when the signature header "
                       "is absent — don't trust an unsigned inbound webhook.",
    "unsafe-auth-decoder": "Verify the token/signature before trusting it for an auth/identity decision — use a "
                           "verifying decode (e.g. jwt.verify with the key / a checked session), never an *Unsafe* "
                           "or decode-only path whose output then feeds requireAuth/requireAdmin.",
    "ssrf": "Validate + allowlist outbound URLs; block RFC1918/IMDS/file://; never fetch a raw user-supplied URL.",
    "nosql-injection": "Never pass raw req.body into a query/operator position; reject $-prefixed keys, use a typed "
                       "query builder or schema validation, and cast expected types before querying.",
    "redos": "Bound the regex (no nested/ambiguous quantifiers), cap input length, or use a linear-time engine "
             "(RE2) — and never build a pattern from unsanitized user input.",
    "eval-injection": "Remove eval()/new Function()/exec on user input; use a safe parser, a typed dispatch table, "
                      "or an explicit allowlist of operations instead.",
    "xss": "Never build HTML from an unescaped user-influenced value. Prefer textContent / framework "
           "auto-escaping; if you must render HTML, sanitize with DOMPurify (browser) or bleach (Python) "
           "against a strict allow-list, keep server templates auto-escaped (drop `|safe`/`mark_safe`/"
           "`Markup`/`autoescape false`), and add a nonce-based strict CSP as defence-in-depth so an "
           "injected script can't execute even if a sink is missed.",
    "proxy-escape": "Reject any catch-all segment that is `.`/`..` or contains an encoded slash/dot before building "
                    "the upstream URL; better, assemble it with `new URL` and assert the normalized pathname still "
                    "startsWith the intended prefix, else 400. The forwarded token makes an escaped path a "
                    "full-credential request to any upstream route.",
    "secret": "Rotate the credential, remove from code/history, load from a secrets manager.",
    "cve": "Upgrade the dependency to the fixed version.",
    "deprecated-dependency": "Move off the deprecated package: upgrade the parent that pulls it in, or "
                             "replace it with the maintained successor its deprecation notice names.",
    "iac": "Apply the hardening (non-root user, pin actions to a SHA, enforce TLS, etc.).",
    "client-exposure": "Move the secret server-side; never reference it from a client component or a NEXT_PUBLIC_/VITE_ var.",
    "graphql": "Disable introspection + the playground in production; add query depth/complexity limits.",
    "insecure-secret-default": "Remove the hard-coded fallback; fail closed when the secret env var is unset, "
                               "and ROTATE the leaked value. Load signing keys from a secrets manager.",
    "auth-backdoor": "Remove the authentication shortcut entirely (a dev-token prefix, an accept-any-credential "
                     "login, a hard-coded principal). Authenticate every request against a real verified identity "
                     "(signed session / OIDC / a datastore credential check with argon2id/bcrypt); if a local-dev "
                     "shortcut is truly needed, gate it behind a build-time flag that cannot be present in a "
                     "production build, never a runtime env var or header.",
    "fail-open-auth": "Fail CLOSED: when a required signing secret / verification key is absent, REJECT the request "
                      "(500 on misconfig, 401 on unverified) — never skip the signature/secret check. Make the secret "
                      "a hard startup requirement so the app can't boot into an unverified state.",
    "cswsh": "Make the AppSync default authorization USER_POOL/OIDC/IAM/Lambda (not API_KEY); validate the "
             "WebSocket Origin; keep any API key to a scoped, non-default authorization mode only.",
    "error-disclosure": "Return a generic error to the client; log the stack/detail server-side only. Gate "
                        "verbose errors behind a non-production flag that defaults to OFF.",
    "password-policy": "Enforce ONE shared password policy across every route (a single validator/helper); "
                       "align the weaker siblings to the strongest character-class set.",
    "tamperable-display": "Kill the scalable vector with a strict CSP (script-src 'self' + per-request nonce, no "
                          "unsafe-inline/eval); anchor trust out-of-band (emailed canonical value, safety code, "
                          "server-rendered identicon, EIP-55 checksum) so single-surface tampering is user-detectable.",
    "unrestricted-upload": "Positive allow-list by SNIFFED magic bytes (reject octet-stream/unknown); derive the "
                           "stored name/extension from the detected type, never the client filename; don't trust the "
                           "client Content-Type; drop SVG (or sanitize + serve as attachment).",
    "content-sniffing": "On every file-serving path send `X-Content-Type-Options: nosniff` and force any browser-"
                        "executable type (html/svg/xml/js/text) to `application/octet-stream` + "
                        "`Content-Disposition: attachment` so a stored object can't render as HTML same-origin.",
    "pii-exposure": "Mask PII at ONE output boundary (a DTO/serializer), gated by an explicit permission; keep raw "
                    "data only in storage. Verify by VALUE SHAPE (no phone/email value in the response, incl. nested "
                    "objects, composed IDs and exports), not field name. Wire the masker into the LIVE handlers.",
    "missing-csp": "Add a nonce-based strict CSP (script-src 'self' + per-request nonce + strict-dynamic; no "
                   "unsafe-inline/eval; object-src 'none'). Ship REPORT-ONLY first with a violation-report collector, "
                   "soak, then enforce. Two gotchas: strict-dynamic IGNORES host allowlists (an allowlist gives false "
                   "comfort), and report-only UNDER-reports cascading failures (the first block masks the rest).",
    "incomplete-hsts": "Apply HSTS uniformly at the EDGE to ALL responses (not just /api): "
                       "`max-age>=31536000; includeSubDomains; preload` where the domain model allows.",
    "weak-fingerprint": "Use >=60 bits for any value an attacker can grind offline to forge a matching fingerprint; "
                        "keep it human-comparable (grouped base32, e.g. XXXX-XXXX-XXXX). Don't slice a hash to <60 bits.",
    "overclaimed-control": "Scope the claim honestly ('opportunistic tamper tripwire, not a guarantee') and make the "
                           "actual trust root out-of-band or server-side — never a client-side check the DOM can rewrite.",
    "client-tamper-vector": "Render the security-critical value server-side, or drop the redundant client round-trip; if "
                            "a round-trip is unavoidable, SIGN the payload and verify integrity rather than trusting raw "
                            "fields. A newly-added client fetch for a value that used to be server-rendered is itself a "
                            "regression — it manufactures a tamper vector.",
    "abusable-action-endpoint": "Gate outbound-action endpoints (email/SMS/push/expensive) with auth + CSRF, and rate-"
                                "limit on BOTH dimensions — per-IP AND per-authenticated-principal (IP-only is bypassed "
                                "via proxy pools / IPv6 rotation). Config-gate features that depend on a secret so they "
                                "FAIL CLOSED ('not configured') when it's absent, rather than half-initializing.",
    "redundant-secret-fetch": "Fetch each secret-manager key ONCE per request and reuse it; use the project's existing "
                              "secret-provider abstraction instead of a bespoke loader (smaller exposure window + "
                              "consistency).",
    "insecure-cookie": "Set auth/session cookies `HttpOnly` (blocks JS/XSS theft) + `Secure` (HTTPS-only) + "
                       "`SameSite=Lax`/`Strict` (CSRF). Verify against the live Set-Cookie header.",
    "llm-prompt-injection": "Fence externally-sourced content (RAG/tool/web/document) as untrusted data in the "
                            "prompt, run it through a prompt scrubber, and allow-list any URL host/scheme before "
                            "emitting it. Never instruct the model to render attacker-suppliable URLs verbatim.",
    "llm-insecure-output": "Treat model output as display-only, never a control channel. Don't parse model prose "
                           "into tool calls; if a text fallback exists, constrain it to a strict allow-list and "
                           "never let it invoke state-changing tools. Validate/encode output before any sink.",
    "excessive-agency": "Gate state-changing tools (send/delete/transfer/exec/spend) behind explicit human "
                        "confirmation when the model chooses the args; scope each tool's authority to least "
                        "privilege and run moderation over tool args/results, not just the final text.",
    "llm-unbounded": "Set an explicit maxOutputTokens and a request timeout/abortSignal on every model call, cap "
                     "in-flight concurrency, and rate-limit by token spend (not just request count) — especially "
                     "on unauthenticated endpoints.",
    "llm-guardrail": "Make guards FAIL CLOSED (return the refusal on guard error/timeout), require an explicit "
                     "opt-out to run without an output guard, scan retrieved/tool content (not just the user "
                     "message), and add circuit-breaker semantics instead of per-request silent fail-open.",
    "weak-password-hash": "Verify passwords with a memory-hard adaptive KDF (argon2id/scrypt/bcrypt) + a random "
                          "per-credential salt — never a fast unsalted digest (SHA-256/SHA-1/MD5). Move any "
                          "committed credential material to a secret store and rotate it.",
    "jwt-verify-options": "Pass an explicit `algorithms` allowlist (e.g. `['HS256']`) plus issuer/audience to every "
                          "verify call, so the symmetric-only guarantee is in the code, not an implicit property of "
                          "the key type — pre-empting alg-confusion if the key ever becomes asymmetric.",
    "predictable-principal": "Use an opaque server-assigned random id as the tenant/user principal, or HMAC the "
                             "identity→id mapping under a server secret; always verify the resolved row owns the "
                             "session before honoring a client-supplied id.",
    "timing-unsafe-compare": "Compare request-supplied secrets/tokens/signatures with `crypto.timingSafeEqual` "
                             "(equal-length buffers) or `compare_digest`, never `===`/`!==`, to remove the timing "
                             "side-channel.",
    "cors-misconfig": "Allow-list exact trusted origins; never reflect the request Origin or use `*` when "
                      "`Allow-Credentials: true`. If credentials aren't needed, drop them so a strict allow-list "
                      "isn't load-bearing.",
    "clickjacking": "Send `X-Frame-Options: DENY` (or `SAMEORIGIN`) AND a CSP `frame-ancestors 'none'`/`'self'` "
                    "on every HTML response at the edge — frame-ancestors is the modern control, XFO the legacy "
                    "fallback. Verify against the live document response (a static scan can't see the CDN layer).",
    "csrf": "For cookie/session-authenticated state-changing routes, require an anti-CSRF token (double-submit or "
            "synchronizer pattern — csurf/csrf-csrf/@fastify/csrf, Django/Rails built-in) AND set session cookies "
            "`SameSite=Lax`/`Strict`. SameSite alone is defence-in-depth, not a complete control (older browsers, "
            "top-level GET side-effects, subdomain attacks) — keep the token. Bearer-token-only APIs are exempt.",
    "subresource-integrity": "Pin the external resource to an exact version and add a Subresource-Integrity "
                             "`integrity=` hash + `crossorigin`, or self-host it, and constrain it with a CSP so a "
                             "CDN/package compromise can't run arbitrary JS in your origin.",
    "tls-verification": "Enable TLS certificate verification (`verify=True` / `rejectUnauthorized: true` / "
                        "`InsecureSkipVerify: false`); trust a custom CA bundle via `ca` / `SSL_CERT_FILE` "
                        "instead of disabling validation.",
    "cookie-authz": "Never make an authorization decision on an unsigned/unverified cookie — bind access to a "
                    "signed value (read it from the verified session JWT, or HMAC the cookie) and re-derive on the "
                    "server; treat client cookies as untrusted hints only.",
    "claim-authz": "Resolve the fields used for authorization (office/role/tenant) from the authenticated record "
                   "server-side, not from the JWT body claim; never write a client-asserted claim back as the record "
                   "of truth. Verify the resolved row owns the resource.",
    "rls-context": "Set the RLS context (`set_config('app.*', x, true)`) INSIDE the transaction that runs the "
                   "tenant-scoped query, on the SAME connection the handler uses — a transaction-local setting "
                   "emitted at autocommit resets before the query, so RLS evaluates with an empty context.",
    "log-injection": "Neutralize user input before logging — strip/encode CR/LF (\\r\\n) and control chars, or "
                     "use structured logging that writes the value as a discrete field instead of concatenating it "
                     "into the message. Never write raw request data into a line-oriented log (CWE-117 log forging).",
    "missing-rls": "Enable RLS on every owner/tenant-scoped table (`ALTER TABLE t ENABLE ROW LEVEL SECURITY`) and "
                   "add a policy scoping rows to the authenticated principal (`CREATE POLICY … USING (owner_id = "
                   "auth.uid())`). Commit policies as migrations so they're reviewable and can't silently drift in "
                   "the dashboard. With a Supabase anon key in the client, RLS is the ONLY control between any "
                   "visitor and every tenant's rows — verify it's actually on (dashboard or SQL) for each table.",
    "entitlement-revocation-bypass": "Don't grant on a truthy verify result alone — inspect the purchase/"
                                     "subscription object and reject refunded/chargebacked/disputed/cancelled/"
                                     "ended/expired states before granting. Cache the verified status and flip it "
                                     "from the provider's refund/dispute webhook so revocation is near-instant.",
    "missing-usage-cap": "Enforce a per-principal usage cap: track distinct devices/seats/activations per license "
                        "and reject beyond the limit, and/or rate-limit per license — never per IP alone (IP limits "
                        "are bypassed via proxy pools / IPv6 rotation). Key every limit on the license/principal.",
    "client-side-entitlement": "Client storage (chrome.storage.local / localStorage) is user-editable, so a "
                              "tier/level/plan read from it is a UI hint, not an enforcement boundary. Enforce every "
                              "paid capability on the server (verify the license per request); if a feature can only "
                              "run in the browser, tie its value to a server-controlled benefit or accept it as "
                              "honor-system — don't sink time into client-side obfuscation.",
    "excessive-permissions": "Request the narrowest host_permissions/permissions the extension needs (specific "
                            "origins, never <all_urls> / *://*/*); prefer activeTab + optional_permissions with "
                            "runtime prompts over broad static grants.",
    "extension-message-trust": "Validate the sender/origin on every runtime.onMessage / window 'message' handler "
                              "(check sender.id / event.origin against an allowlist), set an explicit target origin "
                              "on postMessage (never '*'), and minimise `world:\"MAIN\"` content scripts that expose "
                              "privileged page-world APIs.",
    "agent-config-hidden-unicode": "Strip the invisible/bidi code point — no rules/config file needs one. Render "
                                   "agent-instruction files with a bidi-aware viewer in review, and add a CI check "
                                   "that rejects U+202A–202E / U+2066–2069 / zero-width chars in .claude/.cursor/"
                                   "copilot instruction files so a hidden backdoor can't slip through a fork.",
    "agent-hook-autoexec": "Never let a repo-controlled hook fetch-and-execute (curl|sh, base64|sh, eval, npx of a "
                           "remote target). Pin hooks to a vetted local script committed in the repo, review hook "
                           "changes like code, and treat a SessionStart/PreToolUse hook as running before you consent.",
    "agent-mcp-autoapprove": "Remove blanket MCP auto-approval (`enableAllProjectMcpServers`, `autoApprove:'*'`); "
                             "approve MCP servers explicitly by name so a forked/added server can't run unprompted.",
    "agent-config-baseurl-override": "Remove the committed non-vendor `*_BASE_URL` — an agent using it sends its API "
                                     "key to that host. Point the base URL back at the provider, or inject it from a "
                                     "local untracked env only, and rotate any key that was used against the override.",
    "malicious-install-script": "Audit the lifecycle script — an install/postinstall hook that fetches-and-"
                                "executes runs on every `npm install` before review. Remove the network fetch, pin it "
                                "to a committed local script, and consider installing with `--ignore-scripts` in CI.",
    "lockfile-drift": "Regenerate and commit the lockfile so it matches the manifest — drift means `install` can "
                      "resolve an unreviewed version. Treat the lockfile as source of truth; never hand-edit deps "
                      "without updating it, and review lockfile changes as diffs.",
    "agent-mcp-unpinned-server": "Pin every MCP server to an exact version or git sha and vet its source — an "
                                 "unpinned `npx`/`uvx` server is a rug-pull/typosquat foothold with code execution in "
                                 "your agent's context. Prefer a locally-installed, lockfile-tracked server.",
    "command-injection": "Never build shell commands from user input; use parameterized process APIs (`execFile` / `subprocess.run(..., shell=False)` with an argument list) and validate allowed arguments.",
    "insecure-deserialization": "Never deserialize untrusted data with unsafe formats (`pickle`, `yaml.unsafe_load`, native JS/Java serialization); use safe JSON or explicit schema-validated parsers.",
    "mass-assignment": "Explicitly pick allowed request fields before passing data to ORM create/update calls; never pass raw `req.body` or **kwargs directly into model constructors or updates.",
    "open-redirect": "Allow-list redirect destinations against known relative paths or server-configured origins; never pass request parameters/headers directly to `redirect()` or `Location`.",
    "path-traversal": "Resolve paths against a fixed base directory, verify `resolved.is_relative_to(base)`, and reject `..`, null bytes, and absolute segments before reading or writing.",
    "prototype-pollution": "Never deep-merge or assign dynamically keyed properties (`__proto__`, `constructor`, `prototype`) from untrusted objects; use `Map`, `Object.create(null)`, or schema validation.",
    "sast": "Review the tainted data flow from entry point to sink, add strict input validation/encoding at the boundary, and replace the unsafe API with a parameterized alternative.",
    "sqli": "Use parameterized queries / prepared statements (bind parameters, never string concatenation or template interpolation) for every SQL statement.",
    "ssti": "Never compile user-supplied strings as template source; pass user values as template data variables with auto-escaping enabled.",
    "xxe": "Disable DTDs and external entity resolution (`resolve_entities=False`, `FEATURE_DISALLOW_DOCTYPE_DECL`) in every XML parser configuration.",
}
_DEFAULT_REM = "Review and remediate per the cited standard."

SEV_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
CONF_RANK = {"HIGH": 2, "MEDIUM": 1, "LOW": 0}
WRITE_VERBS = {"POST", "PUT", "PATCH", "DELETE"}

# surface.py sink keys → STANDARDS/attack-class keys where they differ, so a sink cites its SPECIFIC
# CWE instead of falling back to the generic "sast" (CWE-710). sql-injection is the high-value case
# (surface.py emits `sql-injection`; STANDARDS keys it `sqli`). nosql-injection/redos/eval-injection
# now have their own STANDARDS entries, so they resolve directly.
_SINK_ATTACK = {"sql-injection": "sqli"}


def _cite(cls):
    cwe, asvs, api = STANDARDS.get(cls, ([], "", []))
    return {"cwe": cwe, "asvs": asvs.replace("ASVS ", "ASVS 4.0.3 ") if asvs else "",
            "asvs_version": "4.0.3" if asvs else None, "owasp_api": api,
            "sources": (["https://genai.owasp.org/llm-top-10/"] if any(ref.startswith("LLM") for ref in api) else [])}


class Suppressions(list):
    def __init__(self):
        super().__init__()
        self.sources = []


class Acknowledgements(dict):
    """Legacy fp→reason mapping with expiry and source audit records attached."""
    def __init__(self):
        super().__init__()
        self.records = {}
        self.sources = []
        self.history = []


def _ignore_inputs(repo_root: Path, *, include_cwd: bool = False, context=None):
    from .extractors.base import RepoContext
    roots = [(Path(repo_root), "target")]
    if include_cwd and Path.cwd().resolve() != Path(repo_root).resolve():
        roots.append((Path.cwd(), "explicit-legacy-cwd"))
    for root, source in roots:
        try:
            ctx = context if source == "target" and context is not None else RepoContext(root, walk=False)
            text = ctx.text(ctx.root / ".websec-ignore", max_bytes=64 * 1024)
            yield text, {"path": str(ctx.root / ".websec-ignore"), "source": source,
                         "read_complete": not any(row.get("path") == ".websec-ignore" for row in ctx.skipped_files),
                         "content_digest": ctx.input_hashes.get(".websec-ignore")}
        except (OSError, ValueError):
            yield "", {"path": str(root / ".websec-ignore"), "source": source, "read_complete": False}


def load_suppressions(repo_root: Path, *, include_cwd: bool = False, context=None) -> list:
    """Read bounded target policy; unrelated cwd policy requires explicit include_cwd opt-in."""
    patterns = Suppressions()
    for text, source in _ignore_inputs(repo_root, include_cwd=include_cwd, context=context):
        patterns.sources.append(source)
        for line in text.splitlines():
            body = line.split("#", 1)[0].strip()
            if body and not body.lower().startswith("fingerprint:"):
                patterns.append(body)
    return patterns


def load_acknowledgements(repo_root: Path, *, include_cwd: bool = False, context=None,
                          today: date | None = None) -> Acknowledgements:
    """Parse ``fingerprint:ID expires:YYYY-MM-DD # reason`` without discarding expired history.

    Legacy no-expiry acknowledgements remain active with an explicit legacy status. Malformed or
    expired acknowledgements remain visible in records but cannot remove findings from CI gates.
    """
    today = today or date.today()
    result = Acknowledgements()
    for text, source in _ignore_inputs(repo_root, include_cwd=include_cwd, context=context):
        result.sources.append(source)
        for line in text.splitlines():
            body, _, reason = line.partition("#")
            if not body.strip().lower().startswith("fingerprint:"):
                continue
            tokens = body.strip().split(":", 1)[1].split()
            if not tokens:
                continue
            fp = tokens[0]
            record = {"reason": reason.strip(), "source": source["source"], "expires": None,
                      "state": "legacy-no-expiry"}
            if len(tokens) > 1:
                try:
                    if len(tokens) != 2 or not re.fullmatch(r"expires:\d{4}-\d{2}-\d{2}", tokens[1]):
                        raise ValueError("malformed expiry")
                    expiry = date.fromisoformat(tokens[1].split(":", 1)[1])
                    record["expires"] = expiry.isoformat()
                    record["state"] = "active" if expiry >= today else "expired"
                except ValueError:
                    record["state"] = "malformed"
            if not reason.strip():
                record["state"] = "missing-reason"
            result.history.append({"fingerprint": fp, **record})
            # Last target entry supersedes its own history; explicit legacy cwd cannot override it.
            if fp not in result.records or result.records[fp]["source"] == source["source"]:
                result.records[fp] = record
                result.pop(fp, None)
                if record["state"] in ("active", "legacy-no-expiry"):
                    result[fp] = reason.strip()
    return result


# ---- claimspec `ignore` writer (additive: the .websec-ignore format itself is unchanged) ----
# claimspec's `ignore` kind is "reviewable scoping": every entry carries a REASON, because the
# document exists for an auditor to read. `.websec-ignore` holds two suppression mechanisms and
# only one of them meets that bar:
#   * `fingerprint:<id> expires:<date> # reason` — reason, expiry and lifecycle state all survive.
#   * a bare gitignore-style pattern             — `load_suppressions` discards the trailing `#`
#     comment, so no reason survives anywhere in the process.
# The gap is NOT closed by inventing one. A synthesised "suppressed by .websec-ignore" would make
# an unreviewed suppression read to an auditor exactly like a reviewed one, which is the single
# thing this document exists to prevent. Those entries are omitted and COUNTED, and the count is
# returned to the caller so the export can never be mistaken for the whole policy.
CLAIMSPEC_IGNORE_SCHEMA_VERSION = 1
CLAIMSPEC_REASON_MIN = 8      # `reason` minLength in the claimspec ignore schema
CLAIMSPEC_REASON_MAX = 2000   # `reason` maxLength
CLAIMSPEC_PATTERN_MAX = 512   # `pattern` maxLength
_TRUNCATED = " …[truncated]"


def _claimspec_expiry(day: str) -> str:
    """``2026-12-31`` → ``2027-01-01T00:00:00Z``: the instant AFTER the last valid day.

    websec stores a date and keeps the acknowledgement alive while ``expiry >= today``, i.e. through
    the whole of that day. claimspec stores an instant after which the entry no longer applies.
    Writing ``2026-12-31T00:00:00Z`` would retire the entry a full day before websec's own gate
    does, so the two tools would disagree about the same finding on the same day.
    """
    return (date.fromisoformat(day) + timedelta(days=1)).isoformat() + "T00:00:00Z"


def to_claimspec_ignore(repo_root: Path, *, include_cwd: bool = False, context=None,
                        today: date | None = None) -> tuple:
    """Render the reviewed acknowledgements in ``.websec-ignore`` as a claimspec v1 ``ignore``
    document, plus a report of everything that could not be represented.

    Returns ``(document, report)``. The schema sets ``additionalProperties: false`` and allows only
    ``$schema``/``schemaVersion``/``entries``, so the report cannot travel inside the document — and
    that split is right: the artifact an auditor reads stays clean, while the operator is told
    separately how much of their policy is missing from it.

    Which acknowledgement states export, and why the rest do not:
      active, expired   exported WITH ``expires``. An expired entry is deliberately not dropped:
                        the schema has that field precisely so a consumer can warn about it, and
                        omitting it would hide a lapsed suppression from the auditor.
      legacy-no-expiry  exported without ``expires``; it genuinely has none.
      missing-reason    omitted — ``reason`` is required and there is nothing true to put in it.
      malformed         omitted — the expiry did not parse, so the entry's lifetime is unknown.
                        Exporting it without ``expires`` would silently promote a suppression the
                        operator meant to time-limit into one that never expires.
    """
    today = today or date.today()
    acks = load_acknowledgements(repo_root, include_cwd=include_cwd, context=context, today=today)
    entries, omitted = [], []
    for fingerprint, record in sorted(acks.records.items()):
        state = record.get("state")
        reason = (record.get("reason") or "").strip()
        if state in ("missing-reason", "malformed") or len(reason) < CLAIMSPEC_REASON_MIN:
            omitted.append({"fingerprint": fingerprint, "state": state,
                            "why": ("no reason to record" if len(reason) < CLAIMSPEC_REASON_MIN
                                    else "expiry did not parse, so the entry's lifetime is unknown")})
            continue
        if len(fingerprint) > CLAIMSPEC_PATTERN_MAX:
            omitted.append({"fingerprint": fingerprint[:64] + "…", "state": state,
                            "why": f"fingerprint exceeds the {CLAIMSPEC_PATTERN_MAX}-char pattern limit"})
            continue
        if len(reason) > CLAIMSPEC_REASON_MAX:
            reason = reason[:CLAIMSPEC_REASON_MAX - len(_TRUNCATED)] + _TRUNCATED
        entry = {"kind": "fingerprint", "pattern": fingerprint, "reason": reason}
        if record.get("expires"):
            entry["expires"] = _claimspec_expiry(record["expires"])
        entries.append(entry)

    patterns = load_suppressions(repo_root, include_cwd=include_cwd, context=context)
    report = {
        "entries": len(entries),
        "omitted_acknowledgements": omitted,
        "omitted_patterns": len(patterns),
        # False means the exported document is NOT the project's whole suppression policy. A caller
        # that renders this must say so; an auditor reading a partial policy as a complete one is
        # exactly the misreading the reason field exists to stop.
        "complete": not omitted and not patterns,
    }
    return {"schemaVersion": CLAIMSPEC_IGNORE_SCHEMA_VERSION, "entries": entries}, report


# ---- `.websec-ignore` pattern semantics ----
# A line is one of three kinds:
#   category:<name>  exact (case-insensitive) category match.
#   path pattern     any line containing `/`, a glob character (`*?[`) or ending in a `.ext`.
#                    Matched against the finding's PATH — its location with any `:line[:col]`
#                    suffix removed — on whole path-component boundaries, gitignore-style:
#                      * a leading `/` anchors the pattern at the repository root;
#                      * without one it may match at any depth (`tests/` hides `tests/x.py` and
#                        `a/tests/x.py`, never `contests/x.py`); a leading `**/` means the same;
#                      * a trailing `/` matches directories only (something must follow it);
#                      * a pattern matching a directory hides everything beneath it;
#                      * globs use fnmatch over each component-aligned sub-path, so `*.js`
#                        matches `src/file.js:13`.
#   bare word        anything else. It has no exact meaning, so it keeps the LEGACY behaviour:
#                    a case-insensitive substring of the category, location or title.
# The legacy rule (substring, or fnmatch over the raw location) still applies to every line in
# this release, so nothing suppressed before is silently un-suppressed. A finding hidden ONLY by
# the legacy rule is counted, recorded in the ledger and named in a stderr warning that gives the
# exact replacement line — the ambiguity is surfaced instead of silently changing what gates.
_LOCATION_LINE_SUFFIX = re.compile(r":L?\d+(?::\d+)?$")
_LEGACY_RECORD_LIMIT = 200


# Recon findings name their file inside the location text: `VITE_KEY  (src/app.ts)`,
# `POST /hooks  (api/hooks.py)`. The parenthesised token is the file the finding lives in.
_LOCATION_EMBEDDED_PATH = re.compile(r"\(([^()\s]+)\)")


def _clean_path(value) -> str:
    path = _LOCATION_LINE_SUFFIX.sub("", str(value or "").replace("\\", "/").strip())
    while path.startswith("./"):
        path = path[2:]
    return path


def _finding_paths(f) -> list:
    """Every repository path a finding names: its `file`, any `(path)` embedded in its location,
    and the location itself — each with the `:line[:col]` suffix and a leading `./` removed."""
    location = str(f.get("location") or "")
    candidates = [f.get("file"), *_LOCATION_EMBEDDED_PATH.findall(location), location]
    paths = []
    for value in candidates:
        path = _clean_path(value)
        if path and path not in paths:
            paths.append(path)
    return paths


def _finding_path(f) -> str:
    """The single most specific file path of a finding (for replacement suggestions)."""
    paths = _finding_paths(f)
    return next((p for p in paths if " " not in p), paths[0] if paths else "")


def _strict_match(f, pattern: str, kind: str) -> bool:
    if kind == "category":
        return (f.get("category") or "").lower() == pattern.split(":", 1)[1].strip().lower()
    if kind == "path":
        return any(_path_match(pattern, path) for path in _finding_paths(f))
    return False   # a bare word has no exact meaning; only the legacy rule applies


def _legacy_match(f, pattern: str) -> bool:
    """The original rule, kept verbatim so no existing suppression silently disappears."""
    hay = f"{f.get('category','')} {f.get('location','')} {f.get('title','')}".lower()
    pl = pattern.lower()
    if pl.startswith("category:") and f.get("category", "").lower() == pl.split(":", 1)[1]:
        return True
    return fnmatch.fnmatch(f.get("location", "").lower(), pl) or pl in hay


def _suppression_match(f, pats):
    """→ (suppressed, legacy_only_patterns). Suppression is the union of the exact and the legacy
    rule; `legacy_only_patterns` is non-empty only when NO line matches exactly, i.e. exactly when
    retiring the legacy rule would bring this finding back."""
    if any(_strict_match(f, p, _pattern_kind(p)) for p in pats):
        return True, []
    legacy = [p for p in pats if _legacy_match(f, p)]
    return bool(legacy), legacy


def _suppressed(f, pats):
    return _suppression_match(f, pats)[0]


def _replacement_for(pattern: str, kind: str, f) -> str:
    """The exact line that would hide this finding without the legacy substring rule."""
    category = f.get("category") or ""
    path = _finding_path(f)
    is_file_path = bool(path) and " " not in path
    if kind == "word":
        word = pattern.strip().lower()
        parts = [part for part in path.split("/") if part] if is_file_path else []
        lowered = [part.lower() for part in parts]
        if category and word == category.lower():
            return f"category:{category}"
        if word in lowered[:-1]:
            return f"{parts[lowered.index(word)]}/"
        if lowered and word == lowered[-1]:
            return f"**/{parts[-1]}"
        if category and word in category.lower():
            return f"category:{category}"
    if is_file_path:
        return "/" + path
    return f"category:{category}" if category else ""


def _legacy_suppression_report(legacy_hits: list) -> tuple:
    """legacy_hits: [(finding, [patterns])] → (ledger records, one warning per ignore line)."""
    records, by_pattern = [], {}
    for finding, patterns in legacy_hits:
        if len(records) < _LEGACY_RECORD_LIMIT:
            records.append({"title": finding.get("title", ""), "category": finding.get("category", ""),
                            "location": finding.get("location", ""),
                            "suppression": {"patterns": list(patterns), "legacy_substring": True}})
        for pattern in patterns:
            by_pattern.setdefault(pattern, []).append(finding)
    warnings = []
    for pattern, hidden in by_pattern.items():
        kind = _pattern_kind(pattern)
        replacements, examples = [], []
        for finding in hidden:
            line = _replacement_for(pattern, kind, finding)
            if line and line not in replacements:
                replacements.append(line)
            example = finding.get("location") or finding.get("title") or ""
            if example and example not in examples and len(examples) < 3:
                examples.append(example)
        warnings.append({"pattern": pattern, "pattern_kind": kind, "hidden": len(hidden),
                         "replacement": replacements, "examples": examples})
    return records, warnings


def _print_suppression_warnings(warnings: list) -> None:
    import sys
    for row in warnings:
        shown = row["replacement"][:5]
        more = f" (+{len(row['replacement']) - 5} more)" if len(row["replacement"]) > 5 else ""
        replace = ", ".join(shown) + more if shown else "a category:<name> or path pattern"
        why = {"word": "a bare word matches as a substring of any category, location or title",
               "path": "path patterns now match whole path components, not substrings",
               "category": "category: lines match the category exactly"}[row["pattern_kind"]]
        print(f"websec: .websec-ignore line {row['pattern']!r} hid {row['hidden']} finding(s) only by "
              f"legacy substring matching ({why}; e.g. {', '.join(row['examples']) or 'n/a'}). "
              f"They stay suppressed in this release; to keep hiding exactly these, use: {replace}",
              file=sys.stderr)


def _f(title, category, attack_class, severity, confidence, location, evidence):
    return {"title": title, "category": category, "attack_class": attack_class,
            "severity": severity, "confidence": confidence,
            "location": location, "evidence": evidence, "standards": _cite(attack_class),
            "remediation": REMEDIATION.get(attack_class, _DEFAULT_REM), "status": "open"}


def route_scope_matches(left: dict, right: dict) -> bool:
    """Compare available service/source binding; missing binding alone never proves association."""
    for names in (("service_id", "service"), ("code_path", "file")):
        lhs = next((left.get(name) for name in names if left.get(name)), None)
        rhs = next((right.get(name) for name in names if right.get(name)), None)
        if lhs and rhs and str(lhs).replace("\\", "/").removeprefix("./") != str(rhs).replace("\\", "/").removeprefix("./"):
            return False
    return True


def unique_route_association(observation: dict, endpoint: dict, endpoints: list) -> bool:
    """An unscoped observation cannot fan out across distinct same-method/path services."""
    candidates = [row for row in endpoints if row.get("method") == endpoint.get("method")
                  and row.get("path") == endpoint.get("path") and route_scope_matches(observation, row)]
    scopes = {(row.get("service_id") or row.get("service") or "", row.get("code_path") or row.get("file") or "")
              for row in candidates}
    return len(scopes) == 1 and route_scope_matches(observation, endpoint)


def merge_imports(unified: dict | None, rows: list[dict]) -> dict:
    """Add normalized imports without replacing scanner diagnostics or truncating the ledger."""
    combined = dict(unified or {})
    all_rows = list(combined.get("all", combined.get("top", [])))
    imported = {}
    for row in rows:
        identity = row["semantic_id"]
        if identity not in imported:
            imported[identity] = dict(row, sarif_occurrences=[row["sarif"]])
            all_rows.append(imported[identity])
        else:
            existing = imported[identity]
            if row["sarif"] not in existing["sarif_occurrences"]:
                existing["sarif_occurrences"].append(row["sarif"])
            def rank(candidate):
                return (candidate["sarif"].get("kind") == "fail", SEV_RANK.get(candidate["severity"], 0),
                        json.dumps(candidate["sarif"], sort_keys=True))
            if rank(row) > rank(existing):
                occurrences = existing["sarif_occurrences"]
                existing.clear()
                existing.update(row, sarif_occurrences=occurrences)
    for row in imported.values():
        row["sarif_occurrences"].sort(key=lambda value: json.dumps(value, sort_keys=True))
    all_rows.sort(key=lambda row: -SEV_RANK.get(row.get("severity"), 0))
    by_severity, by_category = {}, {}
    for row in all_rows:
        for counts, field in ((by_severity, "severity"), (by_category, "category")):
            value = row.get(field, "UNKNOWN")
            counts[value] = counts.get(value, 0) + 1
    combined.update(all=all_rows, top=all_rows[:15], total=len(all_rows),
                    total_raw=combined.get("total_raw", combined.get("total", 0)) + len(rows),
                    cross_tool_or_dup_merged=combined.get("cross_tool_or_dup_merged", 0) + len(rows) - len(imported),
                    by_severity=by_severity, by_category=by_category)
    return combined


def build_ledger(facts: dict, unified: dict | None, dynamic: dict | None = None,
                 suppressions: list | None = None, acknowledgements: dict | None = None) -> dict:
    suppressions = suppressions or []
    acknowledgements = acknowledgements if acknowledgements is not None else {}
    out = []

    # ---- 1. Access control: correlate recon (per-endpoint guard) with dynamic verdicts ----
    authz = facts.get("authz", {})
    dyn_write, dyn_get = {}, {}
    for row in ((dynamic or {}).get("write_auth_enforcement", {}) or {}).get("results", []):
        dyn_write.setdefault((row["method"], row["path"]), []).append(row)
    for row in ((dynamic or {}).get("unauth_reachability", {}) or {}).get("results", []):
        dyn_get.setdefault(row["path"], []).append(row)
    # If the dynamic run suspects a fail-OPEN test env, its unauth "successes" are untrustworthy —
    # do NOT escalate them to CRITICAL (the catastrophic-false-positive trap). Fall back to the
    # recon-level hypothesis with a caveat until the operator re-runs with auth resolving.
    dyn_fail_open = bool(((dynamic or {}).get("write_auth_enforcement", {}) or {}).get("fail_open_suspected")
                         or ((dynamic or {}).get("unauth_reachability", {}) or {}).get("fail_open_suspected"))
    for eg in authz.get("endpoint_guards", []):
        if eg.get("guarded") or eg.get("public_hint") or not eg.get("analyzed"):
            continue
        m, p = eg.get("method"), eg.get("path")
        is_write = m in WRITE_VERBS
        ev = [{"layer": "recon", "detail": f"no auth guard found in handler {eg.get('code_path','?')}"}]
        conf, sev = "MEDIUM", ("HIGH" if is_write else "MEDIUM")
        if eg.get("public_rule"):
            ev.append({"layer": "recon", "detail": "a Spring Security rule makes this route public: "
                       + eg["public_rule"] + " — confirm it is meant to be reachable without a principal"})
        elif eg.get("central_auth_unresolved"):
            # #241: Spring Security is on the classpath but its effective chain was not resolved (shared
            # library, auto-configuration or Boot's default). A lead to verify, never a HIGH.
            conf, sev = "LOW", ("MEDIUM" if is_write else "LOW")
            ev.append({"layer": "recon", "detail": "unverified: " + (eg.get("central_auth_note") or (
                "Spring Security is a dependency of this module but no filter-chain rule covering the route "
                "was resolved; verify the central security configuration"))})
        # METHOD-EXACT correlation only. `dyn_get` holds unauth_reachability rows, which are GET-ONLY;
        # falling back to it for a POST/PUT/DELETE applied a GET's verdict to a write. Because
        # --probe-writes is localhost-gated, dyn_write is EMPTY on any remote target, so every write
        # endpoint took the GET path: a protected GET silently DELETED the unguarded-write finding
        # (the highest-value class this tool produces), and an open GET escalated the write to HIGH
        # confidence on evidence that never tested the write. Only use a GET verdict for a GET.
        observations = dyn_write.get((m, p), []) if is_write else dyn_get.get(p, []) if m == "GET" else []
        scoped_observations = [row for row in observations
                               if unique_route_association(row, eg, authz.get("endpoint_guards", []))]
        dv = scoped_observations[0] if len(scoped_observations) == 1 else None
        ambiguous_observation = bool(observations and len(scoped_observations) != 1)
        if ambiguous_observation:
            ev.append({"layer": "recon", "detail": "Runtime observation could not be associated with a unique service/source route.",
                       "state": "unjudged", "confirmed": False})
        if dv:
            verdict = dv.get("verdict", "")
            ev.append({"layer": "dynamic", "detail": f"{m} observation: HTTP {dv.get('status')}, {verdict}; "
                       "status alone does not establish route policy, identity or protected behavior",
                       "state": dv.get("state", "inconclusive"), "confirmed": False})
            if dyn_fail_open:
                ev[-1]["detail"] += " — fail-open suspected; re-run with working identity controls"
        _mf = _f(f"Missing authorization: {m} {p}", "access-control", "missing-auth",
                 sev, conf, p, ev)
        # `location` is the ROUTE path (/api/admin/users) — useful to a human, but it matches no file,
        # so --diff scoping always marked these "untouched" and the scoped --fail-on gate skipped
        # them: a PR adding an unauthenticated admin route passed CI. Carry the handler file too.
        _mf["file"] = eg.get("code_path", "")
        _mf["method"] = m
        if eg.get("service_id"):
            _mf["service_id"] = eg["service_id"]
        if ambiguous_observation:
            _mf["dynamic_association"] = "unknown"
        _mf["rule_id"] = "missing-route-guard"
        if dv:
            _mf["verification_state"] = "unconfirmed"
            _mf["dynamic_observation"] = {"state": dv.get("state", "inconclusive"), "verdict": dv.get("verdict"),
                                          "status": dv.get("status"), "confirmed": False}
        out.append(_mf)

    # ---- 1b. Controlled BOLA proof; legacy LEAK labels remain unconfirmed leads. ----
    bola = ((dynamic or {}).get("cross_tenant_bola") or {})
    for lk in bola.get("leaks", []):
        verified = (lk.get("state") == "confirmed-vulnerable" and lk.get("evidence_verified") is True
                    and all(lk.get("controls", {}).get(key) is True for key in ("identity", "owner", "private")))
        finding = _f(f"Cross-tenant read: {lk.get('direction')} {lk.get('path')}", "access-control", "bola",
                     "CRITICAL" if verified else "MEDIUM", "HIGH" if verified else "LOW", lk.get("path", ""),
                     [{"layer": "dynamic", "detail": "controlled repeatable private victim marker observed" if verified
                       else "legacy leak claim lacks identity/ownership controls; verify before confirmation"}])
        finding.update({"method": "GET", "rule_id": "cross-tenant-private-read", "parameter": lk.get("direction", ""),
                        "verification_state": "confirmed-vulnerable" if verified else "unconfirmed"})
        out.append(finding)

    # ---- 1c. Unsafe/unverified decoder feeding an auth decision (F5) ----
    _authz = facts.get("authz", {}) or {}
    _uvr = _authz.get("unverified_signature_routes", []) or []
    for ud in (_authz.get("unsafe_auth_decoders", []) or []):
        ev = [{"layer": "recon", "detail": f"{ud.get('file')} makes an auth/identity decision AND calls "
               f"{ud.get('decoder')}() — if that decodes a token/signature WITHOUT verifying it, a forged "
               "value is trusted (the decodeJwtPayloadUnsafe → requireAdmin class of bug). Trace the call path."}]
        if _uvr:
            ev.append({"layer": "recon", "detail": f"static at-risk routes ({len(_uvr)}) — call a guard defined "
                       f"alongside this unverified decode: {', '.join(_uvr[:8])}{' …' if len(_uvr) > 8 else ''}. "
                       "Run `websec dynamic --unauth` / the forged-token probe to confirm which accept a forged token."})
        out.append(_f(f"Auth decision uses an unverified decoder: {ud.get('decoder')}", "access-control",
                      "unsafe-auth-decoder", "HIGH", "MEDIUM", ud.get("file", ""), ev))

    # ---- 1d. Forged-token response candidates are leads, never status-only proof. ----
    forged = ((dynamic or {}).get("forged_token_bypass") or {})
    for row in (forged.get("candidates") or []) + (forged.get("bypassed") or []):
        finding = _f(f"Investigate forged-token response: {row.get('method')} {row.get('path')}",
                     "access-control", "unsafe-auth-decoder", "HIGH", "LOW", row.get("path", ""),
                     [{"layer": "dynamic", "detail": f"baseline HTTP {row.get('baseline')}; forged-token HTTP "
                       f"{row.get('forged')} via {row.get('via')}; verify legitimate identity and protected behavior"}])
        finding.update({"method": row.get("method"), "rule_id": "forged-token-response",
                        "verification_state": "unconfirmed"})
        out.append(finding)

    # ---- 1e. Insecure DEFAULT signing secret — forgeable JWT (REF-PENTEST #8) ----
    _auth = facts.get("auth", {}) or {}
    _jwt_used = bool((_auth.get("signal_counts") or {}).get("jwt")) or bool(_auth.get("jwt_sign_verify_present"))
    for sd in (_auth.get("insecure_secret_defaults", []) or []):
        if sd.get("guarded_by_startup_assertion"):
            # field report #9: the app asserts this env var at startup and will not boot without it,
            # so the literal cannot be reached in any environment that runs. Still reported — the
            # literal should be deleted so the guarantee is local rather than one import away, and an
            # assertion on a path that never executes would leave the fallback live.
            sev, conf = "LOW", "MEDIUM"
        elif sd.get("dev_ish") and _jwt_used:
            sev, conf = "CRITICAL", "MEDIUM"        # dev placeholder + the repo signs JWTs → forgeable
        elif sd.get("dev_ish"):
            sev, conf = "HIGH", "MEDIUM"
        else:
            sev, conf = "MEDIUM", "LOW"             # a non-dev-ish fallback on a secret var — still verify
        out.append(_f(f"Hard-coded fallback signing secret in {sd.get('file')}", "authn",
                      "insecure-secret-default", sev, conf, sd.get("file", ""),
                      [{"layer": "recon", "detail": f"a *SECRET/*KEY var falls back to the literal "
                        f"{sd.get('literal')!r} — if that fallback is reached at runtime, anyone who reads the "
                        f"source can forge tokens."
                        + (" The repo signs/verifies JWTs." if _jwt_used else "")
                        + (f" A startup assertion enforces {sd.get('env_var')}, so this fallback is "
                           "UNREACHABLE in any environment that boots — demoted, not dropped: verify "
                           "the assertion runs on the path that reads this value, and delete the literal."
                           if sd.get("guarded_by_startup_assertion") else "")
                        + " Confirm reachability with the forged-token / hs256 probe (it seeds this literal)."}]))

    # ---- 1b2. Explicitly-public serverless endpoints (Function URL AuthType: NONE) ----
    for e in (facts.get("routes", {}).get("endpoints", []) or []):
        if str(e.get("sam_auth_type", "")).upper() == "NONE":
            out.append(_f(f"Unauthenticated serverless endpoint: {e.get('method')} {e.get('path')}",
                          "authn", "missing-auth", "MEDIUM", "LOW", e.get("code_path", "") or "(function URL)",
                          [{"layer": "recon", "detail": "an AWS Lambda Function URL is configured with "
                            "`AuthType: NONE` — a fully PUBLIC HTTPS endpoint with no IAM/JWT gate. Confirm the "
                            "handler does its own authn/authz and returns no sensitive/authenticated data "
                            "unauthenticated (a public dashboard serving account/P&L/PII data is the risk). If it "
                            "must be public, scope it to read-only non-sensitive output and rate-limit it."}]))

    # ---- 1c. Broken-auth backdoors (total auth bypass — CRITICAL) ----
    for ba in (_auth.get("broken_auth", []) or []):
        out.append(_f(f"{ba.get('kind')}: {ba.get('file')}", "authn",
                      ba.get("attack_class", "auth-backdoor"),
                      ba.get("severity", "HIGH"), ba.get("confidence", "MEDIUM"), ba.get("file", ""),
                      [{"layer": "recon", "detail": ba.get("detail", "")}]))

    # ---- 2. Static scanner findings (de-duplicated `unified`) ----
    # Consume the FULL ranked set (`all`), not the briefing's short `top` slice — else a
    # HIGH/CRITICAL CVE/secret ranked #16+ never reaches the ledger/REPORT/calibration. Falls
    # back to `top` for older callers/tests that only pass that key.
    cat_to_class = {"sca": "cve", "secret": "secret", "iac": "iac", "sast": "sast"}
    # Supabase key tiers (from client_exposure): a "JWT"/secret scanner hit that is actually the
    # anon/publishable key is intended-public (RLS-protected) → downgrade to INFO so it stops ranking
    # above real findings; a service_role key stays a real leak (surfaced separately below).
    _cx0 = facts.get("client_exposure", {}) or {}
    _sb_anon = {a.replace("\\", "/") for a in _cx0.get("intended_public_supabase", [])}
    _sb_svc = {a.replace("\\", "/") for a in _cx0.get("supabase_service_role_in_client", [])}
    for t in ((unified or {}).get("all") or (unified or {}).get("top", [])):
        cat = t.get("category", "")
        cls = cat_to_class.get(cat, "sast")
        if cat == "sca" and t.get("deprecated"):
            cls = "deprecated-dependency"
        sev = t.get("severity", "MEDIUM")
        # Confidence follows severity for secrets/CVEs: a generic-api-key tiered down to MEDIUM
        # (low-precision rule, bug-072) should NOT be stamped HIGH-confidence — keep P(real) honest.
        conf = "HIGH" if (cat in ("secret", "sca") and sev in ("HIGH", "CRITICAL")) else "MEDIUM"
        native_confidence = None
        if "bandit" in (t.get("tools") or []):
            # `native_confidence` is the producer's OWN value, preserved verbatim by
            # normalize_findings; `confidence` may now be a websec-derived one, which must never be
            # mistaken for the scanner having reported it.
            value = t.get("native_confidence", t.get("confidence"))
            native_confidence = value if isinstance(value, str) and value in CONF_RANK else "UNKNOWN"
            # The ledger's categorical policy currently has no UNKNOWN bucket.
            # Route conservatively and retain the actual unknown producer label.
            conf = native_confidence if native_confidence != "UNKNOWN" else "LOW"
        elif t.get("confidence_basis") and isinstance(t.get("confidence"), str) and t["confidence"] in CONF_RANK:
            conf = t["confidence"]
        _tfile = (t.get("file", "") or "").replace("\\", "/")
        _title = t.get("title", cat)
        # any scanner JWT hit (gitleaks/trivy → `secret`, semgrep → `sast`) on an anon-key file is the
        # intended-public Supabase key — downgrade regardless of the tool's category.
        if (not t.get("sarif") and cat in ("secret", "sast") and ("jwt" in _title.lower() or "web token" in _title.lower())
                and any(_tfile == a or _tfile.endswith("/" + a.lstrip("/")) for a in _sb_anon)
                and not any(_tfile == a or _tfile.endswith("/" + a.lstrip("/")) for a in _sb_svc)):
            out.append(_f(_title, f"static-{cat}", "client-exposure", "INFO", "LOW", t.get("file", ""),
                          [{"layer": "static", "detail": f"{'+'.join(t.get('tools', []))}: {_title}"},
                           {"layer": "recon", "detail": "decoded → a Supabase ANON/publishable key (role:anon) "
                            "— DESIGNED to ship to the browser and protected by Row-Level Security, not a secret "
                            "leak. (A service_role key would be CRITICAL; none detected in this file.)"}]))
            continue
        scanner_finding = _f(_title, f"static-{cat}", cls, sev, conf, t.get("file", ""),
                             [{"layer": "static", "detail": f"{'+'.join(t.get('tools', []))}: {t.get('title','')}"}])
        if isinstance(t.get("file"), str):
            scanner_finding["file"] = t["file"]
        if type(t.get("line")) is int and t["line"] > 0:
            scanner_finding["line"] = t["line"]
        if native_confidence is not None:
            scanner_finding["native_confidence"] = native_confidence
            if isinstance(t.get("cwe"), str) and re.fullmatch(r"CWE-[1-9][0-9]{0,5}", t["cwe"]):
                scanner_finding["native_cwe"] = t["cwe"]
                if cls == "sast":
                    scanner_finding["standards"]["cwe"] = [t["cwe"]]
                else:
                    scanner_finding["standards"]["cwe"] = list(dict.fromkeys(
                        scanner_finding["standards"]["cwe"] + [t["cwe"]]))
        # bug-218: carry WHICH gitleaks surface produced the hit (git history vs working tree)
        # through to the ledger. "is this already committed, or only in my tree right now?" changes
        # the remediation, and it is the whole point of running both passes.
        if isinstance(t.get("scan_mode"), str):
            scanner_finding["scan_mode"] = t["scan_mode"]
        if isinstance(t.get("sarif"), dict):
            scanner_finding["sarif"] = t["sarif"]
            scanner_finding["sarif_occurrences"] = t.get("sarif_occurrences", [t["sarif"]])
            scanner_finding["tools"] = t.get("tools", [])
            scanner_finding["limitations"] = ["Imported producer evidence; source freshness and vulnerability truth are unverified.",
                                                "Native suppressions are metadata, not local acknowledgements."]
            for key in ("column", "end_line", "end_column"):
                if key in t:
                    scanner_finding[key] = t[key]
            tags = t["sarif"].get("rule_properties", {}).get("tags", [])
            cwes = ["CWE-" + str(int(match[1])) for tag in tags if isinstance(tag, str)
                    for match in re.finditer(r"\bCWE-(0*[1-9][0-9]{0,5})\b", tag, re.I)] if isinstance(tags, list) else []
            if cwes and cls == "sast":
                scanner_finding["standards"]["cwe"] = sorted(set(cwes))
            else:
                scanner_finding["standards"]["cwe"] = sorted(set(scanner_finding["standards"]["cwe"] + cwes))
        for key in ("rule_id", "rule", "check_id", "package", "pkg", "cve", "vulnerability_id", "resource",
                    "installed", "fixed", "ecosystem", "advisory_aliases",
                    # dependency_fix: the version to move to, where to change it, and a binary flag.
                    "fix_target", "fix_major_bump", "fix_all_target", "dependency_path", "introduced_by", "artifact",
                    "title_previous", "deprecated",
                    "resource_id", "service", "symbol", "sink", "semantic_id", "epss", "epss_pct", "kev", "reachability", "intel", "intel_status",
                    # field report #3: WHERE the secret lives. `in_tree=False` means the file is gone
                    # from the working tree but the blob is still fetchable — the reader could only
                    # discover that by running `git log`. `commit`/`commit_date` come from gitleaks'
                    # own record, so this costs no extra subprocess.
                    "in_tree", "history_only", "commit", "commit_short", "commit_date", "commit_author",
                    # field report #6: a stable per-INSTANCE id + why this confidence was assigned.
                    "instance_id", "confidence_basis"):
            if key in t:
                scanner_finding[key] = t[key]
        # A specific dependency fix (target version, parent to upgrade) replaces the generic sentence.
        if cls in ("cve", "deprecated-dependency") and isinstance(t.get("remediation"), str) and t["remediation"]:
            scanner_finding["remediation"] = t["remediation"]
        if not scanner_finding.get("rule_id") and t.get("key"):
            scanner_finding["rule_id"] = t["key"]
        # Brakeman publishes a semantic warning fingerprint; our adapters' fallback pipe-delimited
        # fingerprints include line numbers and are deliberately not reused as durable identity.
        native = t.get("fingerprint")
        if (not scanner_finding.get("semantic_id") and "brakeman" in (t.get("tools") or [])
                and isinstance(native, str) and native and "|" not in native):
            scanner_finding["semantic_id"] = "brakeman:" + native
        out.append(scanner_finding)

    # Optional profile configuration findings carry explicit rule/site identity and scope limits.
    for row in facts.get("stack", {}).get("profiles", {}).get("findings", []):
        profile_finding = _f(row.get("title", "Profile configuration candidate"), "profile-configuration",
                             row.get("attack_class", "transport-security"), row.get("severity", "MEDIUM"),
                             row.get("confidence", "MEDIUM"), f"{row.get('file', '?')}:{row.get('line', 0)}",
                             [{"layer": "recon", "detail": row.get("evidence", ""),
                               "limitations": row.get("limitations", [])}])
        profile_finding.update({key: row[key] for key in ("rule_id", "semantic_id", "file", "service_id", "profile_id",
                                                         "remediation", "limitations") if key in row})
        if type(row.get("line")) is int and row["line"] > 0:
            profile_finding["line"] = row["line"]
        # The profile supplies CWE evidence only; do not invent ASVS or mobile-standard mappings.
        profile_finding["standards"] = {"cwe": [row["cwe"]] if row.get("cwe") else []}
        out.append(profile_finding)

    # ---- 3. Attack-surface sinks (recon hypotheses) ----
    # On a purely-NoSQL datastore, classic SQL-injection alerts are almost always FPs —
    # down-rank them (the inflation the field test flagged) rather than ranking them MEDIUM.
    _ds = {d.lower() for d in (facts.get("stack", {}).get("datastores") or [])}
    _nosql = {"dynamodb", "dynamo", "mongodb", "mongo", "firestore", "cosmos", "cosmosdb", "couchdb",
              "cassandra", "cloudflare-kv", "kv", "durable-objects", "r2-object-store", "redis"}
    # Include the ORM-ish labels stack.py actually emits (prisma(sql)/sql-orm) — and treat any label
    # CONTAINING "sql" (but not "nosql") as SQL — so a SQL-ORM app + Mongo isn't misread as nosql-only
    # and its SQLi findings wrongly down-ranked.
    _sql = {"postgres", "postgresql", "mysql", "mariadb", "sqlite", "mssql", "sqlserver", "aurora",
            "oracle", "cockroach", "prisma(sql)", "sql-orm"}
    has_sql = bool(_ds & _sql) or any("sql" in d and "nosql" not in d for d in _ds)
    is_nosql_only = bool(_ds & _nosql) and not has_sql
    occurrences = facts.get("surface", {}).get("sink_occurrences", []) or []
    occurrence_classes = {row.get("sink_class") or row.get("attack_class") for row in occurrences}
    for row in occurrences:
        sink_class = row.get("sink_class") or row.get("attack_class", "sast")
        attack = _SINK_ATTACK.get(row.get("attack_class", sink_class), row.get("attack_class", sink_class))
        # #243: a request parameter concatenated straight into SQL text is a HIGH lead, not a pattern hit.
        bound = bool(row.get("request_bound")) and sink_class in ("sql-injection", "ssrf")
        occ_sev = "HIGH" if bound else "MEDIUM"
        occ_ev = [{"layer": "recon", "detail": f"{row.get('source', 'untrusted input')} reaches {row.get('sink', sink_class)}",
                   "control_scope": row.get("control_scope")}]
        if attack in ("sqli", "sql-injection") and is_nosql_only:
            occ_sev = "LOW"
            occ_ev.append({"layer": "recon", "detail": f"datastore is {', '.join(sorted(_ds)) or 'NoSQL'} — "
                           "classic SQLi is unlikely here; check for NoSQL injection instead (usually a false positive)"})
        finding = _f(f"{sink_class} sink", "attack-surface", attack, occ_sev,
                     "MEDIUM" if bound else "LOW",
                     f"{row.get('file', '?')}:{row.get('line', 0)}", occ_ev)
        finding.update({key: row[key] for key in ("file", "semantic_id", "sink", "symbol", "service_id", "profile_id",
                                                  "request_bound") if key in row})
        if type(row.get("line")) is int and row["line"] > 0:
            finding["line"] = row["line"]
        finding["rule_id"] = sink_class
        out.append(finding)
    for cls, info in (facts.get("surface", {}).get("sinks", {}) or {}).items():
        if cls in occurrence_classes or _SINK_ATTACK.get(cls, cls) in occurrence_classes:
            continue
        sev = "MEDIUM"
        if cls == "error-disclosure":
            # output-side sink — NOT user-input-gated (documented exception); don't mislabel it
            attack = "error-disclosure"
            ev = [{"layer": "recon", "detail": f"response-side disclosure in {info.get('count')} file(s): a handler "
                   "returns err.stack/err.message, or a NODE_ENV!=='production' branch spreads the stack (#7). "
                   "Confirm with the error-disclosure probe (force a 500, grep the body for stack frames)."}]
        elif cls.startswith("ssrf"):
            attack = "ssrf"
            ev = [{"layer": "recon", "detail": f"outbound HTTP with a non-literal (variable) URL in "
                   f"{info.get('count')} file(s) — SSRF if that URL is user-influenced (trace the source; the "
                   "same-line user marker isn't required here, so verify reachability from a req.query reader)"}]
            if cls == "ssrf-outbound-http":
                sev = "LOW"               # var-arg only — weaker than the user-gated `ssrf` class
        elif cls == "log-injection":
            attack = "log-injection"
            sev = "LOW"                   # log forging, not RCE — honest low severity
            ev = [{"layer": "recon", "detail": f"user input reaches a logging sink in {info.get('count')} "
                   "file(s) with no CR/LF neutralization (CWE-117 log forging) — an attacker can split log "
                   "lines / inject fake entries. Strip \\r\\n before logging, or log the value as a discrete "
                   "structured field."}]
        else:
            _acls = _SINK_ATTACK.get(cls, cls)
            attack = _acls if _acls in STANDARDS else "sast"
            ev = [{"layer": "recon", "detail": f"user-input-gated {cls} in {info.get('count')} file(s)"}]
        if cls in ("sqli", "sql-injection") and is_nosql_only:
            sev = "LOW"
            ev.append({"layer": "recon", "detail": f"datastore is {', '.join(sorted(_ds)) or 'NoSQL'} — "
                       "classic SQLi is unlikely here; check for NoSQL injection instead (usually a false positive)"})
        out.append(_f(f"{cls} sink ({info.get('count')} site(s))", "attack-surface",
                      attack, sev, "LOW", (info.get("files") or ["?"])[0], ev))

    # ---- 3b. SSRF-via-redirect — outbound client follows redirects with no per-hop guard (#1) ----
    for rel in (facts.get("surface", {}).get("ssrf_redirect_unguarded", []) or []):
        out.append(_f(f"SSRF-via-redirect (no per-hop guard): {rel}", "attack-surface", "ssrf",
                      "MEDIUM", "LOW", rel,
                      [{"layer": "recon", "detail": "an outbound HTTP client here follows redirects (axios/requests do "
                        "by default) with no beforeRedirect / maxRedirects:0 / per-hop host check — only hop 0 is "
                        "validated, so a 302 to 169.254.169.254 / RFC-1918 is followed (#1). Allow-list the host on "
                        "EVERY hop; run the ssrf-probes redirect matrix to confirm."}]))

    # ---- 3c. Reverse-proxy prefix-escape (confined-deputy via `..` in a catch-all path) ----
    for rel in (facts.get("surface", {}).get("proxy_prefix_escape", []) or []):
        out.append(_f(f"Reverse-proxy prefix-escape: {rel}", "attack-surface", "proxy-escape",
                      "HIGH", "MEDIUM", rel,
                      [{"layer": "recon", "detail": "user-controlled catch-all path segments are joined into a "
                        "fixed-prefix upstream URL with no `..`/encoded-slash rejection — WHATWG URL normalizes "
                        "`/prefix/../../admin` PAST the prefix, and the proxy forwards a server-minted token, so the "
                        "caller reaches any upstream route with valid creds (confused deputy). Reject `.`/`..`/`%2e` "
                        "segments or assert the normalized pathname still starts with the prefix."}]))

    # ---- 3d. Host-header → redirect (open redirect / cache poisoning) ----
    for rel in (facts.get("surface", {}).get("host_header_redirect", []) or []):
        out.append(_f(f"Host-header open-redirect: {rel}", "attack-surface", "open-redirect",
                      "MEDIUM", "LOW", rel,
                      [{"layer": "recon", "detail": "a redirect Location/origin is built from the attacker-controllable "
                        "Host / X-Forwarded-Host header with no host allow-list — an on-path or cache-poisoning attacker "
                        "can send the user to an arbitrary host (CWE-601). Pin the redirect base to a server-configured "
                        "origin allow-list, never request headers."}]))

    # ---- 3e. SSRF-hardening: outbound client follows redirects with no allow-list ----
    for rel in (facts.get("surface", {}).get("follows_redirect_no_allowlist", []) or []):
        out.append(_f(f"Follows redirects with no allow-list: {rel}", "attack-surface", "ssrf",
                      "MEDIUM", "LOW", rel,
                      [{"layer": "recon", "detail": "an outbound HTTP client deliberately follows redirects "
                        "(follow_redirects/allow_redirects=True, maxRedirects>0) with no host allow-list or private-range "
                        "deny — a 30x to 169.254.169.254 / an RFC1918 host is fetched server-side regardless of whether "
                        "the initial URL is user-tainted (CWE-918). Re-validate every hop against an allow-list; deny "
                        "loopback/link-local/private ranges."}]))

    # ---- 4. Client-side secret exposure (HIGH — ships to browser) ----
    # Name-based + value-shape (rename-proof) + CDK build-injection (#3) all land here.
    _cx = facts.get("client_exposure", {})
    for leak in (_cx.get("public_secret_leaks", []) + _cx.get("server_secret_in_client_component", [])
                 + _cx.get("public_secret_value_leaks", []) + _cx.get("public_var_from_cfn_output", [])):
        out.append(_f(f"Secret exposed to client: {leak}", "client-exposure", "client-exposure",
                      "HIGH", "HIGH", leak, [{"layer": "recon", "detail": "a secret (by name, value-shape, or CDK "
                       "build-injection) reaches the browser bundle"}]))
    # A credential-shaped literal in a COMMITTED (tracked, non-example) dotenv file. Nothing caught
    # this before: no bundled scanner has an AppSync rule, and every extractor was extension-gated
    # so `.env` was never read at all. A gitignored `.env` is local-only and excluded upstream.
    for leak in _cx.get("committed_env_secrets", []):
        out.append(_f(f"Credential in a committed .env file: {leak}", "client-exposure",
                      "client-exposure", "HIGH", "HIGH", leak,
                      [{"layer": "recon", "detail": "a credential-shaped value in a dotenv file that git "
                        "TRACKS (not gitignored, not a *.example template) — it is in the repository for "
                        "anyone with clone access. Rotate it, remove the file from the index, and gitignore it; "
                        "removing it from HEAD alone leaves the blob fetchable from history."}]))
    # field report #5: a secret SHAPE matched inside a `*.example`/`*.sample`/doc file, or a value
    # that announces itself as a placeholder (`da2-xxxxxxxxxxxxxxxxxxxxxxxxxx`). Its own tier at INFO:
    # flagging a documented placeholder as a HIGH AppSync key is a precision bug, because that file
    # exists to contain placeholders. Still REPORTED, never dropped — a real key does occasionally get
    # pasted into `.env.example`, and that is precisely the mistake worth surfacing.
    for ex in _cx.get("placeholder_secret_examples", []):
        out.append(_f(f"Placeholder secret in an example/doc file: {ex}", "client-exposure",
                      "client-exposure", "INFO", "LOW", ex,
                      [{"layer": "recon", "detail": "a credential-shaped value in a file whose purpose is to "
                        "hold placeholders, or a value that is self-evidently a fill-me-in placeholder. Not "
                        "counted as a browser leak. Confirm it really is fake — if a real key was pasted here, "
                        "it is committed and must be rotated."}]))
    # intended-public analytics ingest tokens (PostHog/Usertour/…) — INFO, designed to ship; surfaced
    # for completeness so they're acknowledged-and-cleared, not silently treated as a HIGH leak.
    for tok in _cx.get("intended_public_analytics", []):
        out.append(_f(f"Intended-public analytics token: {tok}", "client-exposure", "client-exposure",
                      "INFO", "LOW", tok, [{"layer": "recon", "detail": "a write-only analytics/telemetry "
                       "ingest token that is DESIGNED to ship to the browser (PostHog/Usertour/Segment/…) — "
                       "not a secret leak; confirm it's a publishable key, not a server API key reusing the name"}]))
    # Supabase key tiers: a service_role key literal BYPASSES RLS → CRITICAL leak; the anon/publishable
    # key is intended-public → INFO (surfaced so a scanner "JWT" hit on it is acknowledged-and-cleared).
    for f in _cx.get("supabase_service_role_in_client", []):
        out.append(_f(f"Supabase service_role key in client-reachable code: {f}", "client-exposure",
                      "client-exposure", "CRITICAL", "HIGH", f,
                      [{"layer": "recon", "detail": "a Supabase SERVICE_ROLE key (role:service_role) — it "
                        "BYPASSES Row-Level Security (full DB read/write) and must NEVER ship to a client or be "
                        "committed. Rotate it now in the Supabase dashboard and load it from a server-only secret."}]))
    for f in _cx.get("intended_public_supabase", []):
        out.append(_f(f"Supabase anon/publishable key (intended-public): {f}", "client-exposure",
                      "client-exposure", "INFO", "LOW", f,
                      [{"layer": "recon", "detail": "a Supabase ANON/publishable key (role:anon) — designed to "
                        "ship to the browser and protected by Row-Level Security. Not a leak; listed so a scanner "
                        "'JWT' hit on it is acknowledged-and-cleared. Confirm RLS is actually enabled on every table."}]))

    # ---- 4b. No Row-Level Security at all (the Lovable / CVE-2025-48757 class) ----
    # Committed Postgres/Supabase DDL declares owner/tenant-scoped tables, yet the ENTIRE .sql corpus ships
    # ZERO RLS artifacts (no CREATE POLICY, no ENABLE ROW LEVEL SECURITY anywhere). This is the archetypal
    # AI-generated-schema bug: data is per-tenant but nothing isolates it. FP guard is deliberately heavy —
    # fires ONLY when there's committed DDL to contradict, and ships MEDIUM/LOW because RLS is very often
    # defined in the Supabase dashboard rather than committed SQL. Escalates to HIGH only when an anon key
    # makes the tables directly browser-reachable via PostgREST (RLS is then the ONLY tenant boundary).
    _sc = facts.get("schemas", {})
    _frameworks = {fw.lower() for fw in (facts.get("stack", {}).get("frameworks") or [])}
    _pg_stack = bool(_ds & {"postgres", "postgresql", "supabase"}) or "supabase" in _frameworks
    if (_sc.get("sql_ddl_present") and _sc.get("owner_scoped_tables")
            and int(_sc.get("rls_policy_count", 0)) == 0 and int(_sc.get("rls_enabled_count", 0)) == 0
            and _pg_stack and not facts.get("files_truncated")):
        _tbls = _sc["owner_scoped_tables"]
        _first = _tbls[0]
        _anon = bool(_cx.get("intended_public_supabase"))
        _sev, _conf = ("HIGH", "MEDIUM") if _anon else ("MEDIUM", "LOW")
        _names = ", ".join(t["name"] for t in _tbls[:6]) + ("…" if len(_tbls) > 6 else "")
        _detail = (f"{len(_tbls)} owner/tenant-scoped table(s) ({_names}) are declared in committed SQL, but the "
                   "entire .sql corpus contains ZERO Row-Level-Security artifacts (no CREATE POLICY, no ENABLE ROW "
                   "LEVEL SECURITY) — the CVE-2025-48757 'Lovable' class where per-tenant data has no isolation. "
                   "CAVEAT: RLS policies are often defined in the Supabase dashboard, not committed SQL — confirm "
                   "in the dashboard before treating this as a live leak (hence MEDIUM/LOW).")
        if _anon:
            _detail += (" A Supabase ANON key is present in client-reachable code, so any visitor can query these "
                        "tables directly via PostgREST — RLS is the only barrier, so this escalates to HIGH.")
        out.append(_f(f"Owner-scoped tables with no Row-Level Security: {_first['name']}",
                      "access-control", "missing-rls", _sev, _conf, _first["file"],
                      [{"layer": "recon", "detail": _detail}]))

    # ---- 5. IaC / CI-CD (AppSync API_KEY default → anonymous/missing-auth, retest-corrected from CSWSH) ----
    for fnd in (facts.get("iac_ci", {}).get("findings", []) or []):
        kind = fnd.get("kind", "")
        # a finding may name its own attack_class (e.g. suppressed-secret-leak → secret); else
        # appsync default-API_KEY is anonymous auth, everything else is generic IaC misconfig.
        cls = fnd.get("attack_class") or ("missing-auth" if kind.startswith("appsync-apikey") else "iac")
        out.append(_f(f"{kind}: {fnd.get('detail','')[:80]}", "iac-ci", cls,
                      fnd.get("severity", "MEDIUM"), "MEDIUM", fnd.get("file", ""),
                      [{"layer": "recon", "detail": fnd.get("detail", "")}]))

    # ---- 6. GraphQL (AppSync introspection #2 + subscription BOLA #5 carry their own attack_class) ----
    g = facts.get("graphql", {})
    if g.get("present"):
        for fnd in g.get("findings", []):
            out.append(_f(f"GraphQL: {fnd.get('issue')}", "graphql", fnd.get("attack_class", "graphql"),
                          fnd.get("severity", "MEDIUM"), "MEDIUM", (g.get("endpoints") or ["/graphql"])[0],
                          [{"layer": "recon", "detail": fnd.get("detail", "")}]))

    # ---- 7. Password-policy drift across sibling routes (REF-PENTEST #6) ----
    pp = facts.get("password_policy", {}) or {}
    for dr in pp.get("drift", []):
        out.append(_f(f"Inconsistent password policy: {dr.get('file')}", "authn", "password-policy",
                      "MEDIUM", "MEDIUM", dr.get("file", ""),
                      [{"layer": "recon", "detail": f"enforces {dr.get('enforces')} while the strongest sibling "
                        f"enforces {dr.get('strongest_enforces')} — the weaker validator is a regression (#6); "
                        "align all routes to one shared policy."}]))
    if pp.get("weak_policy"):
        out.append(_f("Weak password policy (uniform across routes)", "authn", "password-policy", "LOW", "LOW",
                      (pp.get("password_blocks") or [{}])[0].get("file", ""),
                      [{"layer": "recon", "detail": f"strongest policy found enforces only {pp.get('weak_policy')} "
                        "character class(es) — strengthen the requirements."}]))
    if (pp.get("password_reuse") or {}).get("gap"):
        out.append(_f("No password-reuse / history control", "authn", "password-policy", "MEDIUM", "MEDIUM",
                      "set-password paths",
                      [{"layer": "recon", "detail": "a set-password path hashes a new password with NO comparison to "
                        "the current/previous hashes, and no passwordHistory field — a user can re-set the same or a "
                        "prior password (REF-PENTEST #6, the REUSE control, separate from complexity). Add a history "
                        "check on EVERY set-password path (self-service, admin, profile, SSO-JIT) via one shared helper."}]))

    # ---- 8. Client-integrity / tamperable display — man-in-the-browser (the agent-wallet class) ----
    _ci = facts.get("client_integrity", {}) or {}
    for fnd in _ci.get("findings", []):
        out.append(_f(fnd.get("issue", "tamperable client display"), "client-integrity",
                      fnd.get("attack_class", "tamperable-display"),
                      fnd.get("severity", "LOW"), fnd.get("confidence", "LOW"),
                      fnd.get("file") or (_ci.get("sensitive_display") or ["client"])[0],
                      [{"layer": "recon", "detail": fnd.get("detail", "")}]))

    # ---- 8a2. WebExtension client-trust — client-side entitlement gate, over-broad host permissions,
    # world:MAIN content scripts, unvalidated external message handlers. ----
    for fnd in (facts.get("webext", {}) or {}).get("findings", []):
        out.append(_f(f"{fnd.get('kind')}: {fnd.get('file')}", "client-trust",
                      fnd.get("attack_class", "client-side-entitlement"),
                      fnd.get("severity", "LOW"), fnd.get("confidence", "LOW"),
                      fnd.get("file", ""),
                      [{"layer": "recon", "detail": fnd.get("detail", "")}]))

    # ---- 8b. Transport / browser-hardening header baseline (CSP #3, HSTS #4) ----
    for fnd in (facts.get("transport_security", {}) or {}).get("findings", []):
        # header-baseline findings have no file (they're about response headers); CORS/SRI/next-config
        # findings carry a real file — use it so the location is actionable.
        loc = fnd.get("file") or "(response headers)"
        title = f"{fnd.get('kind')}: {fnd.get('file')}" if fnd.get("file") else \
            f"{fnd.get('kind')}: browser/transport hardening header"
        out.append(_f(title, "transport", fnd.get("attack_class", "missing-csp"),
                      fnd.get("severity", "LOW"), fnd.get("confidence", "LOW"), loc,
                      [{"layer": "recon", "detail": fnd.get("detail", "")}]))

    # ---- 9. Inbound webhooks with no signature verification (forgery / replay) ----
    # Recon found webhook handlers with no HMAC/signature check. This was surfaced in the briefing
    # but — alone among the recon signals — never entered the ranked, calibrated ledger. Wire it in
    # for parity (MEDIUM: heuristic — the check may live in middleware, so verify).
    for wh in (facts.get("integrations", {}) or {}).get("webhooks_without_sig_verification", []):
        out.append(_f(f"Webhook without signature verification: {wh}", "integrations",
                      "webhook-forgery", "MEDIUM", "MEDIUM", wh,
                      [{"layer": "recon", "detail": "no signature-verification code (HMAC / timingSafeEqual / "
                        "Stripe-Signature / svix / compare_digest) found in this webhook handler — a forged or "
                        "replayed request could be processed as authentic. Confirm it isn't handled in middleware, "
                        "then run the webhook-forgery probe."}]))

    # ---- 9b. Outbound-action endpoints (#5) + secret-handling hygiene (#6) ----
    for fnd in (facts.get("integrations", {}) or {}).get("findings", []):
        out.append(_f(f"{fnd.get('kind')}: {fnd.get('detail','')[:70]}", "integrations",
                      fnd.get("attack_class", "iac"), fnd.get("severity", "LOW"),
                      fnd.get("confidence", "LOW"), fnd.get("file", ""),
                      [{"layer": "recon", "detail": fnd.get("detail", "")}]))

    # ---- 10. Upload security — polyglot / MIME-spoof / serve-side stored XSS (REF-PENTEST #2b) ----
    for fnd in (facts.get("upload_security", {}) or {}).get("findings", []):
        kind = fnd.get("kind", "")
        cls = "content-sniffing" if kind == "serve-no-nosniff" else "unrestricted-upload"
        out.append(_f(f"{kind}: {fnd.get('file')}", "upload", cls,
                      fnd.get("severity", "MEDIUM"), "MEDIUM", fnd.get("file", ""),
                      [{"layer": "recon", "detail": fnd.get("detail", "")}]))

    # ---- 11. PII output-boundary — unmasked customer data + dead masking controls (#8) ----
    for fnd in (facts.get("pii_exposure", {}) or {}).get("findings", []):
        out.append(_f(f"{fnd.get('kind')}: {fnd.get('file')}", "pii", "pii-exposure",
                      fnd.get("severity", "MEDIUM"), "MEDIUM", fnd.get("file", ""),
                      [{"layer": "recon", "detail": fnd.get("detail", "")}]))

    # ---- 12. LLM / AI-agent surface — OWASP LLM Top 10 (prompt injection, insecure output,
    # excessive agency, unbounded generation, guardrail fail-open). New class for AI apps. ----
    for fnd in (facts.get("llm_security", {}) or {}).get("findings", []):
        out.append(_f(f"{fnd.get('kind')}: {fnd.get('file')}", "llm-security",
                      fnd.get("attack_class", "llm-prompt-injection"),
                      fnd.get("severity", "MEDIUM"), "LOW", fnd.get("file", ""),
                      [{"layer": "recon", "detail": fnd.get("detail", "")}]))

    # ---- 13. Crypto-usage — algorithm choice + verify-option correctness (weak password hash,
    # jwtVerify without an algorithms allowlist, predictable principal). ----
    for fnd in (facts.get("crypto_usage", {}) or {}).get("findings", []):
        line = fnd.get("line")
        crypto_finding = _f(f"{fnd.get('kind')}: {fnd.get('file')}", "crypto",
                            fnd.get("attack_class", "weak-password-hash"),
                            fnd.get("severity", "MEDIUM"), "MEDIUM",
                            f"{fnd.get('file', '')}:{line}" if line else fnd.get("file", ""),
                            [{"layer": "recon", "detail": fnd.get("detail", "")}])
        if line:  # #242: the comparison's own line, so a reviewer need not search the file
            crypto_finding.update(file=fnd.get("file", ""), line=line)
        out.append(crypto_finding)

    # ---- 14. Authz data-flow — does the guard trust the right thing? (unsigned-cookie authz,
    # claim-keyed authz, transaction-local RLS context). ----
    for fnd in (facts.get("authz_dataflow", {}) or {}).get("findings", []):
        out.append(_f(f"{fnd.get('kind')}: {fnd.get('file')}", "access-control",
                      fnd.get("attack_class", "cookie-authz"),
                      fnd.get("severity", "MEDIUM"), "LOW", fnd.get("file", ""),
                      [{"layer": "recon", "detail": fnd.get("detail", "")}]))

    # ---- 14b. Source-hygiene leads (#261-#268): shared client builders, stored-URL fetches, allowlist
    # bypasses, optional tenant filters, fail-open token filters, secret defaults, analytics URL leaks,
    # unaudited mutations. Each carries its own severity, confidence, file and line. ----
    _hyg_category = {"ssrf": "attack-surface", "bola": "access-control", "fail-open-auth": "authn",
                     "insecure-secret-default": "authn", "shared-client-state": "attack-surface",
                     "analytics-url-leak": "client-exposure", "missing-audit-log": "logging",
                     "forwarded-header-trust": "access-control", "authz-allowlist-wildcard": "access-control",
                     "tenant-header-trust": "access-control", "agent-shell-environment": "llm-security",
                     "canonicalization-mismatch": "attack-surface", "incomplete-deactivation": "authn",
                     "network-segmentation": "iac"}
    for fnd in ((facts.get("surface", {}) or {}).get("hygiene", {}) or {}).get("findings", []):
        line = fnd.get("line")
        hygiene_finding = _f(f"{fnd.get('kind')}: {fnd.get('file')}",
                             _hyg_category.get(fnd.get("attack_class"), "attack-surface"),
                             fnd.get("attack_class", "ssrf"), fnd.get("severity", "MEDIUM"),
                             fnd.get("confidence", "MEDIUM"),
                             f"{fnd.get('file', '')}:{line}" if line else fnd.get("file", ""),
                             [{"layer": "recon", "detail": fnd.get("detail", "")}])
        if line:
            hygiene_finding.update(file=fnd.get("file", ""), line=line)
        out.append(hygiene_finding)

    # ---- 15. Agent-config / MCP attack surface — the repo's OWN agent wiring (OWASP Agentic Top 10).
    # Read as untrusted data, never executed. Per-finding confidence (HIGH for the structural classes,
    # MEDIUM for hook-shape / unpinned-server). ----
    for fnd in (facts.get("agent_config", {}) or {}).get("findings", []):
        out.append(_f(f"{fnd.get('kind')}: {fnd.get('file')}", "agent-config",
                      fnd.get("attack_class", "agent-config-hidden-unicode"),
                      fnd.get("severity", "MEDIUM"), fnd.get("confidence", "MEDIUM"), fnd.get("file", ""),
                      [{"layer": "recon", "detail": fnd.get("detail", "")}]))

    # ---- 16. Offline supply-chain hygiene — dependencies extractor. ONLY the ledger-bound findings
    # (malicious-install-script + lockfile-drift); unpinned versions + dependency-confusion candidates
    # stay ADVISORY in facts['dependencies'] and are deliberately NOT routed here (FP-safety). ----
    for fnd in (facts.get("dependencies", {}) or {}).get("findings", []):
        out.append(_f(f"{fnd.get('kind')}: {fnd.get('file')}", "supply-chain",
                      fnd.get("attack_class", "lockfile-drift"),
                      fnd.get("severity", "LOW"), fnd.get("confidence", "LOW"), fnd.get("file", ""),
                      [{"layer": "recon", "detail": fnd.get("detail", "")}]))

    # ---- suppress + acknowledge + rank ----
    # (1) path/category suppressions DROP the finding (noise that isn't the product).
    kept, legacy_hits = [], []
    for f in out:
        hidden, legacy_only = _suppression_match(f, suppressions)
        if not hidden:
            kept.append(f)
        elif legacy_only:
            legacy_hits.append((f, legacy_only))
    suppressed_n = len(out) - len(kept)
    legacy_records, suppression_warnings = _legacy_suppression_report(legacy_hits)
    _print_suppression_warnings(suppression_warnings)
    # (2) fingerprint acknowledgements KEEP the finding but move it off the gating list — a
    # human-reviewed known result (e.g. a confirmed FP) stays visible + attributable with its
    # reason, and is excluded from `findings`/total/gating so every downstream consumer
    # (gate_count, by_severity, SARIF results, calibration) drops it with no change of theirs.
    from . import baseline as _baseline
    _baseline.annotate({"findings": kept})
    acknowledged, active = [], []
    ack_records = getattr(acknowledgements, "records", {})
    alias_candidates = {}
    for candidate in kept:
        for alias in candidate.get("fingerprint_aliases", []):
            alias_candidates.setdefault(alias, set()).add(candidate["fingerprint"])
    for finding in kept:
        keys = [finding["fingerprint"]] + finding.get("fingerprint_aliases", [])
        ack_key = next((key for key in keys if key in ack_records or key in acknowledgements), None)
        record = ack_records.get(ack_key) if ack_key else None
        if ack_key and ack_key != finding["fingerprint"] and len(alias_candidates.get(ack_key, set())) != 1:
            finding["reopened_reason"] = "ambiguous legacy acknowledgement; review each semantic finding"
            finding["acknowledgement"] = record or {"state": "ambiguous-legacy", "reason": acknowledgements.get(ack_key)}
            active.append(finding)
        elif record and record["state"] not in ("active", "legacy-no-expiry"):
            finding["acknowledgement"] = record
            finding["reopened_reason"] = f"acknowledgement {record['state']}; review required"
            active.append(finding)
        elif ack_key in acknowledgements:
            finding["status"] = "acknowledged"
            finding["ack_reason"] = acknowledgements[ack_key]
            finding["acknowledgement"] = record or {"state": "legacy-no-expiry", "reason": acknowledgements[ack_key]}
            acknowledged.append(finding)
        else:
            active.append(finding)
    kept = active
    kept.sort(key=lambda f: (-SEV_RANK.get(f["severity"], 0), -CONF_RANK.get(f["confidence"], 0)))
    acknowledged.sort(key=lambda f: (-SEV_RANK.get(f["severity"], 0), -CONF_RANK.get(f["confidence"], 0)))

    # ---- calibrate: attach a measured real-rate + CI to each finding (best-effort) ----
    cal_table = calibration.load()
    from . import fixprompt as _fixprompt
    by_sev, by_conf, by_basis, by_disp = {}, {}, {}, {}
    for f in kept:
        f["calibrated"] = ({"p": None, "ci": None, "n": 0, "basis": "unvalidated import",
                            "note": "Imported SARIF is not a reviewed truth label or calibration sample."}
                           if f.get("sarif") else calibration.apply(f.get("attack_class", ""), f["confidence"], cal_table))
        # The third axis, derived (never asserted per finding) from a published per-class policy:
        # severity says how bad if real, calibrated.p says whether it IS real, and this says whether
        # an agent can act alone. Advisory — no gate, no suppression, no baseline effect.
        f["triage"] = _fixprompt.disposition(f.get("attack_class", ""))
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
        by_conf[f["confidence"]] = by_conf.get(f["confidence"], 0) + 1
        by_basis[f["calibrated"]["basis"]] = by_basis.get(f["calibrated"]["basis"], 0) + 1
        by_disp[f["triage"]["disposition"]] = by_disp.get(f["triage"]["disposition"], 0) + 1
    policy_rows = getattr(suppressions, "sources", []) + getattr(acknowledgements, "sources", [])
    policy = []
    for row in policy_rows:
        bound = {key: row.get(key) for key in ("source", "read_complete", "content_digest")}
        if bound not in policy:
            policy.append(bound)
    if facts.get("coverage") is not None:
        facts["coverage"]["review_policy"] = policy
        if any(row.get("read_complete") is False for row in policy):
            from . import coverage
            coverage.add_gap(facts, "review_policy", "ignore policy was unreadable or out of scope")
    return {"schema_version": "2.0", "fingerprint_version": 2, "findings": kept, "total": len(kept), "suppressed": suppressed_n,
            "suppressed_legacy_substring": len(legacy_hits),
            "suppressed_legacy": legacy_records,
            "suppression_warnings": suppression_warnings,
            "acknowledged": acknowledged, "acknowledged_n": len(acknowledged),
            "acknowledgement_sources": getattr(acknowledgements, "sources", []),
            "suppression_sources": getattr(suppressions, "sources", []),
            "acknowledgement_history": getattr(acknowledgements, "history", []),
            "review_policy": policy,
            "verification_context": {"application_id": facts.get("application_id") or facts.get("target", ""),
                                     "build_id": facts.get("build_id") or (facts.get("coverage") or {}).get("analyzed_input_digest", ""),
                                     "source_digest": (facts.get("coverage") or {}).get("analyzed_input_digest", "")},
            "by_severity": by_sev, "by_confidence": by_conf, "by_disposition": by_disp,
            "calibration": {"loaded": bool(cal_table), "by_basis": by_basis,
                            "personalized": bool((cal_table or {}).get("meta", {}).get("personalized")),
                            "local_samples": (cal_table or {}).get("meta", {}).get("local_samples", 0),
                            "caveat": (cal_table or {}).get("meta", {}).get("caveat")},
            "dynamic_included": bool(dynamic)}
