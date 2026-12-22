"""GraphQL surface extractor.

GraphQL is its own attack surface (introspection schema-dump, alias/depth DoS,
GET-method mutations). Noir collapses a GraphQL server to one `POST /graphql`
endpoint, so we add the detail: is introspection on, is the playground exposed,
is there any depth/complexity limiting. Only emits when GraphQL is present.
"""

from __future__ import annotations

import re

from .base import Extractor, RepoContext
from .prefilter import prefiltered

SCHEMA_CODE = prefiltered(
    r"makeExecutableSchema|buildSchema|new ApolloServer|createYoga|type-graphql|"
    r"@Resolver|@ObjectType|gql`|type\s+Query\b|type\s+Mutation\b|strawberry\.|"
    r"graphene\.|ariadne|mercurius", re.I)
# Python kwargs (`GraphQLView.as_view(..., graphiql=True, introspection=False)`) as well as JS object
# keys (#181, hardened). The `=` (kwarg) forms need a word start: `disable_introspection=False` means
# introspection is ON and must not read as disabled (nor `=True` as enabled). App-specific class names are deliberately
# NOT markers: DVGA's IntrospectionMiddleware / DepthProtectionMiddleware / CostProtectionMiddleware
# all `return next(...)` when the server is not hardened (its seeded default), and the introspection
# one only blocks `__schema` — crediting them erased DVGA's reviewed corpus truth (introspection on,
# no depth limit).
INTROSPECTION_ON = prefiltered(r"introspection\s*:\s*(?:true|True)|(?<![\w$])introspection\s*=\s*(?:true|True)")
INTROSPECTION_OFF = prefiltered(r"introspection\s*:\s*(?:false|False)\b|(?<![\w$])introspection\s*=\s*(?:false|False)\b"
                               r"|NoSchemaIntrospection|NoIntrospection")
PLAYGROUND = prefiltered(r"playground\s*[:=]\s*(?:true|True)|graphiql\s*[:=]\s*(?:true|True)"
                        r"|LandingPageGraphQLPlayground|LandingPageLocalDefault")
# Field suggestions ("Did you mean …?") leak field names even with introspection disabled, so a
# schema can be rebuilt by brute force (#201, hardened). Only anchored, real controls count:
# graphql-armor blocks suggestions by default (its umbrella package or the dedicated plugin), and an
# explicit `…suggestions…=True|true` flag. `max_errors` and a bare option NAME are not evidence — a
# `disable_field_suggestions=False` would otherwise read as disabled.
FIELD_SUGGESTIONS_OFF = prefiltered(
    r"graphql-armor|blockFieldSuggestions?\b"
    r"|(?:disable|hide|block|no)_?field_?suggestions?\s*[:=]\s*(?:true|True)\b", re.I)
LIMITING = prefiltered(r"graphql-depth-limit|depthLimit|costAnalysis|graphql-cost-analysis|"
                      r"createComplexityLimitRule|query-complexity|graphql-armor")

# --- AppSync / managed GraphQL (REF-PENTEST #2 introspection-via-WAF-bypass, #5 sub-authz) ---
APPSYNC_MARK = prefiltered(r"appsync\.GraphqlApi|CfnGraphQLApi|Definition\.fromSchema|aws-appsync|aws_appsync", re.I)
AWS_AUTH_DIRECTIVE = prefiltered(r"@aws_(?:api_key|iam|oidc|cognito_user_pools|auth|subscribe)")
# A Subscription field that carries a tenant-scoping arg MUST be authz-bound in its resolver, or any
# authenticated user can subscribe to any tenant's stream (the cross-group BOLA from the report).
SUB_BLOCK = prefiltered(r"type\s+Subscription\b[^{]*\{([^}]*)\}", re.S)
TENANT_ARG = prefiltered(r"\b(\w+)\s*\(([^)]*\b(?:groupId|group_id|orgId|org_id|tenantId|tenant_id"
                        r"|workspaceId|accountId|conversationId|channelId)\b[^)]*)\)")
# Identity-binding signals in a VTL resolver — the field is tied to the CALLER, not a free arg.
VTL_AUTHZ = prefiltered(r"\$ctx(?:tx)?\.identity|\$context\.identity|identity\.(?:sub|username|claims|resolverContext)"
                       r"|util\.unauthorized|\bgroupIds?\b[\s\S]{0,80}?\bcontains\b|#if\s*\(\s*!?\s*\$ctx\.identity")
# Engine-level introspection disable on aws-cdk-lib appsync.GraphqlApi. The REF-PENTEST RETEST
# proved this IS available and un-bypassable (unlike a WAF string-match) — so a correctly-configured
# AppSync API must NOT be flagged. This corrects the 0.3.0 false positive that always cried wolf.
APPSYNC_INTROSPECTION_OFF = prefiltered(r"introspectionConfig\s*:\s*[\w.]*\bDISABLED\b")
APPSYNC_LIMITING = prefiltered(r"\bqueryDepthLimit\b|\bresolverCountLimit\b")


class GraphQLExtractor(Extractor):
    name = "graphql"
    category = "surface"
    reads_whole_tree = True

    def extract(self, ctx: RepoContext, facts: dict) -> dict:
        frameworks = set((facts.get("stack") or {}).get("frameworks", []))
        schema_files = [ctx.rel(p) for p in (ctx.glob("**/*.graphql", 60) + ctx.glob("**/*.gql", 60))]
        endpoints = [e for e in (facts.get("routes") or {}).get("endpoints", [])
                     if "graphql" in e.get("path", "").lower()]

        introspection, playground, limiting, code_hit = "unknown", False, False, False
        field_suggestions_disabled = False
        appsync, aws_directives = False, False
        appsync_introspection_off = appsync_limiting = False
        schema_texts = []          # (rel, text) for SDL files — parsed for Subscription authz
        for _p, rel, text in ctx.iter_code():
            if APPSYNC_MARK.search(text):
                appsync = True
            if APPSYNC_INTROSPECTION_OFF.search(text):
                appsync_introspection_off = True
            if APPSYNC_LIMITING.search(text):
                appsync_limiting = True
            if rel.endswith((".graphql", ".gql")):
                schema_texts.append((rel, text))
                if AWS_AUTH_DIRECTIVE.search(text):
                    aws_directives = True
            if SCHEMA_CODE.search(text):
                code_hit = True
                if INTROSPECTION_ON.search(text):
                    introspection = "enabled"
                elif INTROSPECTION_OFF.search(text) and introspection != "enabled":
                    introspection = "disabled"
                if PLAYGROUND.search(text):
                    playground = True
                if LIMITING.search(text):
                    limiting = True
            if FIELD_SUGGESTIONS_OFF.search(text):
                field_suggestions_disabled = True

        managed = appsync or aws_directives
        if not ({"graphql", "apollo-graphql"} & frameworks) and not schema_files and not endpoints \
                and not managed and not code_hit:
            return {"present": False}

        findings = []
        sub_authz = []
        if managed:
            # AppSync introspection CAN be disabled engine-level via
            # `introspectionConfig: IntrospectionConfig.DISABLED` (aws-cdk-lib) — un-bypassable, unlike
            # a WAF byte-match. Only flag when it is NOT disabled (retest correction to the 0.3.0 FP).
            if not appsync_introspection_off:
                findings.append({"severity": "MEDIUM", "issue": "AppSync GraphQL introspection not disabled engine-level",
                                 "attack_class": "graphql",
                                 "detail": "Set `introspectionConfig: appsync.IntrospectionConfig.DISABLED` so the engine "
                                           "rejects __schema/__type regardless of encoding. A WAF byte-match on `__schema` "
                                           "is NOT sufficient — bypassable via Unicode/JSON escapes and it only fronts one "
                                           "endpoint (REF-PENTEST #2). Fronting AppSync with API Gateway is ALSO not the "
                                           "fix: it proxies POST /graphql opaquely (it can't parse the query to block "
                                           "introspection without the same bypassable string-match) and does not cover the "
                                           "SEPARATE realtime WebSocket endpoint, so subscription-BOLA / CSWSH remain — fix "
                                           "at the engine/auth layer, treat any gateway/WAF as defense-in-depth only. Run "
                                           "the appsync-introspection probe to confirm."})
            if not (appsync_limiting or limiting):
                findings.append({"severity": "LOW", "issue": "AppSync has no query depth / resolver-count limit",
                                 "attack_class": "graphql",
                                 "detail": "add `queryDepthLimit` + `resolverCountLimit` (alias / deep-query DoS guard)."})
            sub_authz = self._subscription_authz(ctx, schema_texts, findings)
        else:
            if introspection in ("enabled", "unknown"):
                findings.append({"severity": "HIGH" if introspection == "enabled" else "MEDIUM",
                                 "attack_class": "graphql",
                                 "issue": f"introspection {'ENABLED' if introspection == 'enabled' else 'not explicitly disabled'}",
                                 "detail": "schema-dump exposure — disable in prod / add NoSchemaIntrospection"})
            if playground:
                findings.append({"severity": "MEDIUM", "issue": "GraphQL playground/landing page enabled",
                                 "attack_class": "graphql", "detail": "disable in production"})
            if not limiting:
                findings.append({"severity": "MEDIUM", "issue": "no query depth/complexity limiting detected",
                                 "attack_class": "graphql",
                                 "detail": "alias/deep-query DoS — add depth+cost limits (e.g. graphql-armor)"})
            # Only when introspection is DISABLED: that is the bypass the finding is about. With
            # introspection on the schema is already public and this would be noise on every app.
            if introspection == "disabled" and not field_suggestions_disabled:
                findings.append({"severity": "LOW", "issue": "field suggestions not disabled (introspection bypass)",
                                 "attack_class": "graphql",
                                 "detail": "with introspection off, 'Did you mean …?' errors still leak field names, "
                                           "so the schema can be brute-forced — block suggestions in production "
                                           "(e.g. graphql-armor's blockFieldSuggestions)"})

        return {"present": True,
                "appsync": managed,
                "endpoints": [f"{e['method']} {e['path']}" for e in endpoints]
                             or (["AppSync GraphQL API (HTTP + realtime WebSocket)"] if managed
                                 else ["(server detected; endpoint not routed by Noir)"]),
                "schema_files": schema_files[:20],
                "introspection": (("appsync-disabled" if appsync_introspection_off else "appsync-reachable")
                                  if managed else introspection),
                "playground_enabled": playground, "query_limiting_detected": limiting,
                "subscription_authz": sub_authz,
                "findings": findings,
                "maps_to_probe": ("appsync-introspection (attempts the Unicode-escape WAF bypass) + appsync-cswsh "
                                  "(WebSocket Origin) + appsync-subscription-bola" if managed
                                  else "graphql-cop (run externally against the /graphql endpoint)")}

    def _subscription_authz(self, ctx: RepoContext, schema_texts: list, findings: list) -> list:
        """For each Subscription field carrying a tenant-scoping arg, check a co-located VTL resolver
        binds that arg to the caller's identity. Missing/passthrough VTL → cross-group BOLA: any
        authenticated user subscribes to any tenant's stream (REF-PENTEST #5). Verified shape:
        the fixed (identity-bound) VTL PASSES; the pre-fix passthrough FIRES."""
        vtl_corpus = {ctx.rel(p): ctx.text(p) for p in ctx.glob("**/*.vtl", 300)}
        results = []
        for _rel, text in schema_texts:
            mblock = SUB_BLOCK.search(text)
            if not mblock:
                continue
            for fm in TENANT_ARG.finditer(mblock.group(1)):
                field, args = fm.group(1), fm.group(2).strip()
                cand = [t for r, t in vtl_corpus.items() if field.lower() in r.lower() or field in t]
                if not cand:
                    sev, verdict = "MEDIUM", "no-resolver-visible"
                    detail = (f"Subscription `{field}({args})` is tenant-scoped but no VTL resolver was found to "
                              f"inspect — VERIFY the server (e.g. a direct-Lambda resolver) binds the tenant arg to "
                              f"the caller's identity. If unbound, any user can subscribe to any tenant (#5).")
                elif any(VTL_AUTHZ.search(t) for t in cand):
                    sev, verdict = "OK", "authz-bound"
                    detail = ""
                else:
                    sev, verdict = "CRITICAL", "passthrough-no-authz"
                    detail = (f"Subscription `{field}({args})` accepts a tenant arg but its VTL resolver does NOT bind "
                              f"it to the caller's identity ($ctx.identity / groupIds.contains / util.unauthorized) — "
                              f"any authenticated user can subscribe to ANY tenant's stream (cross-group BOLA, "
                              f"REF-PENTEST #5).")
                results.append({"field": field, "verdict": verdict, "severity": sev})
                if sev != "OK":
                    findings.append({"severity": sev, "attack_class": "bola",
                                     "issue": f"broken subscription authorization: {field}", "detail": detail})
        return results
