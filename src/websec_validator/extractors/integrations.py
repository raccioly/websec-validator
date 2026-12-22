"""Integrations + webhooks extractor.

Inbound webhooks that don't verify a signature are a forgery/replay surface;
each outbound third-party SDK is a trust boundary + secret-handling surface.
Reads the route inventory to find webhook endpoints, then checks each handler
file for signature-verification code.
"""

from __future__ import annotations

import re
from collections import Counter
from pathlib import Path

from .base import Extractor, RepoContext
from .prefilter import prefiltered
from .syntax import direct_call, expression_end, in_literal, js_functions, split_arguments, without_comments

WEBHOOK_PATH = prefiltered(r"webhook|/hook|/callback|/inbound", re.I)
# A STRONG webhook path (explicit /webhook(s) or a provider webhook route) is unambiguous — flag it on
# no-sig even without deep body-read evidence. A WEAK path (/callback, /inbound, /hook alone) overlaps
# with OAuth callbacks and misc handlers, so it additionally REQUIRES receiver evidence before flagging.
WEBHOOK_STRONG = prefiltered(
    r"/webhooks?\b|/wh/|/hooks/|(?:stripe|github|gitlab|slack|shopify|twilio|sendgrid|paypal|square|"
    r"plaid|clerk|svix|mailgun|postmark|linear|calendly|lemonsqueezy|paddle)[-_/]?(?:hook|webhook|event)", re.I)
# Signals that a handler ACTUALLY verifies an inbound signature. The bare word `signature` used to
# be here and was over-broad: a comment like "no signature verification" — or any stray mention —
# SUPPRESSED the finding (a false negative, the worst failure for a security tool). Keep crypto
# primitives, known signature HEADER names (reading one implies verification intent), webhook
# libraries, and VERB-prefixed signature idioms (verify/check/validate/compute…Signature) — drop
# the standalone word. Erring toward MORE flagging is the safe direction; the human verifies.
SIG_VERIFY = prefiltered(
    r"createHmac|\bhmac\b|timingSafeEqual|X-Hub-Signature|X-Signature|Stripe-Signature|"
    r"\bsvix\b|constant_time_compare|compare_digest|verifyWebhook|webhookSecret|"
    r"(?:verif|check|validate|assert|compute|expected|valid)\w*[_-]?[Ss]ignature", re.I)

# A real inbound-webhook RECEIVER reads the raw body and/or dispatches on an event type or a provider
# signature header. Without this evidence a GET health-check, an OAuth authorization-code callback, or
# webhook-SUBSCRIPTION management CRUD sitting at a webhook-ish path (WEBHOOK_PATH includes /callback)
# is wrongly flagged unsigned — the dominant webhook-forgery FP across several real repos.
WEBHOOK_RECEIVER = prefiltered(
    r"\brawBody\b|raw_body|req(?:uest)?\.body\b|await\s+req(?:uest)?\.(?:text|json|blob|buffer|arrayBuffer)\s*\("
    r"|bodyParser\.raw|express\.raw|request\.data\b|await\s+request\.body"
    r"|\bevent\.type\b|payload\.type|\.type\s*===|switch\s*\(\s*(?:event|payload|type|body)"
    r"|x-hub-signature|stripe-signature|x-signature|x-webhook-signature|x-slack-signature|x-line-signature|svix-id", re.I)
# An OAuth authorization-code callback — authenticated by state/PKCE, has no HMAC to verify → not a webhook.
OAUTH_CALLBACK = prefiltered(
    r"searchParams\.get\s*\(\s*['\"](?:code|state)['\"]|\?code=|grant_type|authorization_code"
    r"|exchange\w*[Cc]ode|/oauth/|openid|passport\.authenticate|getToken\s*\(", re.I)
# Webhook-SUBSCRIPTION management CRUD (create/list/delete a subscription at a provider) — receives no
# signed event; an unsigned finding is wrong (if it's unguarded that's a missing-auth, handled elsewhere).
WEBHOOK_MGMT = prefiltered(
    r"createWebhook|deleteWebhook|listWebhooks|updateWebhook|registerWebhook|pingWebhook|testWebhook|triggerWebhook|sendWebhook"
    r"|webhooks?\.(?:create|list|delete|update|ping|test|trigger|send)|['\"][^'\"]*/webhook[- ]?(?:subscriptions?|endpoints?|configs?)"
    r"|/webhooks?/[^'\"]*/(?:ping|test|trigger|send|retry)\b", re.I)
# a CALL to a signature-verification helper (its impl may live in another file) — verification intent.
VERIFY_HELPER_CALL = prefiltered(
    r"\b(?:verify|validate|check|assert)\w*(?:Signature|Webhook|Hmac|Sig|Event)\s*\(|constructEvent\s*\(", re.I)

# --- License / subscription / payment providers called via a RAW fetch (not an npm SDK), so the
# SDK-name scan below misses them. Detected by API host so an entitlement check surfaces as a
# third-party trust boundary regardless of provider or naming. Add hosts freely — nothing here is
# specific to any one app. ---
VERIFY_PROVIDERS = {
    "api.gumroad.com": "Gumroad", "api.lemonsqueezy.com": "Lemon Squeezy",
    "api.paddle.com": "Paddle", "vendors.paddle.com": "Paddle", "checkout.paddle.com": "Paddle",
    "sandbox-api.paddle.com": "Paddle", "api.stripe.com": "Stripe", "api.keygen.sh": "Keygen",
    "api.paypal.com": "PayPal", "api-m.paypal.com": "PayPal", "api.chargebee.com": "Chargebee",
    "api.fastspring.com": "FastSpring", "api.polar.sh": "Polar", "api.creem.io": "Creem",
}
# A handler that checks a paid entitlement — a license OR a subscription. Broad on purpose (any
# provider, any naming); the findings below additionally require a truthy-grant tell.
ENTITLEMENT_VERIFY = prefiltered(
    r"licen[sc]es?/(?:verify|validate|activate)|/v\d+/validate|verify_?licen[sc]e|verify_?key"
    r"|activate_?licen[sc]e|licen[sc]e_?key|\bentitlement|subscriptions?/|/customers?/"
    r"|checkout/sessions|has_?active_?subscription|is_?subscribed|verify_?subscription", re.I)
# The grant keys on a truthy success/valid/activated flag …
# … except an INBOUND request/form-validation flag (`req.body.valid`, `form.valid`, `schema.valid`),
# which is not a provider verdict (#186, hardened). Only request-side objects are excluded: `data`,
# `res`, `response`, `result`, `payload`, `body` (a parsed provider reply) and `meta` carry the
# canonical Lemon Squeezy / Keygen / Gumroad verdict and must still fire.
GRANT_ON_SUCCESS = prefiltered(
    r"(?<!\bform)(?<!\bschema)(?<!\binput)(?<!\breq)"
    r"(?<!\breq\.body)(?<!\brequest\.body)(?<!\breq\.query)(?<!\brequest\.query)"
    r"(?<!\breq\.params)(?<!\brequest\.params)(?<!\breq\.headers)(?<!\brequest\.headers)"
    r"(?:\.success\b|\.valid\b|\.activated\b|\.meta\.valid\b|['\"]valid['\"]\s*:)", re.I)
# … but a SOUND check ALSO inspects revocation/validity state. PROVIDER-AGNOSTIC concept vocabulary
# (refund / chargeback / dispute / cancel / expire / revoke / suspend / a status compared to
# active|paid), matched as CODE — a property access, a quoted key/value, or a *_at/status field —
# never a bare prose word, so a comment ("no revocation check", "we still need refund handling") can't
# SUPPRESS the finding (the comment-suppression FN trap the SIG_VERIFY note above learned the hard
# way). This is intentionally not tied to any single provider's field spellings.
_REVOKE = (r"refunded|chargebacked|charged_back|disputed|revoked|revocation|suspended|voided"
           r"|cancell?ed|canceled|cancel_at_period_end|inactive|past_due|unpaid")
# NOTE: expiry (`expires_at`/`ended_at`) is DELIBERATELY excluded from the bare-field match — it
# collides with a row's OWN expiry data column (a real false negative: it would mark an uncapped app
# safe). Expiry only counts when subscription-scoped (`subscription_ended_at`) or a property/quoted
# revocation value, so a plain `row.expires_at` select can't suppress the finding.
REVOCATION_CHECK = prefiltered(
    r"\.\s*(?:" + _REVOKE + r"|active|valid_?until|current_period_end)\b"
    r"|['\"](?:" + _REVOKE + r"|active|paused|trialing)['\"]"
    r"|\bsubscription_(?:cancell?ed|canceled|ended|failed|expires?)(?:_(?:at|on|date))?\b"
    r"|\b(?:sub(?:scription)?_?)?status\b\s*[=!]==", re.I)
# A per-principal usage cap — seat / device / machine / activation / quota / concurrency — OR a real
# server-side use-count, named HOWEVER the app names it (provider-agnostic). Its ABSENCE (with no
# rate-limiter) is finding #1. Matched as CODE idioms — compound identifiers, a table, a comparison —
# never a bare word, so a comment ("no seat cap") can't suppress it. `uses` is excluded from the
# compound (it collides with `increment_uses_count`); server-side use-counting is caught only by the
# explicit `increment_uses_count: true` (the `"false"` opt-OUT must not read as a cap).
USAGE_CAP = prefiltered(
    r"(?:max|per|distinct|active|registered|allowed|remaining|current|total)[_-]?"
    r"(?:seats?|devices?|machines?|activations?|installs?|sessions?)"
    r"|(?:seats?|devices?|machines?|activations?|installs?|sessions?|usage)[_-]?"
    r"(?:count|counts?|limit|limits?|cap|caps?|max|quota|used|remaining|left)"
    r"|\b\w+[_-](?:seats?|devices?|machines?|activations?)\b"
    r"|\bseats?\b\s*(?:\.\s*(?:length|count|size)|[<>]=?)"
    r"|\bquota\b|\bconcurren\w*|\bsimultaneous\b"
    r"|increment_uses_count['\"]?\s*[:=]\s*['\"]?true", re.I)
# The seat/device-cap risk is a LICENSED-APP concept — a license KEY reused across devices. An ordinary
# per-user WEB SaaS (Stripe subscription, session-authed) has no shared-credential-across-devices problem,
# so the usage-cap finding must be gated to a real license/activation/device vocabulary (real-repo FP:
# a real Workers app's Stripe subscription/checkout flagged no-per-license-usage-cap).
LICENSED_APP = prefiltered(
    r"licen[sc]e|\bactivation|machine[_-]?id|device[_-]?id|\bseat|\bhwid\b|fingerprint"
    r"|keygen|gumroad|lemonsqueezy|per[_-]?device|per[_-]?seat|\bactivations?\b|device[_-]?limit", re.I)

SDKS = {"stripe": "Stripe", "twilio": "Twilio", "@sendgrid": "SendGrid", "messagebird": "MessageBird/Bird",
        "@slack": "Slack", "openai": "OpenAI", "@anthropic": "Anthropic", "octokit": "GitHub",
        "plaid": "Plaid", "@aws-sdk": "AWS", "aws-sdk": "AWS", "firebase": "Firebase",
        "mailgun": "Mailgun", "@sentry": "Sentry", "paypal": "PayPal", "squareup": "Square",
        "@google-cloud": "GCP", "appsync": "AppSync", "wpapi": "WordPress", "@wordpress": "WordPress"}

# --- #5 Abusable outbound-action endpoint: a handler that fires an outbound message (email/SMS/push)
# or an expensive action. Cloud/provider-agnostic. The risk is an UNAUTHENTICATED or weakly-limited
# costly/abusable action (spam, bill amplification, user harassment, account enumeration). Auth often
# lives in middleware, so this is a LOW-confidence "verify these controls" lead, not an assertion.
# A real outbound SEND CALL — a method invocation that actually sends a message — kept comms-specific so
# it does NOT collide with Express `res.send(` or an EventEmitter `.publish(`. (The earlier "references an
# SDK" match produced many FPs on a real-world app: it fired on config/types/repositories/tests.)
SEND_CALL = prefiltered(
    r"\.sendMail\s*\(|\.sendEmail\s*\(|sgMail\.send\s*\(|transporter\.sendMail|resend\.emails\.send"
    r"|\.messages\.create\s*\(|client\.messages\.create|ses(?:v2|Client)?\.send(?:Email)?\s*\("
    r"|SendEmailCommand|SendRawEmailCommand|SendTemplatedEmailCommand|sns(?:Client)?\.publish\s*\(|PublishCommand"
    r"|\.sendSms\s*\(|\.send_sms\s*\(|mailgun[\s\S]{0,20}\.(?:messages|send)\s*\(|postmark[\s\S]{0,30}\.send", re.I)
# The file must look like a server REQUEST HANDLER / serverless function (where "no auth" is meaningful),
# not a library, model, repository, test, or client page.
HANDLER_CTX = prefiltered(
    r"export default async (?:function\s+\w+\s*)?\(?\s*(?:req|request|event|ctx)\b|export (?:async )?function handler"
    r"|export const (?:POST|GET|PUT|DELETE|PATCH)\b|app\.(?:get|post|put|delete|patch)\s*\("
    r"|router\.(?:get|post|put|delete|patch|use)\s*\(|exports\.handler|def (?:handler|lambda_handler)\b"
    r"|@app\.(?:route|post|get)|@router\.|Deno\.serve|addEventListener\(\s*['\"]fetch", re.I)
HANDLER_DIR = prefiltered(r"(?:^|/)(?:api|functions|handlers|routes|controllers)/|pages/api/|app/api/", re.I)
SKIP_ACTION_FILE = prefiltered(
    r"\.(?:spec|test|stories|d)\.[tj]sx?$|/(?:e2e|__tests__|__mocks__|tests?|scripts?|capacity-test|k6|mocks?|fixtures?)/"
    r"|\.config\.[tj]s|(?:^|/)(?:config|types?|constants?)\.[tj]sx?$", re.I)
AUTH_GUARD = prefiltered(r"requireAuth|getServerSession|getSession|isAuthenticated|@login_required|login_required"
                        r"|verifyToken|requireUser|ensureAuth|withAuth|req\.user|ctx\.user|request\.user"
                        r"|authMiddleware|passport\.|@authenticated|Depends\([^)]*[Aa]uth", re.I)
RATE_LIMIT = prefiltered(r"rate[\s_-]?limit|rateLimit|express-rate-limit|\bthrottle|\bbottleneck\b|slowDown"
                        r"|\blimiter\b|RateLimiter|flask[_-]?limiter|slowapi|@ratelimit", re.I)
RATE_PER_PRINCIPAL = prefiltered(r"keyGenerator[\s\S]{0,70}?(?:user|sub|principal|account|apiKey)"
                                r"|per[\s_-]?user|by[\s_-]?user|user\.id|userId|req\.user", re.I)
# --- #6 Redundant / non-centralized secret fetch: the SAME secret-manager key pulled more than once
# in one path widens the exposure window and signals bespoke loading. AWS/GCP/Azure/Vault.
SECRET_FETCH = prefiltered(
    r"(?:getSecretValue|getSecret|accessSecretVersion|GetSecretValueCommand|getParameter|GetParameterCommand"
    r"|read_secret|kv\.get|getSecretString)\s*\(\s*\{?[^)]*?['\"]([^'\"]+)['\"]", re.I)
# A key spelled as an explicit RELATIVE/HOME/file-URL path is a local file read, not a secret-manager
# key (#186, hardened). File EXTENSIONS alone are not evidence: AWS Secrets Manager / SSM and Vault
# names legally contain `.json`/`.pem` (`prod/firebase-adminsdk.json`), so those stay counted.
_LOCAL_FILE_KEY = prefiltered(r"^(?:\.{1,2}[/\\]|~[/\\]|file:)")


def _webhook_scope(source: str, endpoint: dict) -> dict | None:
    """Resolve an ordinary inline route callback, or a unique exported method.

    Middleware/delegated/typed routes not represented here remain unverified.
    No control from another route or function is borrowed for an unknown handler.
    """
    scopes = js_functions(source)
    method = str(endpoint.get("method", "")).lower()
    path = str(endpoint.get("path", ""))
    candidates = []
    route = re.compile(r"\." + re.escape(method) + r"\s*\(\s*(['\"])" + re.escape(path) + r"\1\s*,")
    for match in route.finditer(source):
        if in_literal(source, match.start()):
            continue
        opening = source.find("(", match.start())
        end = expression_end(source, opening, closing=")")
        inside = [scope for scope in scopes if match.end() <= scope["start"] < scope["end"] < end]
        if inside:
            outer = min(inside, key=lambda scope: scope["start"])
            if not source[match.end():outer["start"]].strip():
                candidates.append(outer)
    if not candidates:
        candidates = [scope for scope in scopes if scope["name"] == method.upper()
                      and re.search(r"\bexport\s+(?:async\s+)?$", source[max(0, scope["start"]-30):scope["start"]])]
    return candidates[0] if len(candidates) == 1 else None


def _webhook_verified(scope: dict, source: str) -> bool:
    if not scope["params"] or not scope["simple_params"]:
        return False
    request = scope["params"][0]
    body = scope["body"].strip()
    if js_functions(body) or re.search(r"\b(?:try|catch)\b", body):
        return False  # caught verification errors or nested bindings are uncertain
    request_data = re.escape(request) + r"\.(?:body|rawBody)"
    def request_written(tail):
        writes = re.finditer(r"\b" + re.escape(request)
                             + r"(?:\s*\.\s*[\w$]+|\s*\[[^\]\r\n]{1,100}\])*\s*(?:=(?!=)|\+=|-=|\+\+|--)", tail)
        return (any(not in_literal(tail, item.start()) for item in writes)
                or bool(re.search(r"\bObject\.assign\(\s*" + re.escape(request) + r"\b|\bdelete\s+"
                                  + re.escape(request) + r"\b", tail)))
    # Stripe's constructor throws before the handler can process an unsigned
    # event. Merely reading a header or calling an arbitrary verify helper does not.
    match = re.match(r"(?:const|let)\s+([\w$]+)\s*=\s*stripe\.webhooks\.constructEvent\s*\(", body)
    if match:
        opening = body.find("(", match.start())
        end = expression_end(body, opening, closing=")")
        arguments = split_arguments(body[opening+1:end-1])
        if (len(arguments) == 3 and re.fullmatch(request_data, arguments[0])
                and re.fullmatch(re.escape(request) + r"\.headers\[['\"]stripe-signature['\"]\]", arguments[1])
                and re.fullmatch(r"[\w$]+(?:\.[\w$]+)*", arguments[2])
                and arguments[2].split(".")[0] != request
                and not re.search(r"\b(?:function|class)\s+stripe\b|\bstripe(?:\.[\w$]+)*\s*=(?!=)", source)
                and not request_written(body[end:])):
            return True
    # Preserve the existing direct HMAC + rejecting status idiom. This checks
    # signature enforcement only; timing-safe comparison is a separate review.
    hmac = re.match(r"const\s+([\w$]+)\s*=\s*crypto\.createHmac\(\s*['\"]sha256['\"]\s*,\s*([\w$.]+)\s*\)"
                    r"\.update\(\s*" + request_data + r"\s*\)\.digest\(\s*['\"]hex['\"]\s*\)\s*;", body)
    if hmac and hmac[2].split(".")[0] != request and len(scope["params"]) > 1:
        # The historical Node require idiom is supported, but a locally replaced
        # crypto object/method or hoisted fake implementation is not a primitive.
        bindings = re.sub(r"\bconst\s+crypto\s*=\s*require\(\s*['\"](?:node:)?crypto['\"]\s*\)\s*;", "", source)
        if (re.search(r"\bfunction\s+require\b|\brequire\s*=(?!=)", source)
                or not direct_call("crypto.createHmac('sha256'," + hmac[2] + ")", r"crypto\.createHmac", program=bindings)):
            return False
        tail = body[hmac.end():].lstrip()
        reject = (r"if\s*\(\s*" + re.escape(hmac[1]) + r"\s*!==\s*" + re.escape(request)
                  + r"\.headers\[['\"][\w-]*signature['\"]\]\s*\)\s*(?:\{\s*)?return\s+"
                  + re.escape(scope["params"][1]) + r"\.status\(\s*(?:400|401|403)\s*\)\.(?:end|send)\(\s*\)\s*;")
        return bool(re.match(reject, tail)) and not request_written(tail)
    return False


# JVM webhook verification (#247): an HMAC over the body (`Mac.getInstance("HmacSHA256")` +
# `doFinal`, commons-codec `HmacUtils`, Guava `Hashing.hmacSha256`) plus a comparison, reached from
# the handler with the signature header, and a rejecting branch. One hop into an injected
# verifier/service class is followed; anything further stays a lead.
_JVM_HMAC = prefiltered(r"Mac\s*\.\s*getInstance\s*\(\s*\"Hmac(?:SHA(?:1|224|256|384|512)|MD5)\"|\bHmacUtils\b"
                       r"|Hashing\s*\.\s*hmacSha(?:1|256|512)\s*\(|\bHmacAlgorithms\.")
_JVM_COMPARE = prefiltered(r"MessageDigest\s*\.\s*isEqual\s*\(|\bconstantTimeEquals\s*\(|Arrays\s*\.\s*equals\s*\(|\.equals\s*\(")
_JVM_REJECT = prefiltered(r"\b(?:status\s*\(\s*(?:40[013])|HttpStatus\s*\.\s*(?:UNAUTHORIZED|FORBIDDEN|BAD_REQUEST)"
                         r"|throw\s+new\s+\w+|ResponseEntity\s*\.\s*(?:badRequest|status)\s*\(|sendError\s*\(\s*40[013])")
_SIGNATURE_HEADER = prefiltered(r"@RequestHeader\s*\(\s*(?:(?:value|name)\s*=\s*)?\"([^\"]*(?:signature|sig|hmac|token)[^\"]*)\"[^)]*\)"
                               r"\s*(?:final\s+)?[\w<>\[\]]+\s+(\w+)", re.I)


def _jvm_webhook_verified(ctx, rel: str, source: str, endpoint: dict) -> str | None:
    from . import jvm
    rows = jvm.handler_for(jvm.handlers(source), endpoint.get("method", ""), endpoint.get("path", ""))
    if len(rows) != 1:
        return None
    row = rows[0]
    header = _SIGNATURE_HEADER.search(row["signature"])
    names = [header[2]] if header else re.findall(
        r"(\w+)\s*=\s*\w+\s*\.\s*getHeader\s*\(\s*\"[^\"]*signature[^\"]*\"", row["body"], re.I)
    if not names:
        return None
    body = row["body"]
    if not _JVM_REJECT.search(body):
        return None
    masked_body = jvm.mask_literals(body)
    for name in names:
        # Every call whose own argument list holds the signature value (calls may nest: `if (!v.verify(b, s))`).
        for call in re.finditer(r"(?:\b(\w+)\s*\.\s*)?\b(\w+)\s*\(", masked_body):
            close = jvm.balanced_end(masked_body, call.end() - 1)
            if not re.search(r"\b" + re.escape(name) + r"\b", masked_body[call.end():close - 1]):
                continue
            receiver, method = call[1], call[2]
            if method in ("if", "while", "return", "for", "switch", "catch"):
                continue
            if receiver in (None, "this"):
                if _JVM_HMAC.search(source) and _JVM_COMPARE.search(source):
                    return f"{rel}: HMAC computed and compared in {method}()"
                continue
            field = re.search(r"\b([A-Z]\w*)(?:<[^>]*>)?\s+" + re.escape(receiver) + r"\s*[;=),]", source)
            if not field:
                continue
            for path in ctx.code_files:
                if path.stem == field[1] and path.suffix.lower() in jvm.JVM_SUFFIXES:
                    other = without_comments(ctx.text(path), path.suffix.lower())
                    if _JVM_HMAC.search(other) and _JVM_COMPARE.search(other):
                        return f"{ctx.rel(path)}: {field[1]}.{method}() computes and compares the HMAC"
    return None


class IntegrationsExtractor(Extractor):
    name = "integrations"
    category = "surface"
    reads_whole_tree = True

    def extract(self, ctx: RepoContext, facts: dict) -> dict:
        endpoints = (facts.get("routes") or {}).get("endpoints", [])
        webhook_eps = [e for e in endpoints if WEBHOOK_PATH.search(e.get("path", ""))]

        unverified = []
        for e in webhook_eps:
            if str(e.get("method", "")).upper() in ("GET", "HEAD"):
                continue                                     # an inbound webhook receiver is POST/PUT, not GET
            cp = e.get("code_path", "")
            text = ctx.text(Path(cp)) if cp else ""
            if not text:
                continue                                     # unanalyzable — don't guess it's unsigned
            source = without_comments(text, Path(cp).suffix)
            scope = _webhook_scope(source, e)
            handler = scope["body"] if scope else ""
            if handler and (OAUTH_CALLBACK.search(handler) or WEBHOOK_MGMT.search(handler)):
                continue                                     # OAuth callback / mgmt CRUD — not a signed receiver
            if not WEBHOOK_STRONG.search(e.get("path", "")) and not WEBHOOK_RECEIVER.search(handler):
                continue                                     # WEAK webhook path + no receiver evidence → not a webhook
            if scope and _webhook_verified(scope, source):
                continue
            if Path(cp).suffix.lower() in (".java", ".kt") and _jvm_webhook_verified(ctx, ctx.rel(Path(cp)), source, e):
                continue
            unverified.append(f"{e['method']} {e['path']}  ({ctx.rel(Path(cp)) if cp else '?'})")

        # #5 outbound-action endpoints + #6 redundant secret fetches + entitlement-trust (one code walk)
        findings = []
        providers: set = set()
        for _p, rel, text in ctx.iter_code():
            hit_provider = False
            for host, label in VERIFY_PROVIDERS.items():
                if host in text:
                    providers.add(label)
                    hit_provider = True
            if not ctx.in_scope(rel):
                continue                      # evidence only: the findings below belong to selected files

            # --- License / subscription entitlement verification trust (provider-agnostic) ---
            if ((hit_provider or ENTITLEMENT_VERIFY.search(text)) and not SKIP_ACTION_FILE.search(rel)
                    and (HANDLER_CTX.search(text) or HANDLER_DIR.search(rel))):
                # #2 — grants on success alone, never inspecting revocation state (HIGH confidence:
                # a concrete dataflow tell). /verify returns success:true after a refund.
                if GRANT_ON_SUCCESS.search(text) and not REVOCATION_CHECK.search(text):
                    findings.append({"severity": "HIGH", "confidence": "HIGH",
                                     "kind": "entitlement-revocation-not-checked",
                                     "attack_class": "entitlement-revocation-bypass", "file": rel,
                                     "detail": f"{rel} grants access on a truthy license/subscription result "
                                               "(success/valid/activated) but never inspects REVOCATION state "
                                               "(refunded / chargebacked / disputed / canceled / expired / a "
                                               "status compared to active). Most providers still report the "
                                               "license as valid after a refund or chargeback, so buy → use → "
                                               "refund/chargeback → keep access works indefinitely. Inspect the "
                                               "purchase/subscription object and reject revoked states before granting."})
                # #1 — entitlement-gated feature with NO per-license seat/device cap, rate limit, or
                # server-side use-count (LOW confidence: verify the control isn't in middleware).
                if (not RATE_LIMIT.search(text) and not USAGE_CAP.search(text)
                        and LICENSED_APP.search(text)):     # only a licensed-app (key-across-devices), not web SaaS
                    findings.append({"severity": "MEDIUM", "confidence": "LOW",
                                     "kind": "no-per-license-usage-cap",
                                     "attack_class": "missing-usage-cap", "file": rel,
                                     "detail": f"{rel} gates a server-backed feature on a valid entitlement with NO "
                                               "per-principal seat/device/activation cap, rate limit, or server-side "
                                               "use-count — one shared or leaked credential works from unlimited "
                                               "devices indefinitely. Track distinct devices/seats/activations per "
                                               "license and reject beyond the limit, or rate-limit per license "
                                               "(never per IP alone). Verify the cap isn't applied in middleware."})

            if (SEND_CALL.search(text) and not SKIP_ACTION_FILE.search(rel)
                    and (HANDLER_CTX.search(text) or HANDLER_DIR.search(rel))):
                has_auth = bool(AUTH_GUARD.search(text))
                has_rl = bool(RATE_LIMIT.search(text))
                if not has_auth and not has_rl:
                    findings.append({"severity": "MEDIUM", "confidence": "LOW", "kind": "unguarded-outbound-action",
                                     "attack_class": "abusable-action-endpoint", "file": rel,
                                     "detail": f"{rel} fires an outbound message (email/SMS/push) with NO auth-guard and "
                                               "NO rate-limit signal in the handler — an abusable, often costly action "
                                               "(spam, bill amplification, harassment, account/enumeration). VERIFY auth "
                                               "isn't applied in middleware; then add auth + CSRF + rate limits on BOTH "
                                               "per-IP AND per-authenticated-principal (IP-only is bypassable)."})
                elif has_rl and not RATE_PER_PRINCIPAL.search(text):
                    findings.append({"severity": "LOW", "confidence": "LOW", "kind": "ip-only-rate-limit",
                                     "attack_class": "abusable-action-endpoint", "file": rel,
                                     "detail": f"{rel} sends outbound messages behind a rate-limiter with no visible "
                                               "per-principal key — if keyed on IP only it's bypassed via proxy pools / "
                                               "IPv6 rotation. Add a per-authenticated-principal limit dimension."})
            keys = (i.strip() for i in SECRET_FETCH.findall(text))
            dup = sorted({k for k, n in Counter(k for k in keys if not _LOCAL_FILE_KEY.match(k)).items() if n >= 2})
            if dup:
                findings.append({"severity": "LOW", "confidence": "LOW", "kind": "redundant-secret-fetch",
                                 "attack_class": "redundant-secret-fetch", "file": rel,
                                 "detail": f"{rel} fetches the same secret-manager key more than once "
                                           f"({', '.join(dup[:3])}) — each fetch widens the exposure window and suggests "
                                           "non-centralized loading. Fetch once per request and reuse it via the "
                                           "project's secret-provider abstraction."})

        blob = " ".join(ctx.text(p) for p in ctx.glob("**/package.json", 80)).lower()
        blob += " ".join(ctx.text(p) for p in (ctx.glob("**/requirements*.txt", 40) + ctx.glob("**/pyproject.toml", 40))).lower()
        detected = sorted({label for dep, label in SDKS.items() if dep.lower() in blob} | providers)

        return {
            "webhook_endpoints": [f"{e['method']} {e['path']}" for e in webhook_eps],
            "webhooks_without_sig_verification": sorted(set(unverified)),   # HIGH if non-empty
            "third_party_integrations": detected,
            "findings": findings,   # #5 abusable-action-endpoint + #6 redundant-secret-fetch
            "note": "Webhooks with no signature-verification code in their handler = forgery/replay risk "
                    "(run webhook-forgery; verify against your middleware). Each integration is an outbound "
                    "trust + secret-handling surface (SSRF, secret leakage, supply-chain).",
        }
