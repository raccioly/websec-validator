"""Crypto-usage extractor — algorithm-choice + verify-option correctness.

Static scanners catch hard-coded/leaked secrets but not how crypto primitives are USED. Three tells
the field review surfaced as real (or latent) bugs the rest of the engine had no model for:

  - **Weak password hashing (CWE-916/759)** — a password verified with a fast, unsalted digest
    (`createHash('sha256'|'md5'|'sha1').update(password)` / `hashlib.sha256(password…)`). GPU-crackable
    + rainbow-tableable; must be a memory-hard KDF (argon2id/scrypt/bcrypt) with a per-credential salt.
  - **jwtVerify without an `algorithms` allowlist (CWE-347)** — a verify call that doesn't pin the
    accepted algorithm set. Not exploitable while the key is symmetric (jose constrains it), but a
    latent alg-confusion / alg:none re-opener the day it migrates to an asymmetric/JWKS key. LOW.
  - **Predictable security principal (CWE-330/340)** — a tenant/user id derived as a public, keyless
    hash of user-controlled input (`tenant_id = sha256(email)`), so anyone who knows the email can
    recompute the victim's principal. The id's secrecy then adds zero defense in depth.

Server-side + test-excluded; regex over code (points the agent at the file, doesn't prove the break).
"""

from __future__ import annotations

import re

from .base import Extractor, RepoContext, is_client_file, is_test_file
from .prefilter import prefiltered
from .syntax import (call_expression, expression_end, in_literal, js_functions,
                     object_properties, split_arguments, without_comments, server_file)

# Exact metadata suffixes are not password bytes. Hashes/tokens in general remain
# credential-shaped; a broad suffix exemption would hide double-hashed passwords.
# Every alternative names a COMPLETE metadata suffix (#189, hardened): a bare `password_secret` /
# `passwordSecret` or `passwordFile` (possibly the password bytes read from a file) stays flagged;
# only `_secret_arn|_id|_name`, `_file_path|_name|_id`, `_url`, `_id`, … are exempt.
_PW_METADATA = (r"_?(?:reset_?(?:token|url|code|link)|attempt_?count|file_?(?:path|name|id)|salt"
                r"|updated_?(?:at|timestamp|date)|url|secret_?(?:arn|id|name)|prompt_?msg"
                r"|less_?(?:token|auth)|id)")
_PW = r"(?:password|passwd|passphrase|\bpwd\b|userPassword|plainPassword)(?!" + _PW_METADATA + r"\b)"
# a fast digest fed a password-shaped value (either arg order, within a small window)
WEAK_PW_HASH = prefiltered(
    r"createHash\s*\(\s*['\"](?:md5|sha1|sha256|sha224)['\"]\s*\)[\s\S]{0,160}?\.update\s*\([^)]*" + _PW
    + r"|hashlib\.(?:md5|sha1|sha256|sha224)\s*\([^)]*" + _PW
    + r"|(?:md5|sha1|sha256)\s*\([^)]*" + _PW + r"[^)]*\)\.(?:hexdigest|digest)", re.I)
# a password-auth context + a fast hash + no strong KDF in the file — catches the case where the
# password is renamed (`sha256Hex(password)` → `createHash('sha256').update(input)`) so the token
# isn't adjacent to the hash, but the file is clearly hashing a credential the weak way.
PW_CONTEXT = prefiltered(r"verify\w*[Pp]assword|hash\w*[Pp]assword|compare\w*[Pp]assword|"
                        r"[Pp]asswordHash|checkPassword|passwordDigest|set\w*[Pp]assword", re.I)
FAST_HASH = prefiltered(r"createHash\s*\(\s*['\"](?:md5|sha1|sha256|sha224)['\"]|hashlib\.(?:md5|sha1|sha256|sha224)\b", re.I)
STRONG_KDF = prefiltered(r"\bbcrypt\b|\bargon2|\bscrypt\b|\bpbkdf2\b", re.I)
# PKCE (RFC 7636) MANDATES a SHA-256 digest over the code_verifier to build the code_challenge. That's a
# createHash('sha256') sitting in an auth file, but its input is a VERIFIER, not a password — flagging it
# weak-password-hash is a false positive (real repos: a real Next.js app, a real app OAuth adapters).
PKCE_CONTEXT = prefiltered(r"code_challenge|code_verifier|codeVerifier|codeChallenge|\bS256\b|\bPKCE\b", re.I)
JWT_VERIFY = prefiltered(r"\bjwtVerify\s*\(|\bjwt\.verify\s*\(|\bjwtv2\.verify\s*\(|verifyJwt\s*\(", re.I)
JWT_ALGS = prefiltered(r"algorithms?\s*[:=]|['\"]alg['\"]\s*:", re.I)
# a public hash of an identity field, used as a security principal / tenant key
PRINCIPAL_HASH = prefiltered(
    r"createHash\s*\(\s*['\"]sha256['\"]\s*\)[\s\S]{0,100}?\.update\s*\([^)]*\b(?:email|userId|user_id|username|userEmail|sub)\b"
    r"|hashlib\.sha256\s*\([^)]*\b(?:email|user_id|username)\b", re.I)
PRINCIPAL_USE = prefiltered(r"\b(?:tenant_?Id|user_?Id|set_config\s*\(\s*['\"]app\.|app\.user_id|principal|formatUuid|asUuid|toUuid)\b", re.I)
_PRINCIPAL_NAME = prefiltered(r'(?:tenant_?id|user_?id|principal)', re.I)
_HASH_ASSIGN = prefiltered(r'(?<![\w$.])(?:\b(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)\s*=(?!=)')
_PRINCIPAL_CONVERT = prefiltered(r'\b(?:formatUuid|asUuid|toUuid)\s*\(')
MAX_HASH_SOURCE = 512 * 1024
MAX_HASH_SCOPES = 128
MAX_HASH_EVENTS = 2048
MAX_HASH_TOTAL_BYTES = 8 * 1024 * 1024


def _principal_hash_use(source: str, suffix: str) -> bool:
    """Supported local result bindings, not identity/tenant keywords elsewhere.

    Unknown wrappers, cross-function flow and closure mutation are not resolved.
    This detects principal provenance, not that principal secrecy is relied upon.
    """
    if not PRINCIPAL_HASH.search(source):
        return False
    if len(source.encode('utf-8')) > MAX_HASH_SOURCE:
        raise ValueError('Principal source byte budget exceeded')
    if suffix == '.py':
        import ast
        import warnings
        from itertools import islice
        try:
            with warnings.catch_warnings():
                warnings.simplefilter('ignore')
                tree = ast.parse(source)
            if len(list(islice(ast.walk(tree), 20_001))) > 20_000:
                raise ValueError('Principal AST node budget exceeded')
        except (SyntaxError, RecursionError) as error:
            raise ValueError('Principal AST syntax unresolved') from error
        # Each Python suite owns its assignments. Branches conservatively retain
        # possible provenance; nested functions/classes never lend their bindings.
        def suite(body, initial=None, branch=False):
            bindings = set(initial or ())
            for node in body:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    if suite(node.body)[0]:
                        return True, bindings
                    continue
                if isinstance(node, (ast.Assign, ast.AnnAssign)):
                    value = node.value
                    digest = (isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute)
                              and value.func.attr in {'hexdigest', 'digest'} and not value.args
                              and isinstance(value.func.value, ast.Call))
                    hash_call = value.func.value if digest else None
                    identity = (hash_call and isinstance(hash_call.func, ast.Attribute)
                                and isinstance(hash_call.func.value, ast.Name) and hash_call.func.value.id == 'hashlib'
                                and hash_call.func.attr == 'sha256' and len(hash_call.args) == 1
                                and any(isinstance(item, ast.Name) and item.id in {'email', 'user_id', 'username'}
                                        for item in ast.walk(hash_call.args[0])))
                    tainted = bool(identity) or (isinstance(value, ast.Name) and value.id in bindings)
                    targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                    for target in targets:
                        if isinstance(target, ast.Name):
                            if tainted:
                                bindings.add(target.id)
                                if _PRINCIPAL_NAME.fullmatch(target.id):
                                    return True, bindings
                            elif not branch:
                                bindings.discard(target.id)
                if isinstance(node, ast.If):
                    for child in (node.body, node.orelse):
                        found, possible = suite(child, bindings, branch=True)
                        if found:
                            return True, bindings
                        bindings.update(possible)
            return False, bindings
        return suite(tree.body)[0]
    scopes = js_functions(source)
    if len(scopes) > MAX_HASH_SCOPES or any(not scope.get('complete') for scope in scopes):
        raise ValueError('Principal scope analysis incomplete or budget exceeded')

    def owner(position):
        own = [scope for scope in scopes if scope['body_start'] <= position < scope['end']]
        return min(own, key=lambda scope: scope['end'] - scope['body_start']) if own else None

    bindings = {}
    events = sorted([(m.start(), 'assign', m) for m in _HASH_ASSIGN.finditer(source)]
                    + [(m.start(), 'convert', m) for m in _PRINCIPAL_CONVERT.finditer(source)])
    if len(events) > MAX_HASH_EVENTS:
        raise ValueError('Principal assignment event budget exceeded')
    for position, kind, match in events:
        if in_literal(source, position):
            continue
        scope = owner(position)
        key = scope['start'] if scope else -1
        values = bindings.setdefault(key, set())
        if kind == 'convert':
            call = call_expression(source, position)
            args = split_arguments(call[call.find('(')+1:-1])
            if len(args) == 1 and args[0] in values:
                return True
            continue
        expression = source[match.end():expression_end(source, match.end())].strip()
        direct_hash = re.match(r'(?:crypto\.)?createHash\s*\(\s*([\'"])sha256\1\s*\)\s*\.update\s*\(', expression)
        identity = False
        if direct_hash:
            end = expression_end(expression, direct_hash.end()-1, closing=')')
            argument = expression[direct_hash.end():end-1]
            identity = any(not in_literal(argument, item.start()) for item in
                           re.finditer(r'\b(?:email|userId|user_id|username|userEmail|sub)\b', argument))
            tail = expression[end:]
            identity = identity and bool(re.fullmatch(r'''\s*\.digest\s*\(\s*(?:(['"])hex\1)?\s*\)\s*''', tail))
        tainted = expression in values or identity
        if tainted:
            values.add(match[1])
            if _PRINCIPAL_NAME.fullmatch(match[1]):
                return True
        else:
            start = scope['body_start'] if scope else 0
            prefix = source[start:position]
            # Only a visibly straight-line overwrite clears provenance. Braced
            # branches conservatively retain may-flow, not a control-flow proof.
            if prefix.count('{') <= prefix.count('}') and not re.search(r'\b(?:if|for|while)\s*\([^)]*\)\s*$', prefix):
                values.discard(match[1])
    return False


def _hibp_digest_positions(source: str) -> set[int]:
    """Narrow whole-function prefix lookup, never a helper-name/file-wide exemption.

    Exactly SHA-1 hex -> five-character prefix -> fixed range endpoint, with the
    remainder used only for a boolean local response comparison. Anything else
    (storage, unknown options, different prefix/URL or unsafe sibling) keeps leads.
    """
    if not FAST_HASH.search(source) or 'api.pwnedpasswords.com' not in source:
        return set()
    if len(source.encode('utf-8')) > MAX_HASH_SOURCE:
        raise ValueError('HIBP purpose source byte budget exceeded')
    proof = re.compile(
        r'\s*const\s+(?P<h>[A-Za-z_$][\w$]*)\s*=\s*(?:crypto\.)?createHash\s*\(\s*([\'"])sha1\2\s*\)'
        r'\s*\.update\s*\(\s*(?:password|passwd|passphrase)\s*\)\s*\.digest\s*\(\s*([\'"])hex\3\s*\)'
        r'(?:\s*\.toUpperCase\s*\(\s*\))?\s*;\s*const\s+(?P<p>[A-Za-z_$][\w$]*)\s*=\s*(?P=h)'
        r'\s*\.slice\s*\(\s*0\s*,\s*5\s*\)\s*;\s*const\s+(?P<s>[A-Za-z_$][\w$]*)\s*=\s*(?P=h)'
        r'\s*\.slice\s*\(\s*5\s*\)\s*;\s*const\s+(?P<r>[A-Za-z_$][\w$]*)\s*=\s*await\s+fetch\s*\('
        r'\s*`https://api\.pwnedpasswords\.com/range/\$\{(?P=p)\}`\s*\)\s*;\s*return\s*\(\s*await\s+'
        r'(?P=r)\.text\s*\(\s*\)\s*\)\s*\.includes\s*\(\s*(?P=s)\s*\)\s*;?\s*')
    positions = set()
    scopes = js_functions(source)
    if len(scopes) > MAX_HASH_SCOPES:
        raise ValueError('HIBP purpose scope budget exceeded')
    masked = re.sub(_TIMING_LITERAL, lambda match: ' ' * len(match[0]), source)
    # Native fetch plus a visible Node crypto import. Unknown imports/replaced
    # globals and parameter bindings are not an observable primitive contract.
    named_crypto = re.search(r'''\bimport\s*\{\s*createHash\s*\}\s*from\s*(['"])(?:node:)?crypto\1''', source)
    module_crypto = re.search(r'''\bimport\s+(?:\*\s+as\s+)?crypto\s+from\s*(['"])(?:node:)?crypto\1''', source)
    mutation = re.search(r'\b(?:fetch|createHash|crypto)\s*(?:=(?!=)|\+=|\+\+|\[)|\bcrypto\s*\.\s*createHash\s*=(?!=)', masked)
    imported_fetch = re.search(r'\bimport\b[^;\n]*\bfetch\b|\bfunction\s+(?:fetch|createHash)\b', masked)
    destructured = any(re.search(r'\b(?:fetch|createHash|crypto)\b', match[0]) for match in
                       re.finditer(r'\b(?:const|let|var)\s*(?:\{[^;]{0,512}\}|\[[^;]{0,512}\])', masked))
    reflection = re.search(r'\b(?:Object\.(?:defineProperty|assign)|Reflect\.set)\s*\(\s*(?:globalThis|global|window|crypto)\b'
                           r'|\b(?:globalThis|global|window)\s*\[[^;]{0,512}\]\s*=(?!=)', masked)
    if mutation or imported_fetch or destructured or reflection:
        return set()
    for scope in scopes:
        if (scope.get('complete') and scope.get('simple_params') and len(scope['params']) == 1
                and scope['params'][0] in {'password', 'passwd', 'passphrase'} and proof.fullmatch(scope['body'])):
            ancestors = [other for other in scopes if other['body_start'] <= scope['start'] < other['end']]
            if any(not parent.get('simple_params') or set(parent['params']) & {'fetch', 'createHash', 'crypto'}
                   for parent in ancestors):
                continue
            match = FAST_HASH.search(scope['body'])
            module_call = bool(re.search(r'\bcrypto\s*\.\s*createHash', scope['body']))
            primitive = module_crypto if module_call else named_crypto
            if match and primitive and primitive.start() < scope['start'] and not in_literal(source, primitive.start()):
                positions.add(scope['body_start'] + match.start())
    return positions
_TIMING_LITERAL = (r'"""(?:\\.|(?!""")[^\\])*"""'
                   r"|'''(?:\\.|(?!''')[^\\])*'''"
                   r'''|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`''')
_TIMING_ITEMS = prefiltered(_TIMING_LITERAL + r"|(?P<comparison>!==|===|!=|==)")
_CREDENTIAL_NAME = prefiltered(
    r"\b[\w$]*(?:authorization|signature|hmac|token|password|passwd|passphrase|secret|api[_-]?key)[\w$]*\b"
    r"|\bexpectedAuth\b", re.I)
MAX_COMPARISON_OPERAND = 1024


def _jwt_without_algorithms(source: str) -> bool:
    """Only this invocation's direct nonempty literal allowlist is supported evidence."""
    for match in JWT_VERIFY.finditer(source):
        if in_literal(source, match.start()):
            continue
        call = call_expression(source, match.start())
        arguments = split_arguments(call[call.find('(') + 1:-1])
        # jose jwtVerify(token,key,options), jsonwebtoken verify(token,key,options).
        options = object_properties(arguments[2]) if len(arguments) >= 3 and call.endswith(')') else None
        value = (options or {}).get('algorithms', '')
        if not value.startswith('[') or not value.endswith(']'):
            return True
        algorithms = split_arguments(value[1:-1])
        if not algorithms or not all(re.fullmatch(r'''(['"])[A-Za-z][A-Za-z0-9_-]*\1''', item)
                                     and item[1:-1].lower() != 'none' for item in algorithms):
            return True
    return False


def _comparison_operand(source: str, position: int, direction: int) -> tuple[str, bool]:
    """Read one bounded operand; syntax uncertainty never proves a safe control."""
    start, index, stack, quote = position, position, [], None
    limit = max(-1, position - MAX_COMPARISON_OPERAND) if direction < 0 else min(len(source), position + MAX_COMPARISON_OPERAND)
    opening, closing = ("([{", ")]}") if direction > 0 else (")]}", "([{")
    while (index > limit if direction < 0 else index < limit):
        char = source[index]
        if quote:
            if char == quote:
                back = index - 1
                while back >= 0 and source[back] == "\\":
                    back -= 1
                if (index - back - 1) % 2 == 0:
                    quote = None
        elif char in "\"'`":
            quote = char
        elif char in opening:
            stack.append(closing[opening.index(char)])
        elif char in closing:
            if not stack:
                break
            if stack.pop() != char:
                break
        elif not stack and char in ";\n,?:=&|!<>":
            break
        index += direction
    value = source[index + 1:start + 1] if direction < 0 else source[start:index]
    complete = not stack and quote is None and (index != limit or limit in {-1, len(source)})
    value = value.strip()
    if direction < 0:
        value = re.sub(r"^(?:return|yield|if|elif|while|assert)\s+", "", value)
    return value, complete


def _unparenthesized(value: str) -> str:
    for _ in range(16):
        if not value.startswith("(") or expression_end(value, 0, closing=")") != len(value):
            break
        value = value[1:-1].strip()
    return value


# Identifier-shaped arguments: not credentials, so hashing them weakly is not a password-hash bug.
_NON_CREDENTIAL_ARGUMENT = prefiltered(
    r"(?:^|\.)(?:id|email|userId|user_id|tenantId|tenant_id|password" + _PW_METADATA + r")$", re.I)

# A digest whose WHOLE argument is a fresh random value is a nonce/etag, not a password hash (#182,
# hardened). Anchored with fullmatch: `md5(password.toString())`, `md5(Math.random() + pw)` and
# `md5(JSON.stringify({password}))` are NOT exempt — only an argument that IS the random source.
_NONCE_ARGUMENT = prefiltered(
    r"Math\s*\.\s*random\(\s*\)(?:\s*\.\s*toString\(\s*\d*\s*\))?(?:\s*\.\s*(?:slice|substring|substr)\(\s*\d+\s*(?:,\s*\d+\s*)?\))?"
    r"|(?:uuid\s*\.\s*v4|uuidv4|(?:crypto\s*\.\s*)?randomUUID)\(\s*\)"
    r"|(?:crypto\s*\.\s*)?randomBytes\(\s*\d+\s*\)(?:\s*\.\s*toString\(\s*['\"][\w-]+['\"]\s*\))?")
_STRINGIFY_ARGUMENT = prefiltered(r"JSON\.stringify\(\s*([A-Za-z_$][\w$]*)((?:\s*\.\s*[A-Za-z_$][\w$]*)*)\s*\)")
_PASSWORDISH = prefiltered(r"pass|pwd|\bpw\b|\bpw_|credential|secret|token", re.I)


def _nonce_argument(argument: str, scope: dict) -> bool:
    """Whole-argument random source, local random-bytes binding, or outer-scope JSON value.

    `JSON.stringify(x)` is exempt only when `x` is not credential-named, not a parameter of the
    password-named function, and not bound inside it — a renamed password (`hashPassword(pw)` →
    `JSON.stringify(pw)`, or `const pw = req.body.p`) stays flagged. Unknown params never exempt.
    A simple local identifier initialized directly from `_NONCE_ARGUMENT` (e.g. a reset token
    from `randomBytes(32).toString('hex')`) with no reassignment is also a random nonce, not a
    user-chosen password.
    """
    if _NONCE_ARGUMENT.fullmatch(argument):
        return True
    ident_match = re.fullmatch(
        r"([A-Za-z_$][\w$]*)(?:\s*\.\s*toString\(\s*(?:['\"][\w-]+['\"]|\d+)?\s*\))?",
        argument,
    )
    if ident_match and ident_match.group(1) not in scope.get("params", []):
        ident = ident_match.group(1)
        body = scope.get("body", "")
        decl = re.search(
            r"\b(?:const|let|var)\s+" + re.escape(ident) + r"(?:\s*:\s*[^=;\n]+)?\s*=\s*([^;]+?)(?=;|\n(?!\s*\.)|\Z)",
            body,
        )
        if decl and _NONCE_ARGUMENT.fullmatch(decl.group(1).strip()):
            rest = body[:decl.start()] + body[decl.end():]
            if not re.search(r"(?<![\w$.])" + re.escape(ident) + r"\s*(?:=(?!=)|[-+*/%&|^]=)", rest):
                return True
    match = _STRINGIFY_ARGUMENT.fullmatch(argument)
    if not match or not scope.get("simple_params") or _PASSWORDISH.search(argument):
        return False
    root = match[1]
    if root in scope.get("params", []):
        return False
    bound = re.compile(r"(?<![\w$.])" + re.escape(root) + r"\s*=(?!=)"
                       r"|\b(?:const|let|var)\s+[^;=]*?(?<![\w$])" + re.escape(root) + r"(?![\w$])")
    return not bound.search(scope.get("body", ""))


_TOKEN_WORDS = frozenset({"token", "nonce", "code", "otp", "digest"})
_CREDENTIAL_WORDS = frozenset({
    "pass", "password", "passwd", "passphrase", "pwd", "pw",
    "credential", "credentials", "secret", "secrets",
})


def _token_digest_argument(argument: str, scope: dict) -> bool:
    """True when `argument` names a token/nonce/code/otp/digest rather than a password."""
    match = re.fullmatch(
        r"([A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*)"
        r"(?:\s*\.\s*(?:trim\(\s*\)|toString\(\s*(?:['\"][\w-]+['\"]|\d+)?\s*\)))*",
        argument,
    )
    if not match:
        return False
    segments = [seg.strip() for seg in match.group(1).split(".") if seg.strip()]
    if not segments:
        return False
    split_words = lambda s: {w.lower() for w in re.findall(r"[A-Z]+(?=[A-Z][a-z]|\b)|[A-Z]?[a-z]+|\d+", s)}
    leaf_words = split_words(segments[-1])
    if not (leaf_words & _TOKEN_WORDS):
        return False
    for seg in segments:
        if split_words(seg) & _CREDENTIAL_WORDS:
            return False
    ident_expr = segments[0] if len(segments) == 1 else ""
    if ident_expr:
        body = scope.get("body", "")
        for assign in re.finditer(
            r"(?<![\w$.])" + re.escape(ident_expr) + r"(?:\s*:\s*[^=;\n]+)?\s*=(?!=)\s*([^;\n]+)",
            body,
        ):
            if re.search(_PW + r"|\b(?:pw|credential)\b", assign.group(1), re.I):
                return False
        if re.search(r"(?:pass(?:word|wd|phrase)?|\bpwd\b|\bpw\b)\s*:\s*" + re.escape(ident_expr) + r"\b", body, re.I):
            return False
    return True


_METADATA_SUFFIXES = {"name", "type", "id", "method", "algorithm", "class", "url", "uri",
                      "path", "count", "salt", "format", "state", "required", "status", "date", "time",
                      # #242: status/kind words that name a constant or a flag, never secret bytes
                      "error", "errors", "code", "kind", "mode", "event", "action", "reason", "message",
                      "label", "field", "header", "prefix", "scheme", "policy", "strategy", "provider",
                      "enabled", "flow", "step", "screen", "page", "route", "view"}
# A size/emptiness call (`token.length()`, `tokens.size()`, `apiKey.isBlank()`) is metadata.
_METADATA_CALLS = {"length", "size", "isEmpty", "isBlank", "count", "hashCode", "getClass"}


def _metadata_operand(value: str) -> bool:
    """Name heuristic for a simple metadata value, never a compound secret expression."""
    value = _unparenthesized(value)
    call = re.fullmatch(r"([A-Za-z_$][\w$]*(?:\s*[?!]?\.\s*[A-Za-z_$][\w$]*)*)\s*\.\s*(\w+)\s*\(\s*\)", value)
    if call and call[2] in _METADATA_CALLS:
        return True
    if not re.fullmatch(r"[A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*", value):
        return False
    leaf = value.rsplit(".", 1)[-1].strip()
    if "." in value and leaf in {"length", "size", "byteLength", "type"}:
        return True
    # Require actual snake/camel token boundaries: `secretValid` is not `secret_id`.
    normalized = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", leaf)
    parts = normalized.lower().split("_")
    return (len(parts) > 1 and parts[-1] in _METADATA_SUFFIXES
            and bool(_CREDENTIAL_NAME.search("_".join(parts[:-1]))))


def _credential_operand(value: str) -> bool:
    # Literal words in arbitrary message strings aren't credential variables.
    if _metadata_operand(value):
        return False
    bare = re.sub(_TIMING_LITERAL, "''", value)
    if _CREDENTIAL_NAME.search(bare):
        return True
    for match in re.finditer(r'''(?:\[\s*|\.(?:get|header)\s*\(\s*)(['"])([^'"\\]+)\1''', value):
        if _CREDENTIAL_NAME.search(match[2]):
            return True
    return False


# Languages whose `null`/`nil` is a keyword, so `token == null` can only be a presence check (#242).
_NULL_KEYWORD = {".java", ".kt", ".kts", ".cs", ".groovy", ".scala", ".php", ".dart",
                 ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts"}
_NIL_KEYWORD = {".swift", ".rb", ".go", ".lua"}


def _presence_literal(value: str, suffix: str) -> bool:
    value = _unparenthesized(value)
    if value in {"''", '""', '0', '"0"', "'0'"}:
        return True
    if suffix == ".py":
        return value in {"None", "True", "False"}
    if suffix in _NIL_KEYWORD:
        # Swift/Ruby/Go conditions have no parentheses: `token == nil { return }` reads the block too.
        return bool(re.fullmatch(r"(?:nil|true|false)(?:\s*\{[\s\S]*)?", value))
    if suffix in _NULL_KEYWORD:
        return value in {"null", "true", "false"}
    return False


def _constant_operand(value: str) -> bool:
    """`Result.DEAD_TOKEN` / `TokenStatus.EXPIRED`: an enum member or a status constant on a type.

    Only used when the OTHER operand is not credential-shaped. A holder of configuration or secrets
    (`process.env.API_KEY`, `Config.API_SECRET`, `settings.TOKEN`) is never a constant here, and a
    bare UPPER_SNAKE name is left to the metadata-suffix rule (`AUTH_TOKEN_INVALID_ERROR`), since
    `const API_SECRET = ...` is exactly what a real comparison uses.
    """
    value = _unparenthesized(value)
    match = re.fullmatch(r"((?:[A-Za-z_$][\w$]*\s*\.\s*)*[A-Z][A-Za-z0-9]*)\s*\.\s*[A-Z][A-Z0-9_]*", value)
    if not match:
        return False
    return not re.search(r"env|config|setting|secret|propert|credential|keys?\b|vault|options", match[1], re.I)


def _char_comparison(left: str, right: str) -> bool:
    """`token.charAt(0) == 'B'`: one character against a char literal."""
    for one, other in ((left, right), (right, left)):
        if (re.search(r"\.\s*charAt\s*\([^()]*\)$", _unparenthesized(one))
                and re.fullmatch(r"'(?:\\.|[^'\\])'", _unparenthesized(other))):
            return True
    return False


def _typeof_operand(value: str, suffix: str) -> bool:
    if suffix not in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts"}:
        return False
    value = _unparenthesized(value)
    # `undefined` is a shadowable JavaScript identifier, unlike these literals.
    # Only a simple typeof operand is a type check; concatenation stays unknown.
    kind = re.match(r"typeof\b\s*", value)
    if kind:
        target = _unparenthesized(value[kind.end():].strip())
        return bool(re.fullmatch(r'''[\w$]+(?:\s*\.\s*[\w$]+|\s*\[\s*(?:[\w$]+|'[^'\\]*'|"[^"\\]*")\s*\])*''', target))
    return False


def _type_comparison(left: str, right: str, suffix: str) -> bool:
    def label(value):
        value = _unparenthesized(value)
        return (len(value) >= 2 and value[0] in "\"'" and value[-1] == value[0]
                and value[1:-1] in {"undefined", "object", "boolean", "number", "bigint", "string", "symbol", "function"})
    left_type, right_type = _typeof_operand(left, suffix), _typeof_operand(right, suffix)
    return ((left_type and (label(right) or right_type))
            or (right_type and label(left)))


def _interpolated_comparison(literal: str, suffix: str, depth: int, *, python: bool = False) -> dict | None:
    """Inspect bounded interpolation expressions, never ordinary string contents."""
    position = 1
    while position < len(literal) - 1:
        start = literal.find("{" if python else "${", position)
        if start < 0:
            break
        back = start - 1
        while back >= 0 and literal[back] == "\\":
            back -= 1
        escaped = (start - back - 1) % 2 == 1
        if (python and literal.startswith("{{", start)) or (not python and escaped):
            position = start + 2
            continue
        opening = start if python else start + 1
        end = expression_end(literal, opening, closing="}")
        payload = literal[opening + 1:end - 1]
        bounded = end <= opening or literal[end - 1:end] != "}" or depth >= 4
        if bounded:
            payload = literal[opening + 1:end]
            if _CREDENTIAL_NAME.search(payload) and re.search(r"!==|===|!=|==", payload):
                return {"line": literal.count("\n", 0, opening) + 1,
                        "operator": "unresolved", "control_scope": "interpolation analysis limit; credential comparison unverified"}
        else:
            row = _timing_comparison(payload, suffix, depth + 1)
            if row:
                row["line"] += literal.count("\n", 0, opening)
                return row
        position = max(end, start + 1)
    return None


_REPLACE_CALL = prefiltered(r"\.\s*replace(?:All)?\s*\(\s*/")
_CALLBACK_HEAD = prefiltered(r"\s*,\s*(?:async\s+)?(?:function\b\s*[\w$]*\s*)?\(([^()]*)\)\s*(?:=>)?\s*")
_JS_SUFFIXES = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts"}


def _regex_literal_end(source: str, slash: int) -> int:
    """Index just past `/body/flags` starting at `slash`, or -1 when the literal is not closed."""
    index, in_class = slash + 1, False
    while index < len(source) and source[index] != "\n":
        char = source[index]
        if char == "\\":
            index += 2
            continue
        if char == "[":
            in_class = True
        elif char == "]":
            in_class = False
        elif char == "/" and not in_class:
            index += 1
            while index < len(source) and source[index].isalpha():
                index += 1
            return index
        index += 1
    return -1


def _alternation_members(body: str) -> set:
    """Plain-word alternatives of every capture group in a regex body: `(name|stage)` -> both."""
    members = set()
    for group in re.finditer(r"(?<!\\)\((?!\?)((?:\\.|[^()\\])*)\)", body):
        for item in group[1].split("|"):
            if re.fullmatch(r"[\w$-]{1,64}", item):
                members.add(item)
    return members


def _public_capture_sites(source: str) -> list:
    """(start, end, parameters, members) for each `.replace(/re/, (m, g1, …) => …)` callback.

    A non-first callback parameter holds a capture group of a regex written in the same call, so
    when the regex enumerates its values with an alternation (`/\\{(name|stage)\\}/`) the parameter
    can only ever be one of those public words. Comparing it to one of them leaks nothing secret:
    this is template-placeholder dispatch, not secret-byte equality (#219).
    """
    sites = []
    for call in _REPLACE_CALL.finditer(source):
        slash = call.end() - 1
        end_regex = _regex_literal_end(source, slash)
        if end_regex < 0:
            continue
        body = source[slash + 1:source.rfind("/", slash + 1, end_regex)]
        members = _alternation_members(body)
        head = _CALLBACK_HEAD.match(source, end_regex)
        if not members or not head:
            continue
        params = [item.strip() for item in head[1].split(",")]
        if len(params) < 2 or not all(re.fullmatch(r"[A-Za-z_$][\w$]*", item) for item in params):
            continue
        opening = source.rfind("(", 0, slash)
        masked = source[:slash] + " " * (end_regex - slash) + source[end_regex:]
        end = expression_end(masked, opening, closing=")")
        if end <= head.end() or masked[end - 1:end] != ")":
            continue
        callback = source[head.end():end - 1]
        stable = {name for name in params[1:]
                  if not re.search(r"(?<![\w$.])" + re.escape(name) + r"\s*(?:=(?!=)|\+\+|--|[-+*/%&|^]=)"
                                   r"|\b(?:const|let|var)\s+[^;=]*?(?<![\w$])" + re.escape(name) + r"(?![\w$])",
                                   callback)}
        if stable:
            sites.append((head.end(), end, stable, members))
    return sites


def _public_capture_comparison(left: str, right: str, position: int, sites: list) -> bool:
    for start, end, params, members in sites:
        if not start <= position < end:
            continue
        for name, other in ((left, right), (right, left)):
            other = _unparenthesized(other)
            if (_unparenthesized(name) in params and len(other) >= 2 and other[0] in "\"'"
                    and other[-1] == other[0] and other[1:-1] in members):
                return True
    return False


def _timing_comparison(source: str, suffix: str, _depth: int = 0) -> dict | None:
    """Equality-site hints only; a helper elsewhere cannot certify this comparison."""
    if not _CREDENTIAL_NAME.search(source):
        return None
    capture_sites = None
    for match in _TIMING_ITEMS.finditer(source):
        if match.group("comparison") is None:
            python = suffix == ".py" and bool(re.search(r"(?:^|\W)(?:[rR]?[fF]|[fF][rR])$", source[max(0, match.start()-3):match.start()]))
            if match[0].startswith("`") or python:
                row = _interpolated_comparison(match[0], suffix, _depth, python=python)
                if row:
                    row["line"] += source.count("\n", 0, match.start())
                    return row
            continue
        left, left_complete = _comparison_operand(source, match.start() - 1, -1)
        right, right_complete = _comparison_operand(source, match.end(), 1)
        left_credential, right_credential = _credential_operand(left), _credential_operand(right)
        if not (left_credential or right_credential):
            continue
        if left_complete and right_complete and (_presence_literal(left, suffix) or _presence_literal(right, suffix)
                                                 or _type_comparison(left, right, suffix)
                                                 or _char_comparison(left, right)):
            continue
        if left_complete and right_complete and (
                (left_credential and not right_credential and _constant_operand(left))
                or (right_credential and not left_credential and _constant_operand(right))):
            continue
        if left_complete and right_complete and suffix in _JS_SUFFIXES:
            if capture_sites is None:
                capture_sites = _public_capture_sites(source)
            if _public_capture_comparison(left, right, match.start(), capture_sites):
                continue
        return {"line": source.count("\n", 0, match.start()) + 1,
                "operator": match.group("comparison"),
                "control_scope": "bounded equality operands; credential purpose and runtime timing unverified; JavaScript regex literals are unresolved"}
    return None


class CryptoUsageExtractor(Extractor):
    name = "crypto_usage"
    category = "crypto"

    def extract(self, ctx: RepoContext, facts: dict) -> dict:
        findings: list = []
        seen: set = set()
        hash_errors = []
        hash_bytes = 0

        def add(sev, kind, attack, rel, detail, evidence=None):
            if (kind, rel) in seen:
                return
            seen.add((kind, rel))
            findings.append({"severity": sev, "kind": kind, "attack_class": attack,
                             "file": rel, "detail": detail, **(evidence or {})})

        for _p, rel, text in ctx.iter_code():
            if is_test_file(rel):
                continue
            source = without_comments(text, _p.suffix)
            hibp, principal = set(), False
            if PRINCIPAL_HASH.search(source) or (FAST_HASH.search(source) and 'api.pwnedpasswords.com' in source):
                hash_bytes += len(source.encode('utf-8'))
                try:
                    if hash_bytes > MAX_HASH_TOTAL_BYTES:
                        raise ValueError('Hash-purpose aggregate source budget exceeded')
                    principal = _principal_hash_use(source, _p.suffix.lower())
                    if _p.suffix.lower() in {'.js', '.ts', '.mjs', '.cjs', '.jsx', '.tsx'}:
                        hibp = _hibp_digest_positions(source)
                except ValueError as error:
                    if len(hash_errors) < 50:
                        hash_errors.append({'file': rel, 'detail': str(error)})
            # PKCE elsewhere cannot excuse an explicit password-fed digest. For a
            # renamed input, require the password helper's own bounded scope;
            # unrelated strong KDF imports/calls likewise cannot protect it.
            weak = any(not in_literal(source, match.start()) and match.start() not in hibp
                       for match in WEAK_PW_HASH.finditer(source))
            for scope in js_functions(source):
                if not scope.get("complete", True) and PW_CONTEXT.search(scope["name"]):
                    if FAST_HASH.search(source[scope["body_start"]:scope["end"]-1]):
                        weak = True
                    continue
                if PW_CONTEXT.search(scope["name"]) and FAST_HASH.search(scope["body"]):
                    body = scope["body"]
                    for match in FAST_HASH.finditer(body):
                        if in_literal(body, match.start()):
                            continue
                        if scope['body_start'] + match.start() in hibp:
                            continue
                        # Only the actual verifier-fed digest is a PKCE exception.
                        opening = body.find("(", match.start())
                        end = expression_end(body, opening, closing=")") if opening >= 0 else match.end()
                        update = re.match(r"\s*\.\s*update\s*\(", body[end:])
                        argument = ""
                        if update:
                            arg_start = end + update.end()
                            arg_end = expression_end(body, arg_start-1, closing=")")
                            argument = body[arg_start:arg_end-1].strip()
                        # A PKCE verifier is hashed by design, and an identifier is not a
                        # credential: `md5(user.id)` inside a password-ish function is a cache key,
                        # not a password hash. Hashing an identifier to MINT a token is a different
                        # bug (predictable token), not this one, so it is skipped here rather than
                        # reported under a class that would misdescribe it.
                        # These arguments CONTRIBUTE NOTHING; they must not clear a weak hash found
                        # earlier in the same function. Assigning False here instead let a later
                        # PKCE/identifier hash clobber a real `md5(password)` above it —
                        # test_pkce_exception_belongs_only_to_its_own_hash_argument catches exactly
                        # that, and the exception belongs to its own argument, not to the function.
                        if argument not in {"codeVerifier", "code_verifier"} \
                                and not _NON_CREDENTIAL_ARGUMENT.search(argument) \
                                and not _nonce_argument(argument, scope) \
                                and not _token_digest_argument(argument, scope):
                            weak = True
            if weak:
                add("HIGH", "weak-password-hash", "weak-password-hash", rel,
                    "A password appears to be hashed/verified with a FAST, unsalted digest "
                    "(SHA-256/SHA-1/MD5). These are GPU-crackable at billions/sec and rainbow-tableable "
                    "with no per-credential salt (CWE-916/759). Use a memory-hard KDF — argon2id / scrypt "
                    "/ bcrypt — with a random per-password salt. Never commit credential material to source.")
            if _jwt_without_algorithms(source):
                add("LOW", "jwt-verify-no-algorithms", "jwt-verify-options", rel,
                    "A JWT verify call doesn't pin an `algorithms` allowlist. Safe TODAY only if the key is "
                    "symmetric (the library constrains it to HMAC) — but it silently re-opens alg-confusion / "
                    "alg:none the moment the verifier is migrated to an asymmetric/JWKS key (CWE-347). Pass an "
                    "explicit `algorithms: ['HS256']` (and issuer/audience) so the guarantee is in the code.")
            # #242: browser code holds no server secret — `password === confirmPassword` in a form or a
            # client-side token-state check has no timing side channel an attacker could measure.
            browser = not server_file(rel, source, is_client_file(rel, source))
            timing = None if browser else _timing_comparison(source, _p.suffix.lower())
            if timing:
                add("LOW", "timing-unsafe-compare", "timing-unsafe-compare", rel,
                    "A credential-shaped value is compared with raw equality/inequality. Review whether "
                    "this compares an attacker-supplied credential against a secret and whether observable "
                    "timing matters (CWE-208); source syntax alone does not prove an exploitable side channel. "
                    "Use an appropriate constant-time comparison for secret bytes, with compatible types and "
                    "lengths, and review the surrounding code. A timing-safe helper elsewhere does not protect "
                    "this operation. Nonempty literals and unresolved JavaScript undefined remain review leads.", timing)
            if principal:
                add("LOW", "predictable-principal", "predictable-principal", rel,
                    "A security principal (tenant/user id) appears to be derived as a public, keyless hash of "
                    "an identity field (e.g. `sha256(email)`), so anyone who knows the email can recompute the "
                    "victim's exact id (CWE-330/340). The id's secrecy adds zero defense in depth. Use an opaque "
                    "server-assigned random id, or HMAC the mapping under a server secret; verify the resolved "
                    "row owns the session before honoring a client-supplied id.")

        by_sev: dict = {}
        for f in findings:
            by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
        return {"findings": findings, "by_severity": by_sev,
                **({'error': 'Hash-purpose source analysis incomplete; see hash_flow.errors'} if hash_errors else {}),
                'hash_flow': {'errors': hash_errors, 'source_bytes': hash_bytes,
                              'limits': {'source_bytes_per_file': MAX_HASH_SOURCE, 'source_bytes_total': MAX_HASH_TOTAL_BYTES,
                                         'scopes_per_file': MAX_HASH_SCOPES, 'events_per_file': MAX_HASH_EVENTS},
                              'limitations': ['Local supported assignments only; aliases, loops and cross-function flow remain unverified.',
                                              'Hash purpose is not principal secrecy reliance or correct breach-screening proof.']},
                "note": (f"{len(findings)} crypto-usage lead(s) — algorithm choice + verify-option correctness "
                         "(beyond the secret-leak scanners). Verify each: is the hashed value really a password, "
                         "is the JWT key symmetric, is the hashed id used as an authz principal?")
                        if findings else "No weak-hash / unpinned-verify / predictable-principal crypto tells found."}
