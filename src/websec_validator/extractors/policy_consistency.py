"""Password-policy consistency extractor — cross-route drift (REF-PENTEST #6).

The finding the pen test caught: one route (`change-password`) enforced 5 character classes
(min length + upper + lower + digit + special) while sibling routes (`createUser`, `updateProfile`)
enforced only a weak subset. No single-rule scanner finds this — the bug is *relative*: a strong
policy in one place proves the weaker siblings are a regression, not an intentional design.

So we fingerprint the {min, upper, lower, digit, special} requirement set of every password-
validating block and flag any block whose set is a STRICT SUBSET of the strongest block found.
That subset comparison is the load-bearing logic a per-file linter structurally cannot express.

Honest scope (matches the case study caveat): this targets the field-report drift shape — co-locatable
Zod/Joi/yup/express-validator/class-validator blocks on a `password`-named field with lookahead-
required classes (`(?=.*[A-Z])`) or explicit min*/isStrongPassword options. A policy centralized
behind a helper, or expressed as an allowed-char set rather than a requirement, degrades it. It
catches that field-report regression well; it is NOT a general "is this policy strong" oracle.
"""

from __future__ import annotations

import re

from .base import Extractor, RepoContext
from .prefilter import prefiltered

PW_FIELD = prefiltered(r"\b(?:password|passwd|pwd|newPassword|new_password|currentPassword)\b", re.I)
# a window only counts as a *policy* block if it actually validates (not just references the field)
VALIDATION_SIGNAL = prefiltered(
    r"\.min\(|minLength|\.matches\(|\.regex\(|\.pattern\(|RegExp|isStrongPassword|@MinLength|@Matches"
    r"|\.length\s*[<>=]|\bjoi\b|\bzod\b|\byup\b|z\.string|Joi\.|express-validator|body\(|check\(", re.I)

# character-class REQUIREMENT signals. Lookahead `(?=.*[A-Z])` is the canonical "require this class"
# idiom and is unambiguous; we also read express-validator option counts and explicit min length.
_LA = r"\(\?=[^)]{0,40}"
_RE_MIN = prefiltered(r"\.min\(\s*(\d{1,3})|minLength\s*[:=]\s*(\d{1,3})|@MinLength\(\s*(\d{1,3})"
                     r"|\.length\s*>=?\s*(\d{1,3})|\{\s*(\d{1,3})\s*,")
# The char-class branch must be case-SENSITIVE: under re.I a literal `A-Z` also matches `a-z`, so a
# lowercase-only rule `(?=.*[a-z])` was mis-counted as ALSO requiring uppercase — inflating the class
# set and masking real drift (a lower-only sibling looked equal to an upper+lower policy). `(?-i:...)`
# locally disables re.I for just the range token; the keyword branches keep re.I for casing tolerance.
# Char-class REQUIREMENT signals — a lookahead `(?=.*[A-Z])` or an express-validator/zod option.
# NB: a BARE regex-literal `/[A-Z]/` was tried (to parse imperative `[...].filter(re=>re.test(pw))`
# refinements) but reverted — those literals appear in non-password validation everywhere and inflated
# the class set, manufacturing false cross-route DRIFT (a real Next.js app password-policy 2→10). Not worth ~2 FPs.
_RE_UPPER = prefiltered(_LA + r"\[[^\]]*(?-i:A-Z)|minUppercase\s*:\s*[1-9]|requireUppercase\s*[:=]\s*true", re.I)
_RE_LOWER = prefiltered(_LA + r"\[[^\]]*(?-i:a-z)|minLowercase\s*:\s*[1-9]|requireLowercase\s*[:=]\s*true", re.I)
_RE_DIGIT = prefiltered(_LA + r"(?:\\d|\[[^\]]*0-9)|minNumbers\s*:\s*[1-9]|requireDigit\s*[:=]\s*true", re.I)
_RE_SPECIAL = prefiltered(_LA + r"(?:\\W|\[\^[A-Za-z0-9\\w]|\[[^\]]*[!@#$%^&*])|minSymbols\s*:\s*[1-9]"
                         r"|require[_]?Symbol", re.I)
_RE_STRONG = prefiltered(r"isStrongPassword", re.I)

_ALL = ("min", "upper", "lower", "digit", "special")

# Password REUSE / history — a DIFFERENT control from complexity (REF-PENTEST #6, which we initially
# misread as complexity). A set-password path that hashes a new password with no comparison to the
# current / previous hashes lets a user re-set the same password. Signals:
HASH_NEW = prefiltered(r"bcrypt(?:js)?\.hash|argon2\.hash|\bscrypt\b|pbkdf2|hashPassword\(|\.setPassword\(", re.I)
REUSE_CHECK = prefiltered(r"isPasswordReused|passwordHistory|password_history|previousPasswords|prior[_-]?hashes"
                         r"|bcrypt(?:js)?\.compare[\s\S]{0,200}?(?:history|previous|current|old)", re.I)
PW_HASH_FIELD = prefiltered(r"\b(?:passwordHash|password_hash|hashedPassword|pwdHash|passwordDigest)\b")
PW_HISTORY_FIELD = prefiltered(r"\b(?:passwordHistory|password_history|previousPasswords|passwordHistoryHashes|priorPasswords)\b")
SET_PW_CTX = prefiltered(r"changePassword|updatePassword|setPassword|resetPassword|updateProfile|adminUpdate"
                        r"|set[_-]?password|change[_-]?password", re.I)


def _classes(window: str) -> set:
    """The character-class requirement set enforced in one validation window."""
    if _RE_STRONG.search(window):
        return set(_ALL)                       # express-validator default: all 5 classes
    s = set()
    if _RE_MIN.search(window):
        s.add("min")
    if _RE_UPPER.search(window):
        s.add("upper")
    if _RE_LOWER.search(window):
        s.add("lower")
    if _RE_DIGIT.search(window):
        s.add("digit")
    if _RE_SPECIAL.search(window):
        s.add("special")
    return s


class PolicyConsistencyExtractor(Extractor):
    name = "password_policy"
    category = "authn"
    reads_whole_tree = True

    def extract(self, ctx: RepoContext, facts: dict) -> dict:
        blocks = []        # (file, frozenset(classes))
        seen = set()
        hashes = reuse_check = set_ctx = model_pwhash = model_history = False
        for _p, rel, text in ctx.iter_code():
            # Reuse signals live in camelCase compounds (changePassword/passwordHash) that PW_FIELD's
            # \bword\b boundaries miss — so track them on a cheap substring pre-check, NOT behind the
            # complexity gate below (that bug initially made the reuse check silently never fire).
            low = text.lower()
            if "password" in low or "bcrypt" in low or "argon2" in low or "scrypt" in low or "pbkdf2" in low:
                if HASH_NEW.search(text):
                    hashes = True
                if REUSE_CHECK.search(text):
                    reuse_check = True
                if SET_PW_CTX.search(text):
                    set_ctx = True
                if PW_HASH_FIELD.search(text):
                    model_pwhash = True
                if PW_HISTORY_FIELD.search(text):
                    model_history = True
            if not PW_FIELD.search(text):
                continue
            # FORWARD-only window, capped at the next password field — validation follows the field
            # name in Zod/Joi/express-validator (`password: z.string().min()…`), so reading backward (or
            # past a sibling) would bleed an adjacent validator's classes and mask the drift. (Trade-off:
            # class-validator decorators written BEFORE the field aren't captured — a noted gap.)
            positions = [mm.start() for mm in PW_FIELD.finditer(text)]
            for i, pos in enumerate(positions):
                nxt = positions[i + 1] if i + 1 < len(positions) else len(text)
                window = text[pos: min(pos + 320, nxt)]
                if not VALIDATION_SIGNAL.search(window):
                    continue
                cls = _classes(window)
                if not cls:
                    continue
                key = (rel, frozenset(cls))
                if key in seen:
                    continue
                seen.add(key)
                blocks.append({"file": rel, "classes": sorted(cls, key=_ALL.index)})
                if len(blocks) >= 40:
                    break

        drift, strongest = [], []
        weak_policy = None
        distinct = {frozenset(b["classes"]) for b in blocks}
        if len(blocks) >= 2 and len(distinct) >= 2:
            smax = max((frozenset(b["classes"]) for b in blocks), key=len)
            strongest = sorted(smax, key=_ALL.index)
            if len(smax) >= 3:                 # there IS a real policy to be inconsistent with
                for b in blocks:
                    cs = frozenset(b["classes"])
                    if cs < smax:              # STRICT subset → weaker sibling = regression
                        drift.append({"file": b["file"], "enforces": b["classes"],
                                      "strongest_enforces": strongest})
        elif blocks:
            smax = max((frozenset(b["classes"]) for b in blocks), key=len)
            strongest = sorted(smax, key=_ALL.index)
            if len(smax) < 3:
                weak_policy = strongest

        # Password REUSE / history (#6) — the DIFFERENT control: a set-password path that hashes a new
        # password with no reuse comparison, and/or a passwordHash model with no history field, lets a
        # user re-set the same/old password. (Complexity is the drift check above; this is reuse.)
        reuse_gap = bool(hashes and (set_ctx or model_pwhash) and not reuse_check and not model_history)
        password_reuse = {
            "hashes_passwords": hashes, "has_set_password_path": set_ctx,
            "has_reuse_check": reuse_check, "model_has_passwordHash": model_pwhash,
            "model_has_history": model_history, "gap": reuse_gap,
        }

        return {
            "password_blocks": blocks[:20],
            "strongest_policy": strongest,
            "drift": drift,                    # MEDIUM in findings.py — inconsistent siblings (#6)
            "weak_policy": weak_policy,        # LOW — uniformly weak, no strong sibling to compare
            "password_reuse": password_reuse,  # MEDIUM — no reuse/history control on set-password (#6)
            "consistent": not drift,
            "note": ("Password-policy DRIFT: a sibling route enforces fewer character classes than the "
                     "strongest one found — align them (a field-report regression). " if drift else
                     "" if not blocks else
                     "Single/uniform password policy detected; no cross-route drift. ")
                    + "Heuristic over Zod/Joi/express-validator lookahead-required classes — verify against "
                      "the actual validators; a helper-centralized policy can hide here.",
        }
