"""#274: a security check runs a regex on serialized text that the consumer parses afterwards."""
import unittest

from _jvm_repo import TempRepo

SERVICE = """package com.acme.workflow;
import com.fasterxml.jackson.databind.*;
import java.util.*;
import java.util.regex.*;
class ApprovalService {
    private static final Pattern REF = Pattern.compile("\\\\$\\\\{cred:([a-z0-9_-]+)\\\\}");
    private final ObjectMapper mapper = new ObjectMapper();
    String sign(String rawJson) {
        Set<String> refs = new TreeSet<>();
        Matcher m = REF.matcher(rawJson);
        while (m.find()) refs.add(m.group(1));
        return hmac(String.join(",", refs));
    }
    Object run(String rawJson, String approvedSig) throws Exception {
        if (!sign(rawJson).equals(approvedSig)) { throw new SecurityException("credential set changed"); }
        JsonNode node = mapper.readTree(rawJson);
        return resolveAndSend(node);
    }
}
"""


class CanonicalizationTests(TempRepo):
    def hits(self):
        return [r for r in self.ledger() if r.get("attack_class") == "canonicalization-mismatch"]

    def test_sign_then_parse_is_flagged_and_high_for_credential_refs(self):
        self.pom()
        self.write("src/main/java/com/acme/workflow/ApprovalService.java", SERVICE)
        rows = self.hits()
        self.assertEqual([(r["severity"], r["confidence"]) for r in rows], [("HIGH", "LOW")])

    def test_parsing_first_is_clean(self):
        self.pom()
        self.write("src/main/java/com/acme/workflow/ApprovalService.java", """package com.acme.workflow;
import com.fasterxml.jackson.databind.*;
class ApprovalService {
    private final ObjectMapper mapper = new ObjectMapper();
    String sign(String rawJson) throws Exception {
        JsonNode node = mapper.readTree(rawJson);
        java.util.regex.Matcher m = java.util.regex.Pattern.compile("x").matcher(node.toString());
        return hmac(m.group());
    }
}
""")
        self.assertEqual(self.hits(), [])

    def test_regex_over_a_value_that_is_never_parsed_is_clean(self):
        self.pom()
        self.write("src/main/java/com/acme/workflow/Validator.java", """package com.acme.workflow;
class Validator {
    boolean validate(String name) { return java.util.regex.Pattern.compile("[a-z]+").matcher(name).matches(); }
}
""")
        self.assertEqual(self.hits(), [])

    def test_python_check_then_json_loads(self):
        self.write("app/approve.py", "import re, json\n\ndef verify(raw):\n    refs = re.findall(r'\\$\\{cred:([a-z]+)\\}', raw)\n"
                                     "    sig = sign(refs)\n    data = json.loads(raw)\n    return data, sig\n")
        self.assertEqual(len(self.hits()), 1)

    def test_check_in_one_function_parse_in_its_caller(self):
        self.pom()
        self.write("src/main/java/com/acme/workflow/Approvals.java", """package com.acme.workflow;
import com.fasterxml.jackson.databind.*;
class Approvals {
    private final ObjectMapper mapper = new ObjectMapper();
    boolean validate(String body) { return java.util.regex.Pattern.compile("cred").matcher(body).find(); }
    Object run(String body) throws Exception {
        if (!validate(body)) throw new SecurityException();
        return mapper.readTree(body);
    }
}
""")
        self.assertEqual(len(self.hits()), 1)


if __name__ == "__main__":
    unittest.main()
