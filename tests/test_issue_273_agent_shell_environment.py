"""#273: an agent shell tool that runs a model-chosen command with the server environment."""
import unittest

from _jvm_repo import TempRepo

TOOL = """package com.acme.agent;
import java.util.Set;
class ShellTool {
    private static final Set<String> ALLOWED = Set.of("ls", "cat", "echo", "grep", "head");
    /** Called by the agent runtime; cmd is chosen by the model. */
    String run(String cmd) throws Exception {
        String first = cmd.trim().split("\\\\s+")[0];
        if (!ALLOWED.contains(first) || cmd.contains("$(") || cmd.contains("`")) { return "blocked"; }
        %s
        return new String(p.getInputStream().readAllBytes());
    }
}
"""
START = 'Process p = new ProcessBuilder("/bin/sh", "-c", cmd).redirectErrorStream(true).start();'


class AgentShellTests(TempRepo):
    def hits(self):
        return [r for r in self.ledger() if r.get("attack_class") == "agent-shell-environment"]

    def test_inherited_environment_is_high_and_names_the_weak_guard(self):
        self.pom()
        self.write("src/main/java/com/acme/agent/ShellTool.java", TOOL % START)
        rows = self.hits()
        self.assertEqual([r["severity"] for r in rows], ["HIGH"])
        detail = rows[0]["evidence"][0]["detail"]
        self.assertIn("first word", detail)
        self.assertIn("$VAR", detail)

    def test_cleared_environment_is_clean(self):
        self.pom()
        self.write("src/main/java/com/acme/agent/ShellTool.java", TOOL % (
            'ProcessBuilder b = new ProcessBuilder("/bin/sh", "-c", cmd);\n        b.environment().clear();\n        Process p = b.start();'))
        self.assertEqual(self.hits(), [])

    def test_credentials_in_the_environment_make_it_critical(self):
        self.pom()
        self.write("src/main/java/com/acme/agent/ShellTool.java", TOOL % START)
        self.write("docker-compose.yml", "services:\n  app:\n    environment:\n      DB_PASSWORD: secret\n")
        self.write("src/main/resources/application.properties", "spring.datasource.password=${SPRING_DATASOURCE_PASSWORD}\n")
        self.assertEqual([r["severity"] for r in self.hits()], ["CRITICAL"])

    def test_not_an_agent_file_is_ignored(self):
        self.pom()
        self.write("src/main/java/com/acme/ops/ShellRunner.java",
                   (TOOL % START).replace("com.acme.agent", "com.acme.ops").replace("ShellTool", "ShellRunner"))
        self.assertEqual(self.hits(), [])

    def test_node_exec_with_default_env(self):
        self.write("src/agent/shell.js", "const { exec } = require('child_process');\n"
                                         "// agent tool: command chosen by the llm\n"
                                         "function runShell(cmd) { return new Promise(r => exec(cmd, (e, out) => r(out))); }\n")
        self.assertEqual(len(self.hits()), 1)

    def test_node_exec_with_explicit_env_is_clean(self):
        self.write("src/agent/shell.js", "const { exec } = require('child_process');\n// agent tool: command chosen by the llm\n"
                                         "function runShell(cmd) { return new Promise(r => exec(cmd, { env: { PATH: '/usr/bin' }, cwd: '/tmp/box' }, (e, o) => r(o))); }\n")
        self.assertEqual(self.hits(), [])

    def test_python_shell_true(self):
        self.write("agent/tools.py", "import subprocess\n# llm tool\ndef run_shell(command):\n    return subprocess.run(command, shell=True, capture_output=True).stdout\n")
        self.assertEqual(len(self.hits()), 1)


if __name__ == "__main__":
    unittest.main()
