#!/usr/bin/env python3
"""Generate a deterministic large monorepo for scan-time benchmarks (standard library only).

    python3 scripts/generate-large-repo.py DEST [--scale 1.0]

At scale 1.0 the tree has more than 11,000 files and about 90 MB of source, with the shape of a real
Spring Boot monorepo: 20 services that share one security library from another folder, a web front
end, Python jobs, SQL migrations and Capacitor shells. DEST becomes a git repository with two
commits: `main`, and `change`, a pull request that touches 30 files.

Seeded, so a benchmark can prove that no real finding was lost: one service is open (`permitAll`), one service has no Spring Security at all, and one
changed controller concatenates a request parameter into SQL.
"""
from __future__ import annotations

import argparse
import random
import subprocess
import sys
from pathlib import Path

SERVICES = 20
OPEN_SERVICE, BARE_SERVICE = 18, 19     # permitAll chain; no Spring Security dependency
WORDS = ("order invoice ledger account customer payment shipment catalog price stock quote contract policy claim "
         "region branch device session report audit event ticket plan usage meter batch route vendor").split()

LIB_POM = """<project><modelVersion>4.0.0</modelVersion><groupId>com.acme</groupId>
<artifactId>platform-security</artifactId><version>1</version><dependencies><dependency>
<groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-security</artifactId></dependency></dependencies></project>
"""
LIB_CHAIN = """package com.acme.security;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;

@AutoConfiguration
public class PlatformSecurityAutoConfiguration {
    @Bean
    SecurityFilterChain platformChain(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(auth -> auth
            .requestMatchers("/actuator/health").permitAll()
            .anyRequest().authenticated());
        return http.build();
    }
}
"""
OPEN_CHAIN = """package com.acme.svc{n:02d};
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
public class OpenSecurityConfig {{
    @Bean
    SecurityFilterChain chain(HttpSecurity http) throws Exception {{
        http.authorizeHttpRequests(auth -> auth.anyRequest().permitAll());
        return http.build();
    }}
}}
"""


def service_pom(n: int) -> str:
    dep = "" if n == BARE_SERVICE else ("<dependency><groupId>com.acme</groupId><artifactId>platform-security</artifactId>"
                                        "<version>1</version></dependency>")
    if n == OPEN_SERVICE:
        dep = ("<dependency><groupId>org.springframework.boot</groupId>"
               "<artifactId>spring-boot-starter-security</artifactId></dependency>")
    return (f"<project><modelVersion>4.0.0</modelVersion><groupId>com.acme</groupId><artifactId>svc-{n:02d}</artifactId>"
            "<version>1</version><dependencies><dependency><groupId>org.springframework.boot</groupId>"
            f"<artifactId>spring-boot-starter-web</artifactId></dependency>{dep}</dependencies></project>\n")


def java_filler(rng: random.Random, methods: int) -> str:
    out = []
    for i in range(methods):
        a, b, c = rng.choice(WORDS), rng.choice(WORDS), rng.randrange(1000)
        out.append(f"""
    /** Computes the {a} total for one {b}; the rounding rule is documented in the {a} policy. */
    public long compute{a.title()}{b.title()}{i}(long {a}Id, int {b}Count) {{
        // Keep the intermediate value: the report reads it back.
        long total = {a}Id * {c}L + {b}Count;
        for (int step = 0; step < {b}Count; step++) {{
            total += Math.floorMod(total + step, {c + 7});
        }}
        log.debug("computed {a} {b} total={{}}", total);
        return total;
    }}
""")
    return "".join(out)


def controller(rng: random.Random, n: int, index: int, vulnerable: bool = False) -> str:
    noun = WORDS[index % len(WORDS)]
    body = "".join(f"""
    @{verb}Mapping("/{noun}{index}/{name}")
    public String {name}{noun.title()}({param}) {{
        return service.{name}(id);
    }}
""" for verb, name, param in (("Get", "read", "@RequestParam long id"), ("Get", "history", "@RequestParam long id"),
                              ("Post", "create", "@RequestBody long id"), ("Put", "update", "@RequestBody long id"),
                              ("Delete", "remove", "@RequestParam long id")))
    if vulnerable:
        body += f"""
    @GetMapping("/{noun}{index}/search")
    public Object search(@RequestParam String name) {{
        return jdbcTemplate.queryForList("SELECT * FROM {noun} WHERE name = '" + name + "'");
    }}
"""
    return f"""package com.acme.svc{n:02d}.web;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/svc{n:02d}")
public class {noun.title()}Controller{index} {{
{body}{java_filler(rng, 8)}}}
"""


def java_class(rng: random.Random, n: int, index: int) -> str:
    noun = rng.choice(WORDS).title()
    return (f"package com.acme.svc{n:02d}.domain;\nimport java.util.*;\nimport org.slf4j.Logger;\n\n"
            f"public class {noun}Service{index} {{\n    private final Logger log = null;\n{java_filler(rng, rng.randrange(12, 32))}}}\n")


def ts_file(rng: random.Random, index: int) -> str:
    noun = rng.choice(WORDS)
    rows = "".join(f"""
export async function load{noun.title()}{i}(id: string): Promise<number> {{
  // The API client adds the bearer token.
  const response = await http.get(`/api/{noun}/${{id}}?page={i}`);
  const total = response.items.reduce((sum: number, item: any) => sum + item.value, 0);
  return total + {rng.randrange(999)};
}}
""" for i in range(rng.randrange(8, 24)))
    return f"import {{ http }} from '../client';\n{rows}"


def py_file(rng: random.Random, index: int) -> str:
    noun = rng.choice(WORDS)
    return "import logging\n\nlog = logging.getLogger(__name__)\n" + "".join(f"""

def summarize_{noun}_{i}(rows, limit={rng.randrange(1, 99)}):
    \"\"\"Return the {noun} total for the first rows.\"\"\"
    total = 0
    for row in rows[:limit]:  # rows are already sorted
        total += row.get("value", 0) * {rng.randrange(1, 9)}
    log.debug("total %s", total)
    return total
""" for i in range(rng.randrange(8, 24)))


def build(dest: Path, scale: float) -> list[str]:
    rng = random.Random(20261222)
    changed: list[str] = []

    def write(rel: str, text: str) -> None:
        path = dest / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    write("libs/platform-security/pom.xml", LIB_POM)
    write("libs/platform-security/src/main/java/com/acme/security/PlatformSecurityAutoConfiguration.java", LIB_CHAIN)
    write("libs/platform-security/src/main/resources/META-INF/spring/"
          "org.springframework.boot.autoconfigure.AutoConfiguration.imports",
          "com.acme.security.PlatformSecurityAutoConfiguration\n")
    for n in range(SERVICES):
        base = f"services/svc-{n:02d}"
        java = f"{base}/src/main/java/com/acme/svc{n:02d}"
        write(f"{base}/pom.xml", service_pom(n))
        write(f"{base}/src/main/resources/application.yml", f"server:\n  port: {8000 + n}\n")
        if n == OPEN_SERVICE:
            write(f"{java}/OpenSecurityConfig.java", OPEN_CHAIN.format(n=n))
        for i in range(int(28 * scale)):
            write(f"{java}/web/{WORDS[i % len(WORDS)].title()}Controller{i}.java", controller(rng, n, i))
        for i in range(int(392 * scale)):
            write(f"{java}/domain/{WORDS[i % len(WORDS)]}/Service{i}.java", java_class(rng, n, i))
        for i in range(int(32 * scale)):
            table = WORDS[i % len(WORDS)]
            write(f"{base}/src/main/resources/db/migration/V{i:03d}__{table}.sql",
                  f"CREATE TABLE {table}_{i} (id BIGINT PRIMARY KEY, name TEXT NOT NULL, tenant_id BIGINT);\n" * 6)
    write("web/package.json", '{"name":"web","dependencies":{"react":"18.0.0","typescript":"5.0.0"}}\n')
    write("web/src/client.ts", "import axios from 'axios';\nexport const http = axios.create({ baseURL: '/' });\n")
    for i in range(int(1250 * scale)):
        write(f"web/src/features/{WORDS[i % len(WORDS)]}/api{i}.ts", ts_file(rng, i))
    for i in range(int(690 * scale)):
        write(f"jobs/{WORDS[i % len(WORDS)]}/job_{i}.py", py_file(rng, i))
    for i in range(int(400 * scale)):
        write(f"deploy/{WORDS[i % len(WORDS)]}/values-{i}.yaml", f"replicas: {i % 5 + 1}\nimage: acme/svc:{i}\n")

    def git(*argv: str) -> None:
        subprocess.run(["git", "-c", "user.name=bench", "-c", "user.email=bench@example.invalid",
                        "-c", "core.hooksPath=/dev/null", "-c", "commit.gpgsign=false", *argv],
                       cwd=dest, check=True, stdout=subprocess.DEVNULL)

    git("init", "-q", "-b", "main")
    git("add", "-A")
    git("commit", "-qm", "base")
    git("switch", "-qc", "change")
    # The pull request: 12 controllers (one vulnerable), 12 domain classes, 4 front-end files, 2 jobs.
    count = max(1, int(28 * scale))
    for n in range(12):
        rel = f"services/svc-{n:02d}/src/main/java/com/acme/svc{n:02d}/web/{WORDS[n % count].title()}Controller{n % count}.java"
        write(rel, controller(rng, n, n % count, vulnerable=n == 3))
        changed.append(rel)
    for pattern, take in (("services/svc-0[0-3]/src/main/java/*/*/*/domain/*/*.java", 12), ("web/src/features/*/*.ts", 4),
                          ("jobs/*/*.py", 2)):
        for path in sorted(dest.glob(pattern))[:take]:
            mark = "#" if path.suffix == ".py" else "//"
            path.write_text(path.read_text() + f"{mark} touched by the change\n")
            changed.append(path.relative_to(dest).as_posix())
    git("add", "-A")
    git("commit", "-qm", "change")
    return changed


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("dest", type=Path)
    parser.add_argument("--scale", type=float, default=1.0)
    args = parser.parse_args()
    if args.dest.exists() and any(args.dest.iterdir()):
        print(f"error: {args.dest} is not empty", file=sys.stderr)
        return 2
    args.dest.mkdir(parents=True, exist_ok=True)
    changed = build(args.dest, args.scale)
    files = [p for p in args.dest.rglob("*") if p.is_file() and ".git" not in p.relative_to(args.dest).parts]
    print(f"{len(files)} files, {sum(p.stat().st_size for p in files) / 2 ** 20:.1f} MiB, {len(changed)} changed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
