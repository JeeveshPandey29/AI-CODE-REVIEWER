"""SQL language plugin: Tree-sitter SQL parsing and custom SQL security rules.

Covers PostgreSQL, MySQL, T-SQL (SQL Server), and Oracle patterns:
- Dynamic SQL injection in stored procedures / PL/pgSQL / T-SQL (`EXECUTE`, `sp_executesql`, `CONCAT` + `PREPARE`)
- Dangerous OS/command extensions (`xp_cmdshell`, `COPY ... FROM PROGRAM`)
- Overly permissive grants (`GRANT ALL ... TO PUBLIC`, `WITH GRANT OPTION`)
- Privilege escalation risk (`SECURITY DEFINER` without explicit `SET search_path`)
- Plaintext/weak password hashing (`MD5(`, `SHA1(`)
- Unbounded destructive DML (`DELETE FROM ...;` / `UPDATE ... SET ...;` without `WHERE`)
- Hardcoded SQL user passwords (`CREATE USER ... WITH PASSWORD '...'`, `IDENTIFIED BY '...'`)
"""

from __future__ import annotations

import re
from typing import Any

from ai_code_reviewer.core.owasp import cwe_to_owasp
from ai_code_reviewer.core.plugin import AnalysisContext, LanguagePlugin
from ai_code_reviewer.core.treesitter_base import (
    CallGraph,
    iter_nodes,
    make_parser,
    node_end_line,
    node_line,
    node_text,
    parse_source,
)
from ai_code_reviewer.models import (
    Confidence,
    Finding,
    LanguageId,
    LanguageLimits,
    ScannerStatus,
    Severity,
    SkippedItem,
    SourceFile,
)

_SQL_RULES: list[tuple[str, re.Pattern[str], str, str, str, Severity, Confidence, str]] = [
    (
        "sql-dynamic-execute",
        re.compile(r"(?i)\b(?:EXEC(?:UTE)?|sp_executesql)\s*(?:\(\s*)?(?:N?'.*?'\s*(?:\+|\|\|)|CONCAT\s*\(|@sql\b|\|\|)"),
        "Dynamic SQL execution (possible SQL injection)",
        "Constructing and executing SQL strings dynamically inside stored procedures risks SQL injection (CWE-89).",
        "CWE-89",
        Severity.HIGH,
        Confidence.HIGH,
        "Use parameterized execution (e.g. `EXECUTE ... USING param` in PostgreSQL or `sp_executesql` with `@param` definitions in T-SQL).",
    ),
    (
        "sql-dynamic-prepare",
        re.compile(r"(?i)\bSET\s+@\w+\s*=\s*CONCAT\s*\(\s*'[^']*\b(SELECT|INSERT|UPDATE|DELETE)\b"),
        "Dynamic SQL query built with CONCAT() for PREPARE",
        "Building SQL statements with CONCAT() and executing via PREPARE risks SQL injection (CWE-89).",
        "CWE-89",
        Severity.HIGH,
        Confidence.HIGH,
        "Use parameterized prepared statements (`?` placeholders) or strictly allowlist identifiers.",
    ),
    (
        "sql-xp-cmdshell",
        re.compile(r"(?i)\bxp_cmdshell\b"),
        "Dangerous OS command execution via xp_cmdshell",
        "`xp_cmdshell` executes arbitrary OS commands from SQL Server (CWE-78).",
        "CWE-78",
        Severity.CRITICAL,
        Confidence.HIGH,
        "Disable `xp_cmdshell` and move OS operations to a least-privilege external service.",
    ),
    (
        "sql-copy-program",
        re.compile(r"(?i)\bCOPY\b.+\b(?:FROM|TO)\s+PROGRAM\b"),
        "Dangerous OS command execution via COPY ... PROGRAM",
        "PostgreSQL `COPY ... FROM/TO PROGRAM` executes shell commands on the database server (CWE-78).",
        "CWE-78",
        Severity.CRITICAL,
        Confidence.HIGH,
        "Use client-side COPY or restricted file ingestion instead of server-side shell execution.",
    ),
    (
        "sql-grant-all-public",
        re.compile(r"(?i)\bGRANT\s+ALL(?:\s+PRIVILEGES)?\b.+\bTO\s+(?:PUBLIC|anon|'%'|\"%\")"),
        "Overly permissive GRANT ALL to PUBLIC/wildcard",
        "Granting ALL privileges to PUBLIC or wildcard hosts violates least privilege (CWE-732).",
        "CWE-732",
        Severity.HIGH,
        Confidence.HIGH,
        "Grant only the minimum required privileges (SELECT/INSERT/UPDATE) to dedicated application roles.",
    ),
    (
        "sql-hardcoded-db-password",
        re.compile(r"(?i)\b(?:CREATE|ALTER)\s+(?:USER|ROLE)\b.+\b(?:WITH\s+PASSWORD|IDENTIFIED\s+BY)\s+'[^']{4,}'"),
        "Hardcoded database password in SQL script",
        "Database account credentials embedded in SQL scripts are exposed in version control (CWE-798).",
        "CWE-798",
        Severity.HIGH,
        Confidence.HIGH,
        "Remove hardcoded passwords from SQL scripts and provision secrets via IAM, Vault, or environment-injected migrations.",
    ),
    (
        "sql-weak-hash",
        re.compile(r"(?i)\b(?:MD5|SHA1|SHA-1)\s*\("),
        "Weak cryptographic hash function in SQL",
        "MD5/SHA-1 are unsuitable for password hashing or strong integrity guarantees (CWE-328).",
        "CWE-328",
        Severity.MEDIUM,
        Confidence.HIGH,
        "Use Argon2/bcrypt/scrypt in the application layer (or pgcrypto `crypt(..., gen_salt('bf'))` if required in DB).",
    ),
    (
        "sql-delete-without-where",
        re.compile(r"(?is)^\s*DELETE\s+FROM\s+[A-Za-z0-9_.\"`\[\]]+\s*;"),
        "DELETE statement without WHERE clause",
        "Unbounded DELETE removes all rows from the table (CWE-284 / accidental data destruction).",
        "CWE-284",
        Severity.MEDIUM,
        Confidence.LOW,
        "Add a WHERE clause to constrain deletions (or use TRUNCATE explicitly with review if intentional).",
    ),
    (
        "sql-update-without-where",
        re.compile(r"(?is)^\s*UPDATE\s+[A-Za-z0-9_.\"`\[\]]+\s+SET\s+(?:(?!\bWHERE\b).)+;"),
        "UPDATE statement without WHERE clause",
        "Unbounded UPDATE modifies every row in the table.",
        "CWE-284",
        Severity.MEDIUM,
        Confidence.LOW,
        "Add a WHERE clause to restrict which rows are updated.",
    ),
]


class SQLPlugin(LanguagePlugin):
    language = LanguageId.SQL
    extensions = (".sql",)

    def __init__(self) -> None:
        self._lang: Any = None
        self._parser: Any = None
        self._init_error: str | None = None

    def _ensure_parser(self) -> Any:
        if self._parser is None and self._init_error is None:
            try:
                self._lang, self._parser = make_parser("tree_sitter_sql")
            except Exception as exc:
                self._init_error = str(exc)
        return self._parser

    def limits(self) -> LanguageLimits:
        return LanguageLimits(
            language=LanguageId.SQL,
            parser="tree-sitter-sql (DerekStride permissive SQL grammar)",
            call_graph_scope="Single-file CREATE FUNCTION / CREATE PROCEDURE declarations.",
            taint_tracking_scope=(
                "Pattern-based taint and security rule checks for dynamic SQL inside stored procedures "
                "(EXECUTE/sp_executesql/CONCAT+PREPARE), OS command extensions, privilege misconfigurations, "
                "SECURITY DEFINER without search_path, weak hashes, hardcoded passwords, and unbounded DML."
            ),
            known_limits=[
                "Dialect differences (PostgreSQL vs MySQL vs T-SQL vs Oracle) can trigger partial Tree-sitter parse errors.",
                "Schema-level RBAC inheritance, views, row-level security (RLS) policies, and runtime grants cannot be inferred without connecting to a live DB.",
                "SQL built inside host languages (Python/JS/Java/C#/C/C++) is scanned separately by the shared `embedded-sql` detector.",
            ],
            external_scanners=["custom-sql-rules", "embedded-sql (host languages)"],
        )

    def _analyze_file(
        self,
        sf: SourceFile,
        text: str,
        skipped: list[SkippedItem],
    ) -> tuple[CallGraph, list[Finding]]:
        cg = CallGraph()
        findings: list[Finding] = []
        parser = self._ensure_parser()
        if parser is None:
            skipped.append(
                SkippedItem(kind="parse", target=sf.path, reason=f"tree-sitter-sql unavailable: {self._init_error}")
            )
        else:
            tree, has_errors = parse_source(parser, text)
            if has_errors:
                skipped.append(
                    SkippedItem(kind="parse", target=sf.path, reason="SQL dialect/syntax errors detected; rules ran directly on source text.")
                )
            else:
                for node in iter_nodes(tree.root_node):
                    if node.type in ("create_function", "create_procedure"):
                        cg.add_function(node.type, sf.path, node_line(node), node_end_line(node), self.language)

        lines = text.splitlines()
        seen: set[tuple[int, str]] = set()

        # Check line-by-line rules (skipping SQL comments)
        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("--") or stripped.startswith("/*"):
                continue
            for rule_id, regex, title, desc, cwe, sev, conf, fix in _SQL_RULES:
                if regex.search(line):
                    if (idx, rule_id) in seen:
                        continue
                    seen.add((idx, rule_id))
                    # Mask literal password if present in CREATE USER ... WITH PASSWORD '...'
                    ev = stripped[:240]
                    if rule_id == "sql-hardcoded-db-password":
                        ev = re.sub(
                            r"(?i)(WITH\s+PASSWORD|IDENTIFIED\s+BY)\s+'[^']+'",
                            r"\1 '[REDACTED]'",
                            ev,
                        )
                    f = Finding(
                        file=sf.path,
                        line=idx,
                        end_line=idx,
                        language=self.language,
                        title=title,
                        description=desc,
                        evidence=ev,
                        cwe=cwe,
                        owasp=cwe_to_owasp(cwe),
                        severity=sev,
                        confidence=conf,
                        confidence_score=conf.score,
                        suggested_fix=fix,
                        source="sql-rules",
                        rule_id=rule_id,
                    )
                    f.fingerprint = f.compute_fingerprint()
                    findings.append(f)

        # Multi-line check: PostgreSQL SECURITY DEFINER without SET search_path
        sec_def_re = re.compile(r"(?is)\bSECURITY\s+DEFINER\b")
        for m in sec_def_re.finditer(text):
            line_no = text[: m.start()].count("\n") + 1
            window = text[max(0, m.start() - 100) : min(len(text), m.end() + 400)]
            if not re.search(r"(?i)\bSET\s+search_path\b", window):
                if (line_no, "sql-security-definer") not in seen:
                    seen.add((line_no, "sql-security-definer"))
                    f = Finding(
                        file=sf.path,
                        line=line_no,
                        end_line=line_no,
                        language=self.language,
                        title="SECURITY DEFINER without explicit search_path",
                        description="PostgreSQL functions using SECURITY DEFINER without pinning `search_path` are vulnerable to object-shadowing privilege escalation (CWE-269 / CWE-426).",
                        evidence=lines[line_no - 1].strip()[:240] if line_no <= len(lines) else "SECURITY DEFINER",
                        cwe="CWE-426",
                        owasp=cwe_to_owasp("CWE-426"),
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        confidence_score=0.86,
                        suggested_fix="Add `SET search_path = pg_catalog, public` (or explicit schema) to the function definition.",
                        source="sql-rules",
                        rule_id="sql-security-definer",
                    )
                    f.fingerprint = f.compute_fingerprint()
                    findings.append(f)

        return cg, findings

    def analyze(
        self,
        ctx: AnalysisContext,
        files: list[SourceFile],
        *,
        scanners_only: bool = False,
    ) -> list[Finding]:
        if scanners_only:
            # Custom SQL rules are the primary SQL scanner
            return []
        findings: list[Finding] = []
        count = 0
        for sf in files:
            _, hits = self._analyze_file(sf, ctx.get_text(sf.path), ctx.skipped)
            findings.extend(hits)
            count += len(hits)
        ctx.scanner_statuses.append(
            ScannerStatus(
                name="sql-custom-rules",
                language="sql",
                available=True,
                executed=True,
                findings_count=count,
                note="Tree-sitter SQL parse + custom SQL security rules",
            )
        )
        return findings
