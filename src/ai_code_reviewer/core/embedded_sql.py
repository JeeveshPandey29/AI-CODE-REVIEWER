"""Shared custom detector for SQL queries dynamically built inside other languages.

Covers Python, JavaScript, Java, C#, C, and C++ SQL string construction patterns
such as f-strings, format(), %, template literals, concatenation, StringBuilder,
String.Format, sprintf/snprintf, and strcat.
"""

from __future__ import annotations

import re

from ai_code_reviewer.core.owasp import cwe_to_owasp
from ai_code_reviewer.models import Confidence, Finding, LanguageId, Severity, SourceFile

_SQL_KEYWORD_RE = re.compile(
    r"""(?i)\b(SELECT\s+.+?\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|DROP\s+(?:TABLE|DATABASE)|ALTER\s+TABLE|EXEC(?:UTE)?\s+)"""
)

# Per-language dynamic construction patterns on the same line (or small window)
_DYNAMIC_PATTERNS: dict[LanguageId, list[tuple[str, re.Pattern[str], str]]] = {
    LanguageId.PYTHON: [
        (
            "sql-py-fstring",
            re.compile(r"""(?i)(?:^|[\s(=,\[])f["'].*\b(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER)\b.*\{[^}]+\}"""),
            "SQL query built with a Python f-string interpolating a variable.",
        ),
        (
            "sql-py-format",
            re.compile(r"""(?i)["'].*\b(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER)\b.*\{\s*\w*\s*\}.*["']\s*\.format\("""),
            "SQL query built with str.format() interpolation.",
        ),
        (
            "sql-py-percent",
            re.compile(r"""(?i)["'].*\b(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER)\b.*%[sd].*["']\s*%(?!\s*\()|\bexecute\s*\(\s*["'].*\b(SELECT|INSERT|UPDATE|DELETE)\b.*%[sd].*["']\s*%"""),
            "SQL query built with Python '%' string formatting instead of DB parameters.",
        ),
        (
            "sql-py-concat",
            re.compile(r"""(?i)["'].*\b(SELECT\s+.+\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b.*["']\s*\+\s*[A-Za-z_]"""),
            "SQL query built via string concatenation ('+').",
        ),
    ],
    LanguageId.JAVASCRIPT: [
        (
            "sql-js-template",
            re.compile(r"""(?i)`[^`]*\b(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER)\b[^`]*\$\{[^}]+\}"""),
            "SQL query built with a JavaScript template literal interpolating an expression.",
        ),
        (
            "sql-js-concat",
            re.compile(r"""(?i)["'].*\b(SELECT\s+.+\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b.*["']\s*\+\s*[A-Za-z_$]"""),
            "SQL query built via JavaScript string concatenation ('+').",
        ),
    ],
    LanguageId.JAVA: [
        (
            "sql-java-concat",
            re.compile(r"""(?i)"[^"]*\b(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER)\b[^"]*"\s*\+\s*[A-Za-z_]"""),
            "SQL query built via Java string concatenation ('+').",
        ),
        (
            "sql-java-format",
            re.compile(r"""(?i)String\.format\s*\(\s*"[^"]*\b(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER)\b[^"]*%[sd]"""),
            "SQL query built with String.format().",
        ),
        (
            "sql-java-stringbuilder",
            re.compile(r"""(?i)\.append\s*\(\s*"[^"]*\b(SELECT|INSERT|UPDATE|DELETE|WHERE|AND|OR)\b[^"]*"\s*\)\s*\.append\s*\(\s*[A-Za-z_]"""),
            "SQL query built dynamically with StringBuilder.append().",
        ),
    ],
    LanguageId.CSHARP: [
        (
            "sql-cs-interpolated",
            re.compile(r"""(?i)\$"[^"]*\b(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER)\b[^"]*\{[^}]+\}"""),
            "SQL query built with a C# interpolated string ($\"...\").",
        ),
        (
            "sql-cs-format",
            re.compile(r"""(?i)string\.Format\s*\(\s*"[^"]*\b(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER)\b[^"]*\{0"""),
            "SQL query built with string.Format().",
        ),
        (
            "sql-cs-concat",
            re.compile(r"""(?i)"[^"]*\b(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER)\b[^"]*"\s*\+\s*[A-Za-z_]"""),
            "SQL query built via C# string concatenation ('+').",
        ),
    ],
    LanguageId.C: [
        (
            "sql-c-sprintf",
            re.compile(r"""(?i)\b(?:s?n?printf|asprintf)\s*\([^;]*\b(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER)\b[^;]*%[sd]"""),
            "SQL query formatted with sprintf/snprintf family.",
        ),
        (
            "sql-c-strcat",
            re.compile(r"""(?i)\b(?:strncat|strcat)\s*\([^;]*\b(SELECT|INSERT|UPDATE|DELETE|WHERE)\b"""),
            "SQL query assembled with strcat/strncat.",
        ),
    ],
    LanguageId.CPP: [
        (
            "sql-cpp-sprintf",
            re.compile(r"""(?i)\b(?:s?n?printf|asprintf)\s*\([^;]*\b(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER)\b[^;]*%[sd]"""),
            "SQL query formatted with sprintf/snprintf family.",
        ),
        (
            "sql-cpp-concat",
            re.compile(r"""(?i)"[^"]*\b(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER)\b[^"]*"\s*(?:\+|<<)\s*[A-Za-z_]"""),
            "SQL query assembled with string concatenation or stream insertion (<<).",
        ),
    ],
}

_SAFE_FIX_BY_LANG: dict[LanguageId, str] = {
    LanguageId.PYTHON: "Use parameterized queries, e.g. cursor.execute('SELECT ... WHERE id = %s', (user_id,)) or '?' for sqlite3.",
    LanguageId.JAVASCRIPT: "Use parameterized queries / prepared statements (e.g. pool.query('SELECT ... WHERE id = $1', [userId]) or '?' placeholders).",
    LanguageId.JAVA: "Use PreparedStatement with '?' placeholders and setString/setInt bindings instead of concatenating SQL.",
    LanguageId.CSHARP: "Use parameterized SqlCommand/DbCommand with Parameters.AddWithValue or typed SqlParameter bindings.",
    LanguageId.C: "Use prepared statements (e.g. sqlite3_prepare_v2 + sqlite3_bind_text or libpq PQexecParams).",
    LanguageId.CPP: "Use prepared statements with bound parameters (e.g. sqlite3_bind_*, libpqxx params, or ODBC SQLBindParameter).",
}


def scan_embedded_sql(source_file: SourceFile, text: str) -> list[Finding]:
    """Detect dynamically constructed SQL strings inside non-SQL source files."""
    if source_file.language == LanguageId.SQL:
        return []
    patterns = _DYNAMIC_PATTERNS.get(source_file.language, [])
    if not patterns:
        return []

    findings: list[Finding] = []
    seen: set[int] = set()
    lines = text.splitlines()

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//", "/*", "*")):
            continue
        if len(line) > 2000:
            continue
        # Only inspect lines that actually contain SQL keywords or strong hints
        if not _SQL_KEYWORD_RE.search(line) and not re.search(
            r"(?i)\b(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER)\b", line
        ):
            continue
        for rule_id, regex, detail in patterns:
            if regex.search(line):
                if idx in seen:
                    continue
                # Avoid flagging parameterized queries that happen to contain SELECT...FROM + ?
                if re.search(r"(?i)VALUES\s*\(\s*\?(?:\s*,\s*\?)*\s*\)", line) and "+" not in line and "{" not in line:
                    continue
                seen.add(idx)
                f = Finding(
                    file=source_file.path,
                    line=idx,
                    end_line=idx,
                    language=source_file.language,
                    title="Dynamically constructed SQL query (possible SQL injection)",
                    description=(
                        f"{detail} Constructing SQL statements by interpolating or concatenating "
                        "variables risks SQL injection (CWE-89) if any interpolated value is untrusted."
                    ),
                    evidence=stripped[:240],
                    cwe="CWE-89",
                    owasp=cwe_to_owasp("CWE-89"),
                    severity=Severity.HIGH,
                    confidence=Confidence.MEDIUM,
                    confidence_score=0.72,
                    suggested_fix=_SAFE_FIX_BY_LANG.get(
                        source_file.language,
                        "Use parameterized queries / prepared statements instead of string interpolation.",
                    ),
                    source="embedded-sql",
                    rule_id=rule_id,
                    evidence_verified=True,
                )
                f.fingerprint = f.compute_fingerprint()
                findings.append(f)
                break

    return findings
