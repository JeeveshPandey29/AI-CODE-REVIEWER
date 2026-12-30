"""Hardcoded secret detection and mandatory secret redaction for cloud LLM calls."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass

from ai_code_reviewer.core.owasp import cwe_to_owasp
from ai_code_reviewer.models import Confidence, Finding, Severity, SourceFile


@dataclass(frozen=True)
class SecretPattern:
    name: str
    rule_id: str
    regex: re.Pattern[str]
    severity: Severity
    confidence: Confidence
    cwe: str = "CWE-798"
    check_entropy: bool = False


SECRET_PATTERNS: list[SecretPattern] = [
    SecretPattern(
        name="AWS Access Key ID",
        rule_id="secret-aws-access-key",
        regex=re.compile(r"\b((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\b"),
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
    ),
    SecretPattern(
        name="AWS Secret Access Key",
        rule_id="secret-aws-secret-key",
        regex=re.compile(
            r"""(?i)\baws[_\-]?secret(?:[_\-]?access)?[_\-]?key\s*[:=]\s*["']([A-Za-z0-9/+=]{40})["']"""
        ),
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        check_entropy=True,
    ),
    SecretPattern(
        name="Private Key Block",
        rule_id="secret-private-key",
        regex=re.compile(r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----)"),
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        cwe="CWE-321",
    ),
    SecretPattern(
        name="GitHub Token",
        rule_id="secret-github-token",
        regex=re.compile(r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b"),
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
    ),
    SecretPattern(
        name="Slack Token",
        rule_id="secret-slack-token",
        regex=re.compile(r"\b(xox[baprs]-[0-9]{10,}-[0-9A-Za-z\-]{10,})\b"),
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
    ),
    SecretPattern(
        name="OpenAI / Anthropic API Key",
        rule_id="secret-ai-api-key",
        regex=re.compile(r"\b(sk-(?:proj-|ant-)?[A-Za-z0-9_\-]{20,})\b"),
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
    ),
    SecretPattern(
        name="Google API Key",
        rule_id="secret-google-api-key",
        regex=re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})\b"),
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
    ),
    SecretPattern(
        name="Stripe Secret Key",
        rule_id="secret-stripe-key",
        regex=re.compile(r"\b((?:sk|rk)_live_[0-9A-Za-z]{20,})\b"),
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
    ),
    SecretPattern(
        name="JWT Token",
        rule_id="secret-jwt-token",
        regex=re.compile(r"\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})\b"),
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
    ),
    SecretPattern(
        name="Database Connection String with Password",
        rule_id="secret-db-conn-string",
        regex=re.compile(
            r"""(?i)\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|mssql|redis)://[^:\s'"`]+:([^@\s'"`]{6,})@[^\s'"`]+)"""
        ),
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
    ),
    SecretPattern(
        name="Hardcoded Credential Assignment",
        rule_id="secret-generic-assignment",
        regex=re.compile(
            r"""(?i)\b(?:password|passwd|pwd|api_key|apikey|secret_key|client_secret|access_token|auth_token|private_key|jwt_secret|signing_key)\s*[:=]\s*["']([^"'\s]{10,})["']"""
        ),
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        check_entropy=True,
    ),
]

_PLACEHOLDER_HINTS = (
    "example",
    "placeholder",
    "changeme",
    "change_me",
    "your_",
    "your-",
    "<your",
    "replace_me",
    "todo",
    "dummy",
    "redacted",
    "xxxxxxxx",
    "00000000",
    "12345678",
    "test_only",
    "fake_",
    "mock_",
    "env.",
    "getenv",
    "${",
    "{{",
)


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _is_placeholder(value: str) -> bool:
    low = value.lower()
    if any(hint in low for hint in _PLACEHOLDER_HINTS):
        return True
    if re.fullmatch(r"(.)\1{5,}", value):
        return True
    return False


def mask_secret(value: str) -> str:
    """Mask a secret value so reports show evidence without leaking full credentials."""
    if len(value) <= 6:
        return "[REDACTED]"
    return f"{value[:3]}***{value[-2:]}"


def redact_secrets(text: str) -> tuple[str, int]:
    """Redact potential secrets from text before sending to any cloud LLM.

    Returns (redacted_text, replacement_count).
    """
    redacted = text
    count = 0

    # Catch multi-line PEM private key bodies BEFORE single-line header patterns run
    pem_block = re.compile(
        r"-----BEGIN ([A-Z ]*PRIVATE KEY)-----.*?-----END \1-----",
        re.DOTALL,
    )
    redacted, pem_n = pem_block.subn("[REDACTED_PRIVATE_KEY_BLOCK]", redacted)
    count += pem_n

    for pat in SECRET_PATTERNS:
        def _repl(match: re.Match[str], _pat: SecretPattern = pat) -> str:
            nonlocal count
            full = match.group(0)
            secret_val = match.group(1)
            if _pat.rule_id == "secret-db-conn-string" and match.lastindex and match.lastindex >= 2:
                pw = match.group(2)
                if _is_placeholder(pw):
                    return full
                count += 1
                return full.replace(pw, "[REDACTED_SECRET]")
            if _pat.rule_id == "secret-generic-assignment":
                if _is_placeholder(secret_val):
                    return full
                count += 1
                return full.replace(secret_val, "[REDACTED_SECRET]")
            count += 1
            return full.replace(secret_val, f"[REDACTED_{_pat.rule_id.upper()}]")

        redacted = pat.regex.sub(_repl, redacted)

    return redacted, count


def scan_secrets(
    source_file: SourceFile,
    text: str,
    min_entropy: float = 3.5,
) -> list[Finding]:
    """Detect hardcoded secrets in a single source file."""
    findings: list[Finding] = []
    seen_lines: set[tuple[int, str]] = set()
    lines = text.splitlines()

    for line_idx, line in enumerate(lines, start=1):
        # Skip overly long minified lines to avoid regex DoS / noise
        if len(line) > 2000:
            continue
        stripped = line.strip()
        if not stripped:
            continue
        # Skip obvious comment-only placeholder documentation lines for generic pattern
        is_comment = stripped.startswith(("#", "//", "/*", "*", "--"))
        for pat in SECRET_PATTERNS:
            for match in pat.regex.finditer(line):
                val = match.group(1)
                if pat.rule_id == "secret-db-conn-string" and match.lastindex and match.lastindex >= 2:
                    val = match.group(2)
                if _is_placeholder(val):
                    continue
                if pat.rule_id == "secret-generic-assignment":
                    if is_comment:
                        continue
                    # Ignore obvious env var names or config keys
                    if val.isupper() and "_" in val and not re.search(r"\d", val):
                        continue
                if pat.check_entropy and shannon_entropy(val) < min_entropy:
                    continue
                key = (line_idx, pat.rule_id)
                if key in seen_lines:
                    continue
                seen_lines.add(key)

                # Mask the secret in evidence so reports don't leak raw credentials
                safe_evidence = line.strip().replace(val, mask_secret(val))[:240]
                finding = Finding(
                    file=source_file.path,
                    line=line_idx,
                    end_line=line_idx,
                    language=source_file.language,
                    title=f"Hardcoded secret detected: {pat.name}",
                    description=(
                        f"Potential hardcoded credential ({pat.name}) found in source code. "
                        "Credentials committed to source control can be leaked via git history, logs, or builds."
                    ),
                    evidence=safe_evidence,
                    cwe=pat.cwe,
                    owasp=cwe_to_owasp(pat.cwe),
                    severity=pat.severity,
                    confidence=pat.confidence,
                    confidence_score=pat.confidence.score,
                    suggested_fix=(
                        "Remove the hardcoded secret from source code, rotate/revoke it immediately, "
                        "and load it from environment variables or a secrets manager."
                    ),
                    source="secrets",
                    rule_id=pat.rule_id,
                    evidence_verified=True,
                )
                finding.fingerprint = finding.compute_fingerprint()
                findings.append(finding)

    return findings
