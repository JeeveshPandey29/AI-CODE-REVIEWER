"""Mapping from CWE identifiers to OWASP Top 10:2025 categories.

Source: https://owasp.org/Top10/ (2025 edition).
Note: SSRF (CWE-918) moved into A01:2025 - Broken Access Control.
A03:2025 is Software Supply Chain Failures.
A10:2025 is Mishandling of Exceptional Conditions.
"""

from __future__ import annotations

import re

_CWE_RE = re.compile(r"CWE-(\d+)", re.IGNORECASE)

CWE_TO_OWASP_2025: dict[str, str] = {
    # A01:2025 - Broken Access Control (includes Path Traversal & SSRF)
    "CWE-22": "A01:2025 - Broken Access Control",
    "CWE-23": "A01:2025 - Broken Access Control",
    "CWE-36": "A01:2025 - Broken Access Control",
    "CWE-59": "A01:2025 - Broken Access Control",
    "CWE-200": "A01:2025 - Broken Access Control",
    "CWE-276": "A01:2025 - Broken Access Control",
    "CWE-284": "A01:2025 - Broken Access Control",
    "CWE-285": "A01:2025 - Broken Access Control",
    "CWE-352": "A01:2025 - Broken Access Control",
    "CWE-434": "A01:2025 - Broken Access Control",
    "CWE-601": "A01:2025 - Broken Access Control",
    "CWE-639": "A01:2025 - Broken Access Control",
    "CWE-732": "A01:2025 - Broken Access Control",
    "CWE-862": "A01:2025 - Broken Access Control",
    "CWE-863": "A01:2025 - Broken Access Control",
    "CWE-918": "A01:2025 - Broken Access Control",
    # A02:2025 - Security Misconfiguration
    "CWE-16": "A02:2025 - Security Misconfiguration",
    "CWE-209": "A02:2025 - Security Misconfiguration",
    "CWE-215": "A02:2025 - Security Misconfiguration",
    "CWE-377": "A02:2025 - Security Misconfiguration",
    "CWE-489": "A02:2025 - Security Misconfiguration",
    "CWE-532": "A02:2025 - Security Misconfiguration",
    "CWE-548": "A02:2025 - Security Misconfiguration",
    "CWE-611": "A02:2025 - Security Misconfiguration",
    "CWE-614": "A02:2025 - Security Misconfiguration",
    "CWE-776": "A02:2025 - Security Misconfiguration",
    "CWE-942": "A02:2025 - Security Misconfiguration",
    "CWE-1004": "A02:2025 - Security Misconfiguration",
    # A03:2025 - Software Supply Chain Failures
    "CWE-829": "A03:2025 - Software Supply Chain Failures",
    "CWE-1104": "A03:2025 - Software Supply Chain Failures",
    "CWE-1395": "A03:2025 - Software Supply Chain Failures",
    # A04:2025 - Cryptographic Failures
    "CWE-259": "A04:2025 - Cryptographic Failures",
    "CWE-261": "A04:2025 - Cryptographic Failures",
    "CWE-295": "A04:2025 - Cryptographic Failures",
    "CWE-310": "A04:2025 - Cryptographic Failures",
    "CWE-311": "A04:2025 - Cryptographic Failures",
    "CWE-312": "A04:2025 - Cryptographic Failures",
    "CWE-319": "A04:2025 - Cryptographic Failures",
    "CWE-321": "A04:2025 - Cryptographic Failures",
    "CWE-326": "A04:2025 - Cryptographic Failures",
    "CWE-327": "A04:2025 - Cryptographic Failures",
    "CWE-328": "A04:2025 - Cryptographic Failures",
    "CWE-330": "A04:2025 - Cryptographic Failures",
    "CWE-331": "A04:2025 - Cryptographic Failures",
    "CWE-338": "A04:2025 - Cryptographic Failures",
    "CWE-347": "A04:2025 - Cryptographic Failures",
    "CWE-757": "A04:2025 - Cryptographic Failures",
    "CWE-916": "A04:2025 - Cryptographic Failures",
    # A05:2025 - Injection
    "CWE-74": "A05:2025 - Injection",
    "CWE-77": "A05:2025 - Injection",
    "CWE-78": "A05:2025 - Injection",
    "CWE-79": "A05:2025 - Injection",
    "CWE-80": "A05:2025 - Injection",
    "CWE-88": "A05:2025 - Injection",
    "CWE-89": "A05:2025 - Injection",
    "CWE-90": "A05:2025 - Injection",
    "CWE-91": "A05:2025 - Injection",
    "CWE-94": "A05:2025 - Injection",
    "CWE-95": "A05:2025 - Injection",
    "CWE-96": "A05:2025 - Injection",
    "CWE-98": "A05:2025 - Injection",
    "CWE-116": "A05:2025 - Injection",
    "CWE-134": "A05:2025 - Injection",
    "CWE-564": "A05:2025 - Injection",
    "CWE-643": "A05:2025 - Injection",
    "CWE-917": "A05:2025 - Injection",
    "CWE-943": "A05:2025 - Injection",
    "CWE-1236": "A05:2025 - Injection",
    "CWE-1321": "A05:2025 - Injection",
    "CWE-1333": "A05:2025 - Injection",
    "CWE-1336": "A05:2025 - Injection",
    # A06:2025 - Insecure Design
    "CWE-256": "A06:2025 - Insecure Design",
    "CWE-266": "A06:2025 - Insecure Design",
    "CWE-362": "A06:2025 - Insecure Design",
    "CWE-367": "A06:2025 - Insecure Design",
    "CWE-400": "A06:2025 - Insecure Design",
    "CWE-602": "A06:2025 - Insecure Design",
    "CWE-799": "A06:2025 - Insecure Design",
    # A07:2025 - Authentication Failures
    "CWE-287": "A07:2025 - Authentication Failures",
    "CWE-288": "A07:2025 - Authentication Failures",
    "CWE-290": "A07:2025 - Authentication Failures",
    "CWE-306": "A07:2025 - Authentication Failures",
    "CWE-307": "A07:2025 - Authentication Failures",
    "CWE-384": "A07:2025 - Authentication Failures",
    "CWE-521": "A07:2025 - Authentication Failures",
    "CWE-522": "A07:2025 - Authentication Failures",
    "CWE-613": "A07:2025 - Authentication Failures",
    "CWE-798": "A07:2025 - Authentication Failures",
    # A08:2025 - Software or Data Integrity Failures
    "CWE-345": "A08:2025 - Software or Data Integrity Failures",
    "CWE-353": "A08:2025 - Software or Data Integrity Failures",
    "CWE-426": "A08:2025 - Software or Data Integrity Failures",
    "CWE-427": "A08:2025 - Software or Data Integrity Failures",
    "CWE-494": "A08:2025 - Software or Data Integrity Failures",
    "CWE-502": "A08:2025 - Software or Data Integrity Failures",
    "CWE-915": "A08:2025 - Software or Data Integrity Failures",
    # A09:2025 - Security Logging and Alerting Failures
    "CWE-117": "A09:2025 - Security Logging and Alerting Failures",
    "CWE-223": "A09:2025 - Security Logging and Alerting Failures",
    "CWE-778": "A09:2025 - Security Logging and Alerting Failures",
    # A10:2025 - Mishandling of Exceptional Conditions
    "CWE-248": "A10:2025 - Mishandling of Exceptional Conditions",
    "CWE-390": "A10:2025 - Mishandling of Exceptional Conditions",
    "CWE-391": "A10:2025 - Mishandling of Exceptional Conditions",
    "CWE-396": "A10:2025 - Mishandling of Exceptional Conditions",
    "CWE-476": "A10:2025 - Mishandling of Exceptional Conditions",
    "CWE-636": "A10:2025 - Mishandling of Exceptional Conditions",
    "CWE-703": "A10:2025 - Mishandling of Exceptional Conditions",
    "CWE-755": "A10:2025 - Mishandling of Exceptional Conditions",
    # Note: Memory safety CWEs (119, 120, 125, 134, 190, 415, 416, 787) intentionally
    # return None when they don't cleanly fit a single OWASP web category (e.g. C/C++).
}


def normalize_cwe(raw: str | int | None) -> str | None:
    if raw is None:
        return None
    if isinstance(raw, int):
        return f"CWE-{raw}"
    m = _CWE_RE.search(str(raw))
    if m:
        return f"CWE-{int(m.group(1))}"
    digits = re.fullmatch(r"\s*(\d+)\s*", str(raw))
    if digits:
        return f"CWE-{int(digits.group(1))}"
    return None


def cwe_to_owasp(cwe: str | None) -> str | None:
    norm = normalize_cwe(cwe)
    if not norm:
        return None
    return CWE_TO_OWASP_2025.get(norm)
