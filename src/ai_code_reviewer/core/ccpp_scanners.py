"""Shared C/C++ external scanner runners (Cppcheck XML v2 + Flawfinder CSV).

Safety:
- Parses Cppcheck XML v2 with defusedxml (never stdlib xml.etree) to prevent XXE.
- Never invokes gcc/clang/cmake/make or executes target binaries.
"""

from __future__ import annotations

import csv
import io
import sys
from pathlib import Path

from defusedxml import ElementTree as SafeET

from ai_code_reviewer.core.owasp import cwe_to_owasp, normalize_cwe
from ai_code_reviewer.core.scanners import run_scanner_command, which_tool
from ai_code_reviewer.models import (
    Confidence,
    Finding,
    LanguageId,
    ScannerStatus,
    Severity,
    SkippedItem,
    SourceFile,
)

_CPPCHECK_SEV_MAP = {
    "error": Severity.HIGH,
    "warning": Severity.MEDIUM,
    "style": Severity.LOW,
    "performance": Severity.INFO,
    "portability": Severity.LOW,
    "information": Severity.INFO,
}


def _flawfinder_sev(level: int) -> Severity:
    if level >= 5:
        return Severity.CRITICAL
    if level >= 4:
        return Severity.HIGH
    if level >= 2:
        return Severity.MEDIUM
    return Severity.LOW


def _to_rel_posix(raw_path: str, root: Path) -> str:
    try:
        p = Path(raw_path)
        if not p.is_absolute():
            p = root / p
        return p.resolve().relative_to(root.resolve()).as_posix()
    except (ValueError, OSError):
        return raw_path.replace("\\", "/")


def run_cppcheck(
    root: Path,
    files: list[SourceFile],
    *,
    language_label: str,
    timeout_seconds: int,
    skipped: list[SkippedItem],
    scanner_statuses: list[ScannerStatus],
) -> list[Finding]:
    if not files:
        return []
    exe = which_tool("cppcheck")
    if not exe:
        msg = "Cppcheck not installed; skipped. Install via system package manager (e.g. winget/choco/apt)."
        scanner_statuses.append(
            ScannerStatus(name="cppcheck", language=language_label, available=False, executed=False, note=msg)
        )
        skipped.append(SkippedItem(kind="scanner", target=f"cppcheck:{language_label}", reason=msg))
        return []

    target_paths = [str((root / f.path).resolve()) for f in files]
    # Classic --xml --xml-version=2 works across both older and modern Cppcheck releases
    argv = [exe, "--xml", "--xml-version=2", "--enable=warning,portability", "--quiet", *target_paths]
    res = run_scanner_command(argv, cwd=root, timeout_seconds=timeout_seconds)
    if res.error:
        scanner_statuses.append(
            ScannerStatus(
                name="cppcheck", language=language_label, available=res.available,
                executed=res.executed, duration_ms=res.duration_ms, note=res.error,
            )
        )
        skipped.append(SkippedItem(kind="scanner", target=f"cppcheck:{language_label}", reason=res.error))
        return []

    xml_text = res.stderr.strip() or res.stdout.strip()
    if not xml_text or "<results" not in xml_text:
        scanner_statuses.append(
            ScannerStatus(
                name="cppcheck", language=language_label, available=True, executed=True,
                duration_ms=res.duration_ms, findings_count=0, note="No XML findings returned",
            )
        )
        return []

    try:
        doc = SafeET.fromstring(xml_text)
    except Exception as exc:
        err = f"Failed to parse Cppcheck XML v2 safely: {exc}"
        scanner_statuses.append(
            ScannerStatus(name="cppcheck", language=language_label, available=True, executed=True, duration_ms=res.duration_ms, note=err)
        )
        skipped.append(SkippedItem(kind="scanner", target=f"cppcheck:{language_label}", reason=err))
        return []

    file_lang_map = {f.path: f.language for f in files}
    findings: list[Finding] = []
    for err_el in doc.findall("./errors/error"):
        loc = err_el.find("location")
        if loc is None:
            continue
        rel_path = _to_rel_posix(loc.attrib.get("file", ""), root)
        line_no = max(1, int(loc.attrib.get("line", "1") or "1"))
        col_no = int(loc.attrib.get("column", "1") or "1")
        rule_id = err_el.attrib.get("id", "cppcheck-issue")
        raw_sev = err_el.attrib.get("severity", "warning").lower()
        sev = _CPPCHECK_SEV_MAP.get(raw_sev, Severity.MEDIUM)
        cwe = normalize_cwe(err_el.attrib.get("cwe"))
        inconclusive = err_el.attrib.get("inconclusive", "").lower() == "true"
        conf = Confidence.LOW if inconclusive else Confidence.MEDIUM
        msg = err_el.attrib.get("msg", "")
        verbose = err_el.attrib.get("verbose", msg)

        f = Finding(
            file=rel_path,
            line=line_no,
            end_line=line_no,
            column=col_no,
            language=file_lang_map.get(rel_path),
            title=f"Cppcheck: {rule_id}",
            description=verbose or msg,
            evidence="",
            cwe=cwe,
            owasp=cwe_to_owasp(cwe),
            severity=sev,
            confidence=conf,
            confidence_score=conf.score,
            suggested_fix="Review memory/bounds/resource safety reported by Cppcheck.",
            source="cppcheck",
            rule_id=f"cppcheck-{rule_id}",
        )
        f.fingerprint = f.compute_fingerprint()
        findings.append(f)

    scanner_statuses.append(
        ScannerStatus(
            name="cppcheck", language=language_label, available=True, executed=True,
            findings_count=len(findings), duration_ms=res.duration_ms, note="XML v2 (defusedxml parser)",
        )
    )
    return findings


def run_flawfinder(
    root: Path,
    files: list[SourceFile],
    *,
    language_label: str,
    min_level: int = 1,
    timeout_seconds: int = 60,
    skipped: list[SkippedItem],
    scanner_statuses: list[ScannerStatus],
) -> list[Finding]:
    if not files:
        return []
    exe = which_tool("flawfinder")
    base_argv = [exe] if exe else [sys.executable, "-m", "flawfinder"]
    target_paths = [str((root / f.path).resolve()) for f in files]
    argv = [*base_argv, "--csv", f"--minlevel={min_level}", *target_paths]
    res = run_scanner_command(argv, cwd=root, timeout_seconds=timeout_seconds)
    if res.error:
        scanner_statuses.append(
            ScannerStatus(
                name="flawfinder", language=language_label, available=res.available,
                executed=res.executed, duration_ms=res.duration_ms, note=res.error,
            )
        )
        skipped.append(SkippedItem(kind="scanner", target=f"flawfinder:{language_label}", reason=res.error))
        return []

    if "No module named flawfinder" in res.stderr:
        msg = "Flawfinder not installed; skipped."
        scanner_statuses.append(
            ScannerStatus(name="flawfinder", language=language_label, available=False, executed=False, note=msg)
        )
        skipped.append(SkippedItem(kind="scanner", target=f"flawfinder:{language_label}", reason=msg))
        return []

    file_lang_map = {f.path: f.language for f in files}
    findings: list[Finding] = []
    reader = csv.DictReader(io.StringIO(res.stdout))
    for row in reader:
        raw_file = (row.get("File") or "").strip()
        if not raw_file:
            continue
        rel_path = _to_rel_posix(raw_file, root)
        try:
            line_no = max(1, int(row.get("Line") or "1"))
        except ValueError:
            line_no = 1
        try:
            level = int(row.get("Level") or "1")
        except ValueError:
            level = 1
        cwes_raw = (row.get("CWEs") or "").strip()
        first_cwe = normalize_cwe(cwes_raw.split(",")[0].strip()) if cwes_raw else None
        name = (row.get("Name") or "unsafe_call").strip()
        cat = (row.get("Category") or "security").strip()
        warning = (row.get("Warning") or "").strip()
        suggestion = (row.get("Suggestion") or "").strip()
        sev = _flawfinder_sev(level)
        # Flawfinder is lexical/pattern-based; keep confidence conservative unless level >= 4
        conf = Confidence.MEDIUM if level >= 4 else Confidence.LOW

        f = Finding(
            file=rel_path,
            line=line_no,
            end_line=line_no,
            language=file_lang_map.get(rel_path),
            title=f"Flawfinder ({cat}): {name}",
            description=warning,
            evidence="",
            cwe=first_cwe,
            owasp=cwe_to_owasp(first_cwe),
            severity=sev,
            confidence=conf,
            confidence_score=conf.score,
            suggested_fix=suggestion,
            source="flawfinder",
            rule_id=f"flawfinder-{cat}-{name}".lower(),
        )
        f.fingerprint = f.compute_fingerprint()
        findings.append(f)

    scanner_statuses.append(
        ScannerStatus(
            name="flawfinder", language=language_label, available=True, executed=True,
            findings_count=len(findings), duration_ms=res.duration_ms, note=f"CSV output (minlevel={min_level})",
        )
    )
    return findings


def map_c_family_sinks() -> dict[str, tuple[str, str, Severity, str]]:
    """Shared dangerous C/C++ library sinks."""
    return {
        "gets": ("CWE-120", "Unbounded buffer read via gets()", Severity.CRITICAL, "Never use gets(); use fgets(buf, sizeof(buf), stdin)."),
        "strcpy": ("CWE-120", "Unbounded string copy via strcpy()", Severity.HIGH, "Use bounded copy (snprintf or strlcpy) and verify destination capacity."),
        "strcat": ("CWE-120", "Unbounded string concatenation via strcat()", Severity.HIGH, "Use snprintf() with explicit buffer size tracking."),
        "sprintf": ("CWE-120", "Unbounded formatted write via sprintf()", Severity.HIGH, "Use snprintf(buf, sizeof(buf), ...) instead of sprintf()."),
        "vsprintf": ("CWE-120", "Unbounded formatted write via vsprintf()", Severity.HIGH, "Use vsnprintf(buf, sizeof(buf), ...) instead of vsprintf()."),
        "system": ("CWE-78", "OS command injection via system()", Severity.CRITICAL, "Avoid system(); use execve()/posix_spawn() with explicit argv array."),
        "popen": ("CWE-78", "OS command injection via popen()", Severity.CRITICAL, "Avoid popen() with dynamic strings; use pipe()+fork()+execve()."),
        "mktemp": ("CWE-377", "Insecure temporary filename via mktemp()", Severity.MEDIUM, "Use mkstemp() to atomically create a unique temporary file."),
        "tmpnam": ("CWE-377", "Insecure temporary filename via tmpnam()", Severity.MEDIUM, "Use mkstemp() instead of tmpnam()."),
        "scanf": ("CWE-120", "Unbounded input parsing via scanf()", Severity.MEDIUM, "Always specify field widths (e.g. %63s) or use fgets() + parsing."),
    }
