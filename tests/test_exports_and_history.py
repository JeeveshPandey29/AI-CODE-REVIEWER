import json
from pathlib import Path

from ai_code_reviewer.core.history import (
    compare_scans,
    delete_scan,
    list_scans,
    load_scan_record,
    save_scan,
    update_triage,
)
from ai_code_reviewer.core.html_report import render_html
from ai_code_reviewer.core.sarif import render_sarif
from ai_code_reviewer.models import Confidence, Finding, LanguageId, ScanReport, Severity


def _report(findings: list[Finding]) -> ScanReport:
    return ScanReport(
        generated_at="2026-12-30T00:00:00Z",
        target_root="/repo",
        mode="repo",
        files_scanned=1,
        files_by_language={"python": 1},
        findings=findings,
        summary={"by_severity": {"high": len(findings)}},
    )


def _finding(line: int, title: str, evidence: str) -> Finding:
    f = Finding(
        file="app.py",
        line=line,
        language=LanguageId.PYTHON,
        title=title,
        description="desc",
        evidence=evidence,
        cwe="CWE-79",
        owasp="A05:2025 - Injection",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        source="python-ast",
        rule_id="py-xss",
        evidence_verified=True,
    )
    f.fingerprint = f.compute_fingerprint()
    return f


def test_sarif_export_valid_schema() -> None:
    rep = _report([_finding(5, "XSS", "return x")])
    sarif = json.loads(render_sarif(rep))
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 1
    assert sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"] == 5


def test_html_report_escapes_xss() -> None:
    rep = _report([_finding(5, "<script>alert(1)</script>", "<img src=x onerror=alert(2)>")])
    html_out = render_html(rep)
    assert "<script>alert(1)</script>" not in html_out
    assert "<img src=x onerror=alert(2)>" not in html_out
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_out


def test_history_save_triage_compare_delete(tmp_path: Path) -> None:
    f1 = _finding(1, "Bug 1", "a")
    f2 = _finding(2, "Bug 2", "b")
    f3 = _finding(3, "Bug 3", "c")

    s1 = save_scan(_report([f1, f2]), label="run1", history_dir=tmp_path)
    s2 = save_scan(_report([f2, f3]), label="run2", history_dir=tmp_path)

    listed = list_scans(history_dir=tmp_path)
    assert len(listed) == 2

    update_triage(s1, f1.fingerprint, "false_positive", "reviewed ok", history_dir=tmp_path)
    rec = load_scan_record(s1, history_dir=tmp_path)
    assert rec["triage"][f1.fingerprint]["status"] == "false_positive"

    diff = compare_scans(_report([f1, f2]), _report([f2, f3]))
    assert diff["new_count"] == 1
    assert diff["fixed_count"] == 1
    assert diff["persisting_count"] == 1

    delete_scan(s1, history_dir=tmp_path)
    delete_scan(s2, history_dir=tmp_path)
    assert list_scans(history_dir=tmp_path) == []
