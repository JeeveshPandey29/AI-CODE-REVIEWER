from pathlib import Path

from ai_code_reviewer.core.reporter import render_json, render_markdown
from ai_code_reviewer.core.verifier import verify_and_normalize_findings
from ai_code_reviewer.models import (
    Confidence,
    Finding,
    LanguageId,
    ScanReport,
    Severity,
    SkippedItem,
)


def test_verifier_drops_hallucinated_paths_and_out_of_range_lines(tmp_path: Path) -> None:
    file_texts = {"src/app.py": "line1\nline2 = eval(x)\nline3\n"}
    skipped: list[SkippedItem] = []

    findings = [
        Finding(
            file="src/app.py",
            line=2,
            language=LanguageId.PYTHON,
            title="Valid",
            description="ok",
            evidence="wrong evidence text",
            cwe="CWE-95",
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            source="test",
            rule_id="r1",
        ),
        Finding(
            file="src/app.py",
            line=99,
            language=LanguageId.PYTHON,
            title="Bad line",
            description="out of range",
            evidence="ghost",
            cwe="CWE-95",
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            source="llm",
            rule_id="r2",
        ),
        Finding(
            file="../../etc/passwd",
            line=1,
            title="Traversal",
            description="escape",
            evidence="root:x",
            severity=Severity.CRITICAL,
            confidence=Confidence.HIGH,
            source="llm",
            rule_id="r3",
        ),
        Finding(
            file="does_not_exist.py",
            line=1,
            title="Ghost file",
            description="missing",
            evidence="x",
            severity=Severity.HIGH,
            confidence=Confidence.LOW,
            source="llm",
            rule_id="r4",
        ),
    ]

    verified = verify_and_normalize_findings(tmp_path, findings, file_texts, skipped)
    assert len(verified) == 1
    assert verified[0].file == "src/app.py"
    assert verified[0].line == 2
    # Mismatched evidence replaced with real verified source line
    assert verified[0].evidence == "line2 = eval(x)"
    assert verified[0].evidence_verified is True
    assert verified[0].owasp == "A05:2025 - Injection"
    assert len(skipped) == 3


def test_reporter_outputs_valid_json_and_markdown() -> None:
    report = ScanReport(
        generated_at="2026-12-30T00:00:00Z",
        target_root="/repo",
        mode="repo",
        files_scanned=1,
        files_by_language={"python": 1},
        findings=[
            Finding(
                file="app.py",
                line=10,
                language=LanguageId.PYTHON,
                title="SQL Injection",
                description="Dynamic query",
                evidence='cur.execute(f"SELECT {x}")',
                cwe="CWE-89",
                owasp="A05:2025 - Injection",
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                suggested_fix="Use parameterized queries.",
                source="python-taint",
                rule_id="py-taint-cwe-89",
                evidence_verified=True,
            )
        ],
        skipped=[SkippedItem(kind="scanner", target="dotnet", reason="Requires build", requires_build=True)],
        summary={"by_severity": {"high": 1}},
    )
    js = render_json(report)
    assert '"CWE-89"' in js
    md = render_markdown(report)
    assert "SQL Injection" in md
    assert "A05:2025 - Injection" in md
    assert "Requires build" in md
