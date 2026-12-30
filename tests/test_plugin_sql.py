from pathlib import Path

from ai_code_reviewer.config import ReviewerConfig
from ai_code_reviewer.core.engine import run_review
from ai_code_reviewer.core.plugin import PluginRegistry
from ai_code_reviewer.plugins.sql_plugin import SQLPlugin


def _sql_registry() -> PluginRegistry:
    reg = PluginRegistry()
    reg.register(SQLPlugin())
    return reg


def test_sql_plugin_custom_rules(tmp_path: Path) -> None:
    (tmp_path / "schema.sql").write_text(
        """EXEC xp_cmdshell 'dir';
GRANT ALL ON TABLE users TO PUBLIC;
CREATE USER svc WITH PASSWORD 'RealPassword123!';
DELETE FROM temp_data;
DELETE FROM temp_data WHERE id = 5;
""",
        encoding="utf-8",
    )
    report = run_review(tmp_path, ReviewerConfig(), registry=_sql_registry())
    cwes = {(f.line, f.cwe) for f in report.findings}
    assert (1, "CWE-78") in cwes
    assert (2, "CWE-732") in cwes
    assert (3, "CWE-798") in cwes
    assert (4, "CWE-284") in cwes
    assert not any(ln == 5 for ln, _ in cwes)
    # Hardcoded password must be masked in report evidence
    pw_finding = [f for f in report.findings if f.line == 3][0]
    assert "RealPassword123!" not in pw_finding.evidence


def test_sql_plugin_handles_bad_syntax(tmp_path: Path) -> None:
    (tmp_path / "bad.sql").write_text("SELEC * FROM (((; EXEC xp_cmdshell 'id';", encoding="utf-8")
    report = run_review(tmp_path, ReviewerConfig(), registry=_sql_registry())
    assert report.files_scanned == 1
    assert any(f.cwe == "CWE-78" for f in report.findings)
