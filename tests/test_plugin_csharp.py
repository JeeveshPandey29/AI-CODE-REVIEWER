from pathlib import Path

from ai_code_reviewer.config import ReviewerConfig
from ai_code_reviewer.core.engine import run_review
from ai_code_reviewer.core.plugin import PluginRegistry
from ai_code_reviewer.plugins.csharp_plugin import CSharpPlugin


def _cs_registry() -> PluginRegistry:
    reg = PluginRegistry()
    reg.register(CSharpPlugin())
    return reg


def test_csharp_skips_dotnet_analyzers_by_default_and_detects_bugs(tmp_path: Path) -> None:
    (tmp_path / "App.cs").write_text(
        """using Microsoft.Data.SqlClient;
using System.Runtime.Serialization.Formatters.Binary;
class App {
    void Run(SqlConnection conn, string user) {
        var cmd = new SqlCommand($"SELECT * FROM Users WHERE Name = '{user}'", conn);
        var bf = new BinaryFormatter();
    }
}
""",
        encoding="utf-8",
    )
    report = run_review(tmp_path, ReviewerConfig(), registry=_cs_registry())
    assert any(s.requires_build and s.name == "dotnet-security-analyzers" and not s.executed for s in report.scanners)
    assert any(sk.requires_build and sk.target == "dotnet-security-analyzers" for sk in report.skipped)
    cwes = {(f.line, f.cwe) for f in report.findings}
    assert (5, "CWE-89") in cwes
    assert (6, "CWE-502") in cwes


def test_csharp_handles_bad_syntax(tmp_path: Path) -> None:
    (tmp_path / "Bad.cs").write_text("public class Bad { void F( { ", encoding="utf-8")
    report = run_review(tmp_path, ReviewerConfig(), registry=_cs_registry())
    assert report.files_scanned == 1
    assert any(s.kind == "parse" for s in report.skipped)
