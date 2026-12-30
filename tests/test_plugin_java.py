from pathlib import Path

from ai_code_reviewer.config import ReviewerConfig
from ai_code_reviewer.core.engine import run_review
from ai_code_reviewer.core.plugin import PluginRegistry
from ai_code_reviewer.plugins.java_plugin import JavaPlugin


def _java_registry() -> PluginRegistry:
    reg = PluginRegistry()
    reg.register(JavaPlugin())
    return reg


def test_java_plugin_detections(tmp_path: Path) -> None:
    (tmp_path / "App.java").write_text(
        """import javax.servlet.http.*;
import java.sql.*;
class App {
    void run(HttpServletRequest req, Connection conn) throws Exception {
        String id = req.getParameter("id");
        Statement st = conn.createStatement();
        st.executeQuery("SELECT * FROM users WHERE id = '" + id + "'");
        Runtime.getRuntime().exec("ls " + id);
        PreparedStatement ps = conn.prepareStatement("SELECT 1");
        ps.executeQuery();
    }
}
""",
        encoding="utf-8",
    )
    report = run_review(tmp_path, ReviewerConfig(), registry=_java_registry())
    cwes = {(f.line, f.cwe) for f in report.findings}
    assert (7, "CWE-89") in cwes
    assert (8, "CWE-78") in cwes
    assert not any(ln == 10 for ln, _ in cwes)
    assert report.language_limits[0].language.value == "java"


def test_java_plugin_handles_bad_syntax(tmp_path: Path) -> None:
    (tmp_path / "Bad.java").write_text("public class Bad { void f( { ", encoding="utf-8")
    report = run_review(tmp_path, ReviewerConfig(), registry=_java_registry())
    assert report.files_scanned == 1
    assert any(s.kind == "parse" for s in report.skipped)
