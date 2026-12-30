from pathlib import Path

from ai_code_reviewer.config import ReviewerConfig
from ai_code_reviewer.core.engine import run_review
from ai_code_reviewer.core.plugin import PluginRegistry
from ai_code_reviewer.plugins.javascript_plugin import JavaScriptPlugin


def _js_registry() -> PluginRegistry:
    reg = PluginRegistry()
    reg.register(JavaScriptPlugin())
    return reg


def test_js_plugin_taint_detection_and_safe_code(tmp_path: Path) -> None:
    (tmp_path / "server.js").write_text(
        """function route(req, res, pool, el) {
  const { id } = req.query;
  pool.query(`SELECT * FROM users WHERE id = '${id}'`);
  el.innerHTML = req.body.bio;
  eval(req.query.expr);
  pool.query("SELECT * FROM users WHERE id = $1", [id]);
  el.textContent = req.body.bio;
}
""",
        encoding="utf-8",
    )
    report = run_review(tmp_path, ReviewerConfig(), registry=_js_registry())
    cwes = {(f.line, f.cwe) for f in report.findings}
    assert (3, "CWE-89") in cwes
    assert (4, "CWE-79") in cwes
    assert (5, "CWE-95") in cwes
    assert not any(ln in (6, 7) for ln, _ in cwes)
    assert report.language_limits[0].language.value == "javascript"


def test_js_plugin_handles_bad_syntax(tmp_path: Path) -> None:
    (tmp_path / "broken.js").write_text("function oops( { eval(req.query.x); ", encoding="utf-8")
    report = run_review(tmp_path, ReviewerConfig(), registry=_js_registry())
    assert report.files_scanned == 1
    assert any(s.kind == "parse" and "broken.js" in s.target for s in report.skipped)
