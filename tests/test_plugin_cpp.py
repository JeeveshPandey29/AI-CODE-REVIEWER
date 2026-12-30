from pathlib import Path

from ai_code_reviewer.config import ReviewerConfig
from ai_code_reviewer.core.engine import run_review
from ai_code_reviewer.core.plugin import PluginRegistry
from ai_code_reviewer.plugins.cpp_plugin import CppPlugin


def _cpp_registry() -> PluginRegistry:
    reg = PluginRegistry()
    reg.register(CppPlugin())
    return reg


def test_cpp_plugin_detects_double_free_and_unsafe_calls(tmp_path: Path) -> None:
    (tmp_path / "app.cpp").write_text(
        """#include <cstdlib>
#include <cstring>
void f(char* s) {
    char b[16];
    std::strcpy(b, s);
    int* p = new int(1);
    delete p;
    delete p;
}
""",
        encoding="utf-8",
    )
    report = run_review(tmp_path, ReviewerConfig(), registry=_cpp_registry())
    cwes = {f.cwe for f in report.findings}
    assert "CWE-120" in cwes
    assert "CWE-415" in cwes
    assert any(s.name == "flawfinder" and s.executed for s in report.scanners)


def test_cpp_plugin_handles_bad_syntax(tmp_path: Path) -> None:
    (tmp_path / "bad.cpp").write_text("namespace x { void f( { ", encoding="utf-8")
    report = run_review(tmp_path, ReviewerConfig(), registry=_cpp_registry())
    assert report.files_scanned == 1
    assert any(s.kind == "parse" for s in report.skipped)
