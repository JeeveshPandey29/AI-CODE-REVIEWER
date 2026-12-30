from pathlib import Path

from ai_code_reviewer.config import ReviewerConfig
from ai_code_reviewer.core.engine import run_review
from ai_code_reviewer.core.plugin import PluginRegistry
from ai_code_reviewer.plugins.c_plugin import CPlugin


def _c_registry() -> PluginRegistry:
    reg = PluginRegistry()
    reg.register(CPlugin())
    return reg


def test_c_plugin_with_flawfinder_and_ast(tmp_path: Path) -> None:
    (tmp_path / "app.c").write_text(
        """#include <stdio.h>
#include <stdlib.h>
int main(int argc, char **argv) {
    char buf[16];
    gets(buf);
    printf(argv[1]);
    system(argv[1]);
    return 0;
}
""",
        encoding="utf-8",
    )
    report = run_review(tmp_path, ReviewerConfig(), registry=_c_registry())
    cwes = {f.cwe for f in report.findings}
    assert "CWE-120" in cwes
    assert "CWE-134" in cwes
    assert "CWE-78" in cwes
    # Flawfinder is installed in our .venv and should have executed
    assert any(s.name == "flawfinder" and s.executed for s in report.scanners)


def test_c_plugin_handles_bad_syntax(tmp_path: Path) -> None:
    (tmp_path / "bad.c").write_text("int main( { gets(x); ", encoding="utf-8")
    report = run_review(tmp_path, ReviewerConfig(), registry=_c_registry())
    assert report.files_scanned == 1
    assert any(s.kind == "parse" for s in report.skipped)
