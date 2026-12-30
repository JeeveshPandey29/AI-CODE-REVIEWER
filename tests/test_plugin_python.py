from pathlib import Path

from ai_code_reviewer.config import ReviewerConfig
from ai_code_reviewer.core.engine import run_review
from ai_code_reviewer.core.plugin import PluginRegistry
from ai_code_reviewer.plugins.python_plugin import PythonPlugin


def _python_registry() -> PluginRegistry:
    reg = PluginRegistry()
    reg.register(PythonPlugin())
    return reg


def test_python_plugin_taint_and_bandit_detection(tmp_path: Path) -> None:
    (tmp_path / "vuln.py").write_text(
        """from flask import request
import subprocess

def run(conn):
    uid = request.args.get("id")
    cur = conn.cursor()
    cur.execute(f"SELECT * FROM users WHERE id = '{uid}'")
    cmd = request.form.get("cmd")
    subprocess.run(cmd, shell=True)

def safe(conn, uid: int):
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE id = ?", (uid,))
    subprocess.run(["ls", "-la"], shell=False)
""",
        encoding="utf-8",
    )
    report = run_review(tmp_path, ReviewerConfig(), registry=_python_registry())
    cwes = {(f.line, f.cwe) for f in report.findings}
    assert any(cwe == "CWE-89" and ln == 7 for ln, cwe in cwes)
    assert any(cwe == "CWE-78" and ln == 9 for ln, cwe in cwes)
    # Safe lines should not be flagged by our AST/taint analyzer (note Bandit may still emit B603/B607 info)
    ast_findings = [f for f in report.findings if "python-taint" in f.source or "python-ast" in f.source]
    assert not any(f.line in (13, 14) for f in ast_findings)
    assert report.language_limits[0].language.value == "python"
    assert len(report.language_limits[0].known_limits) >= 2


def test_python_plugin_handles_syntax_error_without_crashing(tmp_path: Path) -> None:
    (tmp_path / "broken.py").write_text("def foo(\n  x = eval(user_input)\n", encoding="utf-8")
    report = run_review(tmp_path, ReviewerConfig(), registry=_python_registry())
    assert report.files_scanned == 1
    assert any(s.kind == "parse" and "broken.py" in s.target for s in report.skipped)


def test_python_interprocedural_taint_forwarding(tmp_path: Path) -> None:
    (tmp_path / "flow.py").write_text(
        """from flask import request
import os

def helper(arg):
    os.system(arg)

def route():
    user_cmd = request.args.get("c")
    helper(user_cmd)
""",
        encoding="utf-8",
    )
    report = run_review(tmp_path, ReviewerConfig(), registry=_python_registry())
    assert any(f.cwe == "CWE-78" and f.line == 5 for f in report.findings)


def test_python_subprocess_safe_env_not_flagged_as_taint(tmp_path: Path) -> None:
    (tmp_path / "safe_git.py").write_text(
        """import os
import subprocess

def run_git():
    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"
    cmd = ["git", "status"]
    return subprocess.run(cmd, env=env, shell=False, capture_output=True)
""",
        encoding="utf-8",
    )
    report = run_review(tmp_path, ReviewerConfig(), registry=_python_registry())
    taint_hits = [f for f in report.findings if "python-taint" in f.source]
    assert taint_hits == []
