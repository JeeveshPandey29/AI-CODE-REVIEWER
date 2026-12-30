from pathlib import Path

from ai_code_reviewer.config import ScanConfig
from ai_code_reviewer.core.discovery import discover_git_diff, discover_repo, parse_unified_diff
from ai_code_reviewer.models import LanguageId, SkippedItem


def test_discover_repo_skips_binary_and_oversized(tmp_path: Path) -> None:
    (tmp_path / "good.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "bin.py").write_bytes(b"\x00\x01\x02\x03")
    (tmp_path / "big.py").write_text("a = '1'\n" * 500, encoding="utf-8")
    (tmp_path / "bad_utf8.py").write_bytes(b"# \xff\xfe comment\nx = 2\n")

    skipped: list[SkippedItem] = []
    cfg = ScanConfig(max_file_size_bytes=2000)
    files, texts = discover_repo(tmp_path, cfg, None, skipped)

    found_names = {f.path for f in files}
    assert "good.py" in found_names
    assert "bad_utf8.py" in found_names
    assert "bin.py" not in found_names
    assert "big.py" not in found_names
    assert any("bin.py" in s.target and "Binary" in s.reason for s in skipped)
    assert any("big.py" in s.target and "max_file_size_bytes" in s.reason for s in skipped)
    assert any("bad_utf8.py" in s.target and "latin-1" in s.reason for s in skipped)
    assert texts["good.py"] == "x = 1\n"


def test_language_detection_h_disambiguation(tmp_path: Path) -> None:
    (tmp_path / "c_hdr.h").write_text("int add(int a, int b);\n", encoding="utf-8")
    (tmp_path / "cpp_hdr.h").write_text("#include <vector>\nnamespace app { class Foo {}; }\n", encoding="utf-8")
    (tmp_path / "script").write_text("#!/usr/bin/env python3\nprint('hi')\n", encoding="utf-8")

    skipped: list[SkippedItem] = []
    files, _ = discover_repo(tmp_path, ScanConfig(), None, skipped)
    lang_map = {f.path: f.language for f in files}
    assert lang_map["c_hdr.h"] == LanguageId.C
    assert lang_map["cpp_hdr.h"] == LanguageId.CPP
    assert lang_map["script"] == LanguageId.PYTHON


def test_parse_unified_diff_and_reject_traversal(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("a = 1\nb = 2\nc = 3\n", encoding="utf-8")
    diff = """diff --git a/app.py b/app.py
--- a/app.py
+++ b/app.py
@@ -1,0 +2,2 @@
+b = 2
+c = 3
diff --git a/../evil.py b/../evil.py
--- a/../evil.py
+++ b/../evil.py
@@ -0,0 +1,1 @@
+x = 1
"""
    parsed = parse_unified_diff(diff)
    assert parsed["app.py"] == {2, 3}

    skipped: list[SkippedItem] = []
    files, _ = discover_git_diff(tmp_path, "HEAD", ScanConfig(), None, skipped, diff_text=diff)
    assert [f.path for f in files] == ["app.py"]
    assert files[0].changed_lines == {2, 3}
    assert any("evil.py" in s.target for s in skipped)
