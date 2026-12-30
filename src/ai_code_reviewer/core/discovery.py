"""Repository discovery, git diff parsing, language detection, and safe file reading.

Safety guarantees:
- Never executes, imports, or builds target files.
- Never follows symlinks unless explicitly allowed (and still refuses escaping root).
- Never crashes on binary files, invalid UTF-8, oversized files, or permission errors.
- Records every skipped file with a concrete reason.
"""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

from ai_code_reviewer.config import ScanConfig
from ai_code_reviewer.core.plugin import PluginRegistry
from ai_code_reviewer.models import LanguageId, SkippedItem, SourceFile

_BINARY_CHECK_BYTES = 8192

_SHEBANG_MAP: dict[str, LanguageId] = {
    "python": LanguageId.PYTHON,
    "python3": LanguageId.PYTHON,
    "node": LanguageId.JAVASCRIPT,
    "nodejs": LanguageId.JAVASCRIPT,
}

# Fallback extension map (used even if a plugin isn't registered yet)
DEFAULT_EXTENSIONS: dict[str, LanguageId] = {
    ".py": LanguageId.PYTHON,
    ".pyw": LanguageId.PYTHON,
    ".js": LanguageId.JAVASCRIPT,
    ".mjs": LanguageId.JAVASCRIPT,
    ".cjs": LanguageId.JAVASCRIPT,
    ".jsx": LanguageId.JAVASCRIPT,
    ".java": LanguageId.JAVA,
    ".cs": LanguageId.CSHARP,
    ".c": LanguageId.C,
    ".h": LanguageId.C,
    ".cc": LanguageId.CPP,
    ".cpp": LanguageId.CPP,
    ".cxx": LanguageId.CPP,
    ".hpp": LanguageId.CPP,
    ".hh": LanguageId.CPP,
    ".hxx": LanguageId.CPP,
    ".sql": LanguageId.SQL,
}

_CPP_HEADER_HINTS = re.compile(
    r"(^\s*#\s*include\s*<(iostream|vector|string|memory|map|unordered_map|algorithm|thread|mutex|sstream|fstream|optional|variant)>)"
    r"|(\b(namespace|class|template\s*<|std::|constexpr|nullptr|public:|private:|protected:)\b)",
    re.MULTILINE,
)

_DIFF_HEADER_RE = re.compile(r"^\+\+\+ b/(.+)$")
_HUNK_HEADER_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


def is_within_root(path: Path, root: Path) -> bool:
    """Return True only if resolved path stays inside resolved root."""
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


def _looks_binary(raw: bytes) -> bool:
    sample = raw[:_BINARY_CHECK_BYTES]
    if b"\x00" in sample:
        return True
    return False


def _decode_safe(raw: bytes) -> tuple[str, bool]:
    """Decode bytes safely; returns (text, had_encoding_issues)."""
    try:
        return raw.decode("utf-8").replace("\r\n", "\n"), False
    except UnicodeDecodeError:
        try:
            return raw.decode("utf-8-sig").replace("\r\n", "\n"), False
        except UnicodeDecodeError:
            return raw.decode("latin-1", errors="replace").replace("\r\n", "\n"), True


def detect_language(
    path: Path,
    text: str,
    registry: PluginRegistry | None = None,
) -> LanguageId | None:
    ext = path.suffix.lower()

    # Disambiguate .h headers between C and C++ based on content hints
    if ext == ".h" and _CPP_HEADER_HINTS.search(text[:8192]):
        return LanguageId.CPP

    if registry is not None:
        plugin = registry.by_extension(ext)
        if plugin is not None:
            return plugin.language

    if ext in DEFAULT_EXTENSIONS:
        return DEFAULT_EXTENSIONS[ext]

    # Shebang check for extensionless scripts
    first_line = text.splitlines()[0] if text else ""
    if first_line.startswith("#!"):
        tokens = re.split(r"[\s/]+", first_line[2:])
        for tok in tokens:
            lang = _SHEBANG_MAP.get(tok.lower())
            if lang is not None:
                return lang

    # Plugin content heuristics fallback
    if registry is not None:
        for plugin in registry.all():
            if plugin.matches_content(text[:4096]):
                return plugin.language

    return None


def _read_candidate(
    root: Path,
    abs_path: Path,
    scan_config: ScanConfig,
    registry: PluginRegistry | None,
    skipped: list[SkippedItem],
    changed_lines: set[int] | None = None,
    is_diff: bool = False,
) -> tuple[SourceFile, str] | None:
    try:
        rel_posix = abs_path.resolve().relative_to(root.resolve()).as_posix()
    except (ValueError, OSError):
        skipped.append(
            SkippedItem(
                kind="file",
                target=str(abs_path),
                reason="Path escapes scan root or could not be resolved.",
            )
        )
        return None

    if abs_path.is_symlink() and not scan_config.follow_symlinks:
        skipped.append(
            SkippedItem(kind="file", target=rel_posix, reason="Symlink skipped for safety.")
        )
        return None

    if not is_within_root(abs_path, root):
        skipped.append(
            SkippedItem(kind="file", target=rel_posix, reason="Resolved path escapes scan root.")
        )
        return None

    try:
        st = abs_path.stat()
    except OSError as exc:
        skipped.append(SkippedItem(kind="file", target=rel_posix, reason=f"Cannot stat: {exc}"))
        return None

    if not abs_path.is_file():
        return None

    if st.st_size > scan_config.max_file_size_bytes:
        skipped.append(
            SkippedItem(
                kind="file",
                target=rel_posix,
                reason=f"Exceeds max_file_size_bytes ({st.st_size} > {scan_config.max_file_size_bytes}).",
            )
        )
        return None

    try:
        raw = abs_path.read_bytes()
    except OSError as exc:
        skipped.append(SkippedItem(kind="file", target=rel_posix, reason=f"Cannot read: {exc}"))
        return None

    if _looks_binary(raw):
        skipped.append(SkippedItem(kind="file", target=rel_posix, reason="Binary file skipped."))
        return None

    text, had_encoding_issue = _decode_safe(raw)
    if had_encoding_issue:
        skipped.append(
            SkippedItem(
                kind="file",
                target=rel_posix,
                reason="Non-UTF-8 encoding decoded with latin-1 fallback (results may be approximate).",
            )
        )

    lang = detect_language(abs_path, text, registry)
    if lang is None:
        return None

    if scan_config.languages and lang not in scan_config.languages:
        return None

    # If a registry is provided, only include languages that have a registered plugin
    if registry is not None and registry.get(lang) is None:
        skipped.append(
            SkippedItem(
                kind="file",
                target=rel_posix,
                reason=f"Detected language '{lang.value}', but no plugin is registered.",
            )
        )
        return None

    line_count = len(text.splitlines())
    return (
        SourceFile(
            path=rel_posix,
            language=lang,
            size_bytes=st.st_size,
            line_count=line_count,
            changed_lines=changed_lines,
            is_diff=is_diff,
        ),
        text,
    )


def discover_repo(
    root: Path,
    scan_config: ScanConfig,
    registry: PluginRegistry | None,
    skipped: list[SkippedItem],
) -> tuple[list[SourceFile], dict[str, str]]:
    """Recursively discover files inside root without executing or following escaping links."""
    root = root.resolve()
    excluded = {d.lower() for d in scan_config.exclude_dirs}
    found: list[SourceFile] = []
    texts: dict[str, str] = {}

    if not root.exists():
        skipped.append(SkippedItem(kind="file", target=str(root), reason="Target path does not exist."))
        return found, texts

    if root.is_file():
        res = _read_candidate(root.parent, root, scan_config, registry, skipped)
        if res is not None:
            sf, text = res
            found.append(sf)
            texts[sf.path] = text
        return found, texts

    for dirpath, dirnames, filenames in os.walk(root, followlinks=scan_config.follow_symlinks):
        # Prune excluded directories in place
        dirnames[:] = sorted(
            d for d in dirnames if d.lower() not in excluded and not (
                (Path(dirpath) / d).is_symlink() and not scan_config.follow_symlinks
            )
        )
        for fname in sorted(filenames):
            abs_path = Path(dirpath) / fname
            res = _read_candidate(root, abs_path, scan_config, registry, skipped)
            if res is not None:
                sf, text = res
                found.append(sf)
                texts[sf.path] = text

    return found, texts


def parse_unified_diff(diff_text: str) -> dict[str, set[int]]:
    """Parse unified diff output into {relative_posix_path: {added/modified line numbers}}."""
    changes: dict[str, set[int]] = {}
    current_file: str | None = None
    new_line_no = 0

    for line in diff_text.splitlines():
        if line.startswith("diff --git "):
            current_file = None
            continue
        m_file = _DIFF_HEADER_RE.match(line)
        if m_file:
            candidate = m_file.group(1).strip()
            if candidate == "/dev/null":
                current_file = None
            else:
                current_file = candidate.replace("\\", "/")
                changes.setdefault(current_file, set())
            continue
        if current_file is None:
            continue
        m_hunk = _HUNK_HEADER_RE.match(line)
        if m_hunk:
            new_line_no = int(m_hunk.group(1))
            continue
        if line.startswith("+") and not line.startswith("+++"):
            changes[current_file].add(new_line_no)
            new_line_no += 1
        elif line.startswith("-") and not line.startswith("---"):
            continue
        elif line.startswith(" "):
            new_line_no += 1

    return changes


def discover_git_diff(
    root: Path,
    git_ref: str,
    scan_config: ScanConfig,
    registry: PluginRegistry | None,
    skipped: list[SkippedItem],
    diff_text: str | None = None,
) -> tuple[list[SourceFile], dict[str, str]]:
    """Discover files and added/changed line numbers from a git diff."""
    root = root.resolve()
    found: list[SourceFile] = []
    texts: dict[str, str] = {}

    if diff_text is None:
        # Never use shell=True; validate git_ref does not start with '-' (argument injection)
        if git_ref.startswith("-"):
            skipped.append(
                SkippedItem(
                    kind="scanner",
                    target="git-diff",
                    reason=f"Rejected invalid git ref starting with '-': {git_ref}",
                )
            )
            return found, texts
        cmd = ["git", "diff", "--unified=0", "--no-color", "--no-ext-diff", git_ref]
        try:
            proc = subprocess.run(
                cmd,
                cwd=str(root),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            skipped.append(
                SkippedItem(kind="scanner", target="git-diff", reason=f"git diff failed: {exc}")
            )
            return found, texts
        if proc.returncode not in (0, 1):
            skipped.append(
                SkippedItem(
                    kind="scanner",
                    target="git-diff",
                    reason=f"git diff exited with {proc.returncode}: {proc.stderr.strip()[:200]}",
                )
            )
            return found, texts
        diff_text = proc.stdout

    changed_map = parse_unified_diff(diff_text)
    for rel_path, lines in sorted(changed_map.items()):
        if not lines:
            continue
        if rel_path.startswith("/") or ".." in Path(rel_path).parts:
            skipped.append(
                SkippedItem(
                    kind="file",
                    target=rel_path,
                    reason="Unsafe path in git diff rejected.",
                )
            )
            continue
        abs_path = root / rel_path
        if not abs_path.exists():
            skipped.append(
                SkippedItem(kind="file", target=rel_path, reason="File in diff no longer exists.")
            )
            continue
        res = _read_candidate(
            root,
            abs_path,
            scan_config,
            registry,
            skipped,
            changed_lines=lines,
            is_diff=True,
        )
        if res is not None:
            sf, text = res
            found.append(sf)
            texts[sf.path] = text

    return found, texts
