"""Shared Semgrep runner using JSON output and bundled offline-safe rules."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ai_code_reviewer.core.owasp import cwe_to_owasp, normalize_cwe
from ai_code_reviewer.core.scanners import run_scanner_command, which_tool
from ai_code_reviewer.models import (
    Confidence,
    Finding,
    LanguageId,
    ScannerStatus,
    SkippedItem,
    SourceFile,
)
from ai_code_reviewer.models import Severity

_RULES_DIR = Path(__file__).resolve().parent.parent / "rules" / "semgrep"

_SEV_MAP: dict[str, Severity] = {
    "ERROR": Severity.HIGH,
    "WARNING": Severity.MEDIUM,
    "INFO": Severity.LOW,
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
}

_CONF_MAP: dict[str, Confidence] = {
    "HIGH": Confidence.HIGH,
    "MEDIUM": Confidence.MEDIUM,
    "LOW": Confidence.LOW,
}


def _extract_cwe(metadata: dict[str, Any]) -> str | None:
    raw = metadata.get("cwe")
    if isinstance(raw, list) and raw:
        return normalize_cwe(str(raw[0]))
    if isinstance(raw, str):
        return normalize_cwe(raw)
    return None


def _to_rel_posix(raw_path: str, root: Path) -> str:
    try:
        p = Path(raw_path)
        if not p.is_absolute():
            p = (root / p)
        return p.resolve().relative_to(root.resolve()).as_posix()
    except (ValueError, OSError):
        return raw_path.replace("\\", "/")


def run_semgrep(
    root: Path,
    files: list[SourceFile],
    *,
    config_ref: str | None = None,
    timeout_seconds: int = 120,
    language_label: str = "all",
    skipped: list[SkippedItem],
    scanner_statuses: list[ScannerStatus],
) -> list[Finding]:
    """Run Semgrep safely against an explicit list of files and parse JSON output."""
    if not files:
        return []

    exe = which_tool("semgrep")
    if not exe:
        msg = "Semgrep CLI not installed; skipped. Install via `pip install semgrep` (Windows is beta)."
        scanner_statuses.append(
            ScannerStatus(
                name="semgrep",
                language=language_label,
                available=False,
                executed=False,
                note=msg,
            )
        )
        skipped.append(SkippedItem(kind="scanner", target=f"semgrep:{language_label}", reason=msg))
        return []

    # Default to bundled local rules (offline-safe, never fetches remote code unasked)
    cfg = config_ref
    if not cfg:
        if _RULES_DIR.exists() and any(_RULES_DIR.glob("*.y*ml")):
            cfg = str(_RULES_DIR)
        else:
            msg = "No Semgrep config specified and no bundled rules found."
            scanner_statuses.append(
                ScannerStatus(
                    name="semgrep",
                    language=language_label,
                    available=True,
                    executed=False,
                    note=msg,
                )
            )
            skipped.append(SkippedItem(kind="scanner", target=f"semgrep:{language_label}", reason=msg))
            return []

    target_paths = [str((root / f.path).resolve()) for f in files]
    argv = [
        exe,
        "scan",
        "--json",
        "--no-git-ignore",
        "--metrics=off",
        "--disable-version-check",
        "--config",
        cfg,
        *target_paths,
    ]
    res = run_scanner_command(argv, cwd=root, timeout_seconds=timeout_seconds)
    if res.error:
        scanner_statuses.append(
            ScannerStatus(
                name="semgrep",
                language=language_label,
                available=res.available,
                executed=res.executed,
                duration_ms=res.duration_ms,
                note=res.error,
            )
        )
        skipped.append(SkippedItem(kind="scanner", target=f"semgrep:{language_label}", reason=res.error))
        return []

    try:
        payload = json.loads(res.stdout) if res.stdout.strip() else {}
    except json.JSONDecodeError as exc:
        err = f"Failed to parse Semgrep JSON output: {exc}"
        scanner_statuses.append(
            ScannerStatus(
                name="semgrep",
                language=language_label,
                available=True,
                executed=True,
                duration_ms=res.duration_ms,
                note=err,
            )
        )
        skipped.append(SkippedItem(kind="scanner", target=f"semgrep:{language_label}", reason=err))
        return []

    file_lang_map: dict[str, LanguageId] = {f.path: f.language for f in files}
    findings: list[Finding] = []
    for item in payload.get("results", []):
        rel_path = _to_rel_posix(str(item.get("path", "")), root)
        start = item.get("start", {}) or {}
        end = item.get("end", {}) or {}
        extra = item.get("extra", {}) or {}
        meta = extra.get("metadata", {}) or {}
        line_no = max(1, int(start.get("line", 1)))
        end_line = int(end.get("line", line_no))
        cwe = _extract_cwe(meta)
        raw_sev = str(extra.get("severity", "WARNING")).upper()
        sev = _SEV_MAP.get(raw_sev, Severity.MEDIUM)
        raw_conf = str(meta.get("confidence", "MEDIUM")).upper()
        conf = _CONF_MAP.get(raw_conf, Confidence.MEDIUM)
        fix = str(extra.get("fix") or meta.get("fix") or "")
        msg = str(extra.get("message", "Semgrep finding")).strip()
        evidence = str(extra.get("lines", "")).strip()[:240]
        if evidence == "requires login":
            evidence = ""
        rule_id = str(item.get("check_id", "semgrep-rule"))

        f = Finding(
            file=rel_path,
            line=line_no,
            end_line=end_line,
            column=int(start.get("col", 1)) if start.get("col") else None,
            language=file_lang_map.get(rel_path),
            title=rule_id.split(".")[-1].replace("-", " ").replace("_", " ").title(),
            description=msg,
            evidence=evidence,
            cwe=cwe,
            owasp=cwe_to_owasp(cwe),
            severity=sev,
            confidence=conf,
            confidence_score=conf.score,
            suggested_fix=fix,
            source="semgrep",
            rule_id=rule_id,
        )
        f.fingerprint = f.compute_fingerprint()
        findings.append(f)

    scanner_statuses.append(
        ScannerStatus(
            name="semgrep",
            language=language_label,
            available=True,
            executed=True,
            findings_count=len(findings),
            duration_ms=res.duration_ms,
            note=f"config={cfg}",
        )
    )
    return findings
