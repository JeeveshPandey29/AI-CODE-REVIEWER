"""Local scan history, triage status persistence, and scan-to-scan comparison.

Stores snapshots under `reports/history/<scan_id>.json` along with redacted code
snippets captured at scan time so the dashboard never reads arbitrary host files
and works even after temporary GitHub clones are deleted.
"""

from __future__ import annotations

import json
import re
import secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ai_code_reviewer.core.secrets import redact_secrets
from ai_code_reviewer.models import Finding, ScanReport

_SCAN_ID_RE = re.compile(r"^[A-Za-z0-9_-]{6,64}$")
VALID_TRIAGE_STATUSES = ("open", "confirmed", "false_positive", "accepted_risk")


def default_history_dir(base: Path | None = None) -> Path:
    root = base if base is not None else Path.cwd()
    return root / "reports" / "history"


def _validate_scan_id(scan_id: str) -> str:
    if not _SCAN_ID_RE.fullmatch(scan_id):
        raise ValueError(f"Invalid scan id: {scan_id!r}")
    return scan_id


def capture_finding_snippets(
    target_root: Path,
    report: ScanReport,
    context_lines: int = 8,
) -> dict[str, dict[str, Any]]:
    """Capture bounded, secret-redacted snippets for each finding (keyed by fingerprint)."""
    snippets: dict[str, dict[str, Any]] = {}
    file_cache: dict[str, list[str]] = {}
    root_resolved = target_root.resolve()

    for f in report.findings:
        key = f.fingerprint or f.compute_fingerprint()
        if f.file not in file_cache:
            try:
                p = (root_resolved / f.file).resolve()
                p.relative_to(root_resolved)
                raw = p.read_text(encoding="utf-8", errors="replace")
                file_cache[f.file] = raw.splitlines()
            except (OSError, ValueError):
                file_cache[f.file] = []
        lines = file_cache[f.file]
        if not lines:
            continue
        start = max(1, f.line - context_lines)
        end = min(len(lines), (f.end_line or f.line) + context_lines)
        window = []
        for ln in range(start, end + 1):
            safe_line, _ = redact_secrets(lines[ln - 1])
            window.append({"line": ln, "text": safe_line, "highlight": f.line <= ln <= (f.end_line or f.line)})
        snippets[key] = {"file": f.file, "start_line": start, "end_line": end, "lines": window}
    return snippets


def save_scan(
    report: ScanReport,
    *,
    label: str = "",
    source_kind: str = "local",
    snippets: dict[str, dict[str, Any]] | None = None,
    history_dir: Path | None = None,
) -> str:
    hdir = history_dir or default_history_dir()
    hdir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    scan_id = f"scan_{ts}_{secrets.token_hex(4)}"

    payload: dict[str, Any] = {
        "scan_id": scan_id,
        "label": label or Path(report.target_root).name,
        "source_kind": source_kind,
        "saved_at": datetime.now(timezone.utc).isoformat(),
        "report": report.model_dump(mode="json"),
        "triage": {},
        "snippets": snippets or {},
    }
    (hdir / f"{scan_id}.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return scan_id


def list_scans(history_dir: Path | None = None) -> list[dict[str, Any]]:
    hdir = history_dir or default_history_dir()
    if not hdir.exists():
        return []
    items: list[dict[str, Any]] = []
    for p in sorted(hdir.glob("scan_*.json"), reverse=True):
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            rep = data.get("report", {})
            items.append(
                {
                    "scan_id": data.get("scan_id", p.stem),
                    "label": data.get("label", p.stem),
                    "source_kind": data.get("source_kind", "local"),
                    "saved_at": data.get("saved_at", rep.get("generated_at", "")),
                    "target_root": rep.get("target_root", ""),
                    "mode": rep.get("mode", "repo"),
                    "files_scanned": rep.get("files_scanned", 0),
                    "total_findings": len(rep.get("findings", [])),
                    "by_severity": (rep.get("summary") or {}).get("by_severity", {}),
                    "languages": list((rep.get("files_by_language") or {}).keys()),
                }
            )
        except (OSError, json.JSONDecodeError):
            continue
    return items


def load_scan_record(scan_id: str, history_dir: Path | None = None) -> dict[str, Any]:
    sid = _validate_scan_id(scan_id)
    hdir = history_dir or default_history_dir()
    path = (hdir / f"{sid}.json").resolve()
    if not path.is_file() or path.parent != hdir.resolve():
        raise FileNotFoundError(f"Scan not found: {sid}")
    return json.loads(path.read_text(encoding="utf-8"))


def load_scan_report(scan_id: str, history_dir: Path | None = None) -> ScanReport:
    rec = load_scan_record(scan_id, history_dir=history_dir)
    return ScanReport.model_validate(rec["report"])


def update_triage(
    scan_id: str,
    fingerprint: str,
    status: str,
    note: str = "",
    history_dir: Path | None = None,
) -> dict[str, Any]:
    if status not in VALID_TRIAGE_STATUSES:
        raise ValueError(f"Invalid triage status '{status}'. Must be one of {VALID_TRIAGE_STATUSES}.")
    sid = _validate_scan_id(scan_id)
    hdir = history_dir or default_history_dir()
    path = (hdir / f"{sid}.json").resolve()
    rec = load_scan_record(sid, history_dir=hdir)
    triage = rec.setdefault("triage", {})
    triage[fingerprint] = {
        "status": status,
        "note": note[:500],
        "updated_at": datetime.now(timezone.utc).isoformat(),
    }
    path.write_text(json.dumps(rec, indent=2), encoding="utf-8")
    return triage[fingerprint]


def delete_scan(scan_id: str, history_dir: Path | None = None) -> None:
    sid = _validate_scan_id(scan_id)
    hdir = history_dir or default_history_dir()
    path = (hdir / f"{sid}.json").resolve()
    if path.is_file() and path.parent == hdir.resolve():
        path.unlink()


def compare_scans(
    base_report: ScanReport,
    current_report: ScanReport,
) -> dict[str, Any]:
    """Compare two scans by finding fingerprint to identify new, fixed, and persisting findings."""
    def _fp(f: Finding) -> str:
        return f.fingerprint or f.compute_fingerprint()

    base_map = {_fp(f): f for f in base_report.findings}
    curr_map = {_fp(f): f for f in current_report.findings}

    new_keys = sorted(set(curr_map) - set(base_map))
    fixed_keys = sorted(set(base_map) - set(curr_map))
    persisting_keys = sorted(set(curr_map) & set(base_map))

    def _brief(f: Finding) -> dict[str, Any]:
        return {
            "fingerprint": _fp(f),
            "title": f.title,
            "file": f.file,
            "line": f.line,
            "cwe": f.cwe,
            "severity": f.severity.value,
            "source": f.source,
        }

    return {
        "new_count": len(new_keys),
        "fixed_count": len(fixed_keys),
        "persisting_count": len(persisting_keys),
        "new_findings": [_brief(curr_map[k]) for k in new_keys],
        "fixed_findings": [_brief(base_map[k]) for k in fixed_keys],
        "persisting_findings": [_brief(curr_map[k]) for k in persisting_keys],
    }
