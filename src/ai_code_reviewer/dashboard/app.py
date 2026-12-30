"""FastAPI backend powering the AI Code Reviewer local security dashboard.

Security guarantees:
- Binds to 127.0.0.1 by default (CLI option).
- Never serves or reads arbitrary host files: code snippets are served strictly from
  secret-redacted snapshots saved inside scan history records.
- GitHub URLs are strictly validated and cloned read-only into temporary directories
  with hooks/symlinks/submodules disabled; temp dirs are always deleted after scan.
- All report exports apply strict escaping (HTML) and schema validation (SARIF/JSON).
"""

from __future__ import annotations

import csv
import io
import json
import sys
import tempfile
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse, PlainTextResponse, Response
from pydantic import BaseModel, Field

from ai_code_reviewer.config import ReviewerConfig
from ai_code_reviewer.core.engine import build_default_registry, run_review
from ai_code_reviewer.core.github_clone import clone_github_repo, fetch_pr_diff, parse_github_url
from ai_code_reviewer.core.history import (
    capture_finding_snippets,
    compare_scans,
    default_history_dir,
    delete_scan,
    list_scans,
    load_scan_record,
    load_scan_report,
    save_scan,
    update_triage,
)
from ai_code_reviewer.core.html_report import render_html
from ai_code_reviewer.core.llm.ollama import OllamaJudge
from ai_code_reviewer.core.reporter import render_json, render_markdown
from ai_code_reviewer.core.sarif import render_sarif
from ai_code_reviewer.models import LanguageId, ScanReport, Severity

_STATIC_DIR = Path(__file__).resolve().parent / "static"

_LANG_EXT = {
    LanguageId.PYTHON: ".py",
    LanguageId.JAVASCRIPT: ".js",
    LanguageId.JAVA: ".java",
    LanguageId.CSHARP: ".cs",
    LanguageId.C: ".c",
    LanguageId.CPP: ".cpp",
    LanguageId.SQL: ".sql",
}


def _csv_safe(value: object) -> str:
    """Neutralize spreadsheet formula injection (CWE-1236) in exported CSV cells."""
    s = str(value if value is not None else "")
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s


def _render_csv(report: ScanReport) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "Severity", "Confidence", "ConfidenceScore", "CWE", "OWASP",
        "Language", "File", "Line", "Title", "Source", "RuleID", "Evidence", "SuggestedFix",
    ])
    for f in report.findings:
        writer.writerow([
            _csv_safe(f.severity.value.upper()),
            _csv_safe(f.confidence.value.upper()),
            f"{f.confidence_score:.2f}",
            _csv_safe(f.cwe or ""),
            _csv_safe(f.owasp or ""),
            _csv_safe(f.language.value if f.language else ""),
            _csv_safe(f.file),
            f.line,
            _csv_safe(f.title),
            _csv_safe(f.source),
            _csv_safe(f.rule_id),
            _csv_safe(f.evidence),
            _csv_safe(f.suggested_fix),
        ])
    return buf.getvalue()


class LocalScanRequest(BaseModel):
    path: str = Field(min_length=1)
    diff_ref: str | None = None
    min_severity: Severity = Severity.INFO
    scanners_only: bool = False
    llm_enabled: bool = False
    llm_provider: str = "ollama"
    llm_model: str = "qwen2.5-coder:7b"
    llm_base_url: str = "http://localhost:11434"
    label: str = ""


class GitHubScanRequest(BaseModel):
    url: str = Field(min_length=3)
    min_severity: Severity = Severity.INFO
    scanners_only: bool = False
    llm_enabled: bool = False
    llm_provider: str = "ollama"
    llm_model: str = "qwen2.5-coder:7b"
    llm_base_url: str = "http://localhost:11434"
    max_repo_mb: int = Field(default=200, ge=5, le=1000)


class TriageUpdateRequest(BaseModel):
    fingerprint: str = Field(min_length=4, max_length=128)
    status: str
    note: str = Field(default="", max_length=500)


class SnippetScanRequest(BaseModel):
    code: str = Field(min_length=1, max_length=250_000)
    language: LanguageId = LanguageId.PYTHON
    filename: str = ""
    min_severity: Severity = Severity.INFO
    llm_enabled: bool = False
    llm_model: str = "qwen2.5-coder:7b"
    llm_base_url: str = "http://localhost:11434"


def _build_config(
    *,
    min_severity: Severity,
    llm_enabled: bool,
    llm_provider: str,
    llm_model: str,
    llm_base_url: str,
) -> ReviewerConfig:
    cfg = ReviewerConfig()
    cfg.report.min_severity = min_severity
    cfg.llm.enabled = llm_enabled
    cfg.llm.provider = llm_provider
    cfg.llm.model = llm_model
    cfg.llm.base_url = llm_base_url
    return cfg


def create_app(history_dir: Path | None = None, repo_root: Path | None = None) -> FastAPI:
    app = FastAPI(title="AI Code Reviewer Dashboard", version="0.1.0")
    hdir = history_dir or default_history_dir()
    project_root = repo_root or Path(__file__).resolve().parent.parent.parent.parent

    @app.get("/", response_class=HTMLResponse)
    def index() -> HTMLResponse:
        html_path = _STATIC_DIR / "index.html"
        if not html_path.is_file():
            raise HTTPException(status_code=500, detail="Dashboard UI file missing.")
        return HTMLResponse(content=html_path.read_text(encoding="utf-8"))

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {"status": "ok", "mode": "read-only-static-analysis"}

    @app.get("/api/ollama/models")
    def get_ollama_models(base_url: str = "http://localhost:11434") -> dict[str, Any]:
        # Only allow probing localhost Ollama endpoints (SSRF safety)
        if not base_url.startswith(("http://localhost", "http://127.0.0.1")):
            raise HTTPException(status_code=400, detail="Only localhost Ollama URLs are allowed for model discovery.")
        judge = OllamaJudge(base_url=base_url)
        available = judge.is_available()
        models = judge.list_models() if available else []
        return {"available": available, "models": models}

    @app.get("/api/plugins")
    def get_plugins() -> dict[str, Any]:
        reg = build_default_registry()
        return {
            "plugins": [
                {
                    "language": p.language.value,
                    "extensions": list(p.extensions),
                    "limits": p.limits().model_dump(mode="json"),
                }
                for p in reg.all()
            ]
        }

    @app.get("/api/history")
    def get_history() -> dict[str, Any]:
        return {"scans": list_scans(history_dir=hdir)}

    @app.get("/api/history/{scan_id}")
    def get_scan(scan_id: str) -> dict[str, Any]:
        try:
            rec = load_scan_record(scan_id, history_dir=hdir)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        return rec

    @app.delete("/api/history/{scan_id}")
    def remove_scan(scan_id: str) -> dict[str, Any]:
        try:
            delete_scan(scan_id, history_dir=hdir)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"deleted": scan_id}

    @app.post("/api/history/{scan_id}/triage")
    def set_triage(scan_id: str, body: TriageUpdateRequest) -> dict[str, Any]:
        try:
            entry = update_triage(
                scan_id,
                body.fingerprint,
                body.status,
                body.note,
                history_dir=hdir,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        return {"fingerprint": body.fingerprint, "triage": entry}

    @app.get("/api/history/{base_id}/compare/{current_id}")
    def diff_scans(base_id: str, current_id: str) -> dict[str, Any]:
        try:
            base_rep = load_scan_report(base_id, history_dir=hdir)
            curr_rep = load_scan_report(current_id, history_dir=hdir)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        return {
            "base_id": base_id,
            "current_id": current_id,
            **compare_scans(base_rep, curr_rep),
        }

    @app.get("/api/history/{scan_id}/export/{fmt}")
    def export_scan(scan_id: str, fmt: str) -> Response:
        try:
            rep = load_scan_report(scan_id, history_dir=hdir)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

        fmt_l = fmt.lower()
        if fmt_l == "json":
            return PlainTextResponse(
                render_json(rep),
                media_type="application/json",
                headers={"Content-Disposition": f'attachment; filename="{scan_id}.json"'},
            )
        if fmt_l in ("md", "markdown"):
            return PlainTextResponse(
                render_markdown(rep),
                media_type="text/markdown",
                headers={"Content-Disposition": f'attachment; filename="{scan_id}.md"'},
            )
        if fmt_l == "sarif":
            return PlainTextResponse(
                render_sarif(rep),
                media_type="application/sarif+json",
                headers={"Content-Disposition": f'attachment; filename="{scan_id}.sarif"'},
            )
        if fmt_l == "html":
            return HTMLResponse(
                render_html(rep),
                headers={"Content-Disposition": f'attachment; filename="{scan_id}.html"'},
            )
        if fmt_l == "csv":
            return PlainTextResponse(
                _render_csv(rep),
                media_type="text/csv",
                headers={"Content-Disposition": f'attachment; filename="{scan_id}.csv"'},
            )
        raise HTTPException(status_code=400, detail=f"Unsupported export format: {fmt}")


    @app.post("/api/scan/snippet")
    def scan_snippet(req: SnippetScanRequest) -> dict[str, Any]:
        ext = _LANG_EXT[req.language]
        safe_name = Path(req.filename).name if req.filename.strip() else f"snippet{ext}"
        if not safe_name.endswith(ext):
            safe_name = f"snippet{ext}"
        cfg = _build_config(
            min_severity=req.min_severity,
            llm_enabled=req.llm_enabled,
            llm_provider="ollama",
            llm_model=req.llm_model,
            llm_base_url=req.llm_base_url,
        )
        with tempfile.TemporaryDirectory(prefix="acr_snip_") as td:
            td_path = Path(td)
            file_path = td_path / safe_name
            file_path.write_text(req.code, encoding="utf-8")
            report = run_review(td_path, cfg)
            report = report.model_copy(update={"target_root": f"snippet://{safe_name}"})
            snippets = capture_finding_snippets(td_path, report)
        scan_id = save_scan(
            report,
            label=f"Snippet ({safe_name})",
            source_kind="snippet",
            snippets=snippets,
            history_dir=hdir,
        )
        return load_scan_record(scan_id, history_dir=hdir)

    @app.post("/api/scan/local")
    def scan_local(req: LocalScanRequest) -> dict[str, Any]:
        target = Path(req.path).expanduser()
        if not target.exists():
            raise HTTPException(status_code=400, detail=f"Path does not exist: {target}")
        cfg = _build_config(
            min_severity=req.min_severity,
            llm_enabled=req.llm_enabled,
            llm_provider=req.llm_provider,
            llm_model=req.llm_model,
            llm_base_url=req.llm_base_url,
        )
        git_ref = req.diff_ref.strip() if req.diff_ref and req.diff_ref.strip() else None
        report: ScanReport = run_review(
            target,
            cfg,
            git_ref=git_ref,
            scanners_only=req.scanners_only,
        )
        scan_root = target.resolve() if target.is_dir() else target.resolve().parent
        snippets = capture_finding_snippets(scan_root, report)
        scan_id = save_scan(
            report,
            label=req.label.strip() or target.name,
            source_kind="local",
            snippets=snippets,
            history_dir=hdir,
        )
        return load_scan_record(scan_id, history_dir=hdir)

    @app.post("/api/scan/github")
    def scan_github(req: GitHubScanRequest) -> dict[str, Any]:
        try:
            gh = parse_github_url(req.url)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        cfg = _build_config(
            min_severity=req.min_severity,
            llm_enabled=req.llm_enabled,
            llm_provider=req.llm_provider,
            llm_model=req.llm_model,
            llm_base_url=req.llm_base_url,
        )

        diff_text: str | None = None
        if gh.pull_number is not None:
            try:
                diff_text = fetch_pr_diff(gh)
            except Exception as exc:
                raise HTTPException(status_code=502, detail=str(exc)) from exc

        try:
            with clone_github_repo(gh, max_repo_mb=req.max_repo_mb) as repo_dir:
                report = run_review(
                    repo_dir,
                    cfg,
                    git_ref=f"PR#{gh.pull_number}" if gh.pull_number else None,
                    diff_text=diff_text,
                    scanners_only=req.scanners_only,
                )
                # Replace ephemeral temp path with clean GitHub display identifier
                report = report.model_copy(update={"target_root": gh.original_url})
                snippets = capture_finding_snippets(repo_dir, report)
        except RuntimeError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc

        scan_id = save_scan(
            report,
            label=gh.display_name,
            source_kind="github",
            snippets=snippets,
            history_dir=hdir,
        )
        return load_scan_record(scan_id, history_dir=hdir)

    @app.get("/api/benchmarks")
    def get_benchmarks() -> dict[str, Any]:
        cached = project_root / "reports" / "benchmark.json"
        if cached.is_file():
            try:
                return {"results": json.loads(cached.read_text(encoding="utf-8")), "cached": True}
            except (OSError, json.JSONDecodeError):
                pass
        bench_dir = project_root / "benchmarks"
        if not bench_dir.is_dir():
            return {"results": [], "cached": False}
        # Import evaluator dynamically
        if str(bench_dir) not in sys.path:
            sys.path.insert(0, str(bench_dir))
        try:
            import evaluate  # type: ignore[import-not-found]
            results = []
            for sub in sorted(bench_dir.iterdir()):
                if sub.is_dir() and (sub / "manifest.json").is_file():
                    results.append(evaluate.evaluate_language(sub))
            return {"results": results, "cached": False}
        except Exception as exc:
            raise HTTPException(status_code=500, detail=f"Benchmark evaluation failed: {exc}") from exc

    return app


app = create_app()
