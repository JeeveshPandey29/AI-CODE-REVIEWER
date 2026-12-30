"""Command-line interface for AI Code Reviewer."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

import typer
from rich.console import Console

from ai_code_reviewer.config import load_config
from ai_code_reviewer.core.engine import build_default_registry, run_review
from ai_code_reviewer.core.github_clone import clone_github_repo, fetch_pr_diff, parse_github_url
from ai_code_reviewer.core.history import capture_finding_snippets, save_scan
from ai_code_reviewer.core.html_report import render_html
from ai_code_reviewer.core.reporter import render_json, render_markdown
from ai_code_reviewer.core.sarif import render_sarif
from ai_code_reviewer.models import ScanReport, Severity

app = typer.Typer(
    name="ai-code-reviewer",
    help="Read-only static analysis and AI-judged security code reviewer.",
    no_args_is_help=True,
)
console = Console(stderr=True)


def _safe_write_output(output_path: Path, content: str) -> None:
    """Refuse to overwrite source code files with generated reports."""
    resolved_out = output_path.resolve()
    if resolved_out.exists() and resolved_out.suffix.lower() in {
        ".py", ".js", ".jsx", ".mjs", ".cjs", ".java", ".cs", ".c", ".h", ".cc", ".cpp", ".hpp", ".sql"
    }:
        raise typer.BadParameter(f"Refusing to overwrite a source code file: {resolved_out}")
    resolved_out.parent.mkdir(parents=True, exist_ok=True)
    resolved_out.write_text(content, encoding="utf-8")


def _emit_report(report: ScanReport, fmt: str, output: Optional[Path]) -> None:
    fmt_l = fmt.lower()
    if fmt_l == "json":
        text = render_json(report)
        if output:
            _safe_write_output(output, text)
            console.print(f"Wrote JSON report to {output}")
        else:
            typer.echo(text)
    elif fmt_l in ("markdown", "md"):
        text = render_markdown(report)
        if output:
            _safe_write_output(output, text)
            console.print(f"Wrote Markdown report to {output}")
        else:
            typer.echo(text)
    elif fmt_l == "sarif":
        text = render_sarif(report)
        if output:
            _safe_write_output(output, text)
            console.print(f"Wrote SARIF report to {output}")
        else:
            typer.echo(text)
    elif fmt_l == "html":
        text = render_html(report)
        if output:
            _safe_write_output(output, text)
            console.print(f"Wrote HTML report to {output}")
        else:
            typer.echo(text)
    elif fmt_l in ("both", "all"):
        out_dir = output or Path("reports")
        out_dir.mkdir(parents=True, exist_ok=True)
        _safe_write_output(out_dir / "review-report.json", render_json(report))
        _safe_write_output(out_dir / "review-report.md", render_markdown(report))
        if fmt_l == "all":
            _safe_write_output(out_dir / "review-report.sarif", render_sarif(report))
            _safe_write_output(out_dir / "review-report.html", render_html(report))
            console.print(f"Wrote JSON, Markdown, SARIF, and HTML reports to {out_dir}")
        else:
            console.print(f"Wrote reports to {out_dir / 'review-report.json'} and {out_dir / 'review-report.md'}")
    else:
        raise typer.BadParameter(f"Unknown format '{fmt}'. Use markdown, json, sarif, html, both, or all.")


@app.command()
def scan(
    target: Path = typer.Argument(Path("."), help="Repository directory or file to review (read-only)."),
    config: Optional[Path] = typer.Option(None, "--config", "-c", help="Path to YAML config file."),
    diff: Optional[str] = typer.Option(None, "--diff", help="Review only git diff against this ref (e.g. HEAD~1 or origin/main)."),
    format: str = typer.Option("markdown", "--format", "-f", help="Output format: markdown, json, sarif, html, both, or all."),
    output: Optional[Path] = typer.Option(None, "--output", "-o", help="Output file path (or directory for both/all)."),
    llm: bool = typer.Option(False, "--llm", help="Enable LLM judging of findings."),
    llm_provider: Optional[str] = typer.Option(None, "--llm-provider", help="LLM provider: ollama or openai_compat."),
    llm_model: Optional[str] = typer.Option(None, "--llm-model", help="LLM model name."),
    llm_base_url: Optional[str] = typer.Option(None, "--llm-base-url", help="LLM base URL."),
    min_severity: Optional[Severity] = typer.Option(None, "--min-severity", help="Minimum severity to report."),
    scanners_only: bool = typer.Option(False, "--scanners-only", help="Run only external scanners (baseline mode)."),
    save_history: bool = typer.Option(False, "--save-history", help="Save snapshot to reports/history for dashboard view."),
    fail_on: Optional[Severity] = typer.Option(None, "--fail-on", help="Exit with code 1 if any finding >= severity."),
) -> None:
    """Scan a repository or git diff for security vulnerabilities (never executes or edits reviewed code)."""
    cfg = load_config(config)
    if llm:
        cfg.llm.enabled = True
    if llm_provider:
        cfg.llm.provider = llm_provider
    if llm_model:
        cfg.llm.model = llm_model
    if llm_base_url:
        cfg.llm.base_url = llm_base_url
    if min_severity is not None:
        cfg.report.min_severity = min_severity

    report = run_review(target, cfg, git_ref=diff, scanners_only=scanners_only)
    if save_history:
        scan_root = target.resolve() if target.is_dir() else target.resolve().parent
        sid = save_scan(report, label=target.name, source_kind="local", snippets=capture_finding_snippets(scan_root, report))
        console.print(f"Saved scan snapshot: {sid}")

    _emit_report(report, format, output)
    if fail_on is not None and any(f.severity.rank >= fail_on.rank for f in report.findings):
        raise typer.Exit(code=1)


@app.command()
def github(
    url: str = typer.Argument(..., help="GitHub URL (https://github.com/owner/repo, .../tree/branch, .../pull/123, or owner/repo)."),
    format: str = typer.Option("markdown", "--format", "-f", help="Output format: markdown, json, sarif, html, both, or all."),
    output: Optional[Path] = typer.Option(None, "--output", "-o", help="Output file path (or directory for both/all)."),
    config: Optional[Path] = typer.Option(None, "--config", "-c", help="Path to YAML config file."),
    llm: bool = typer.Option(False, "--llm", help="Enable LLM judging (default Ollama)."),
    llm_model: Optional[str] = typer.Option(None, "--llm-model", help="LLM model name."),
    min_severity: Optional[Severity] = typer.Option(None, "--min-severity", help="Minimum severity to report."),
    scanners_only: bool = typer.Option(False, "--scanners-only", help="Run only external scanners (baseline mode)."),
    max_repo_mb: int = typer.Option(200, "--max-repo-mb", help="Abort if cloned repo exceeds this size."),
    save_history: bool = typer.Option(True, "--save-history/--no-save-history", help="Save scan snapshot for dashboard."),
    fail_on: Optional[Severity] = typer.Option(None, "--fail-on", help="Exit with code 1 if any finding >= severity."),
) -> None:
    """Safely shallow-clone and review a GitHub repository, branch, or pull request (read-only)."""
    gh = parse_github_url(url)
    cfg = load_config(config)
    if llm:
        cfg.llm.enabled = True
    if llm_model:
        cfg.llm.model = llm_model
    if min_severity is not None:
        cfg.report.min_severity = min_severity

    diff_text: str | None = None
    if gh.pull_number is not None:
        console.print(f"Fetching PR diff for {gh.display_name}...")
        diff_text = fetch_pr_diff(gh)

    console.print(f"Shallow-cloning {gh.clone_url} (hooks/symlinks/submodules disabled)...")
    with clone_github_repo(gh, max_repo_mb=max_repo_mb) as repo_dir:
        report = run_review(
            repo_dir,
            cfg,
            git_ref=f"PR#{gh.pull_number}" if gh.pull_number else None,
            diff_text=diff_text,
            scanners_only=scanners_only,
        )
        report = report.model_copy(update={"target_root": gh.original_url})
        if save_history:
            sid = save_scan(
                report,
                label=gh.display_name,
                source_kind="github",
                snippets=capture_finding_snippets(repo_dir, report),
            )
            console.print(f"Saved scan snapshot: {sid}")

    _emit_report(report, format, output)
    if fail_on is not None and any(f.severity.rank >= fail_on.rank for f in report.findings):
        raise typer.Exit(code=1)


@app.command()
def dashboard(
    host: str = typer.Option("127.0.0.1", "--host", help="Bind address (defaults to localhost for safety)."),
    port: int = typer.Option(8000, "--port", help="HTTP port for the dashboard."),
) -> None:
    """Launch the local interactive security dashboard web UI."""
    try:
        import uvicorn
    except ImportError as exc:
        raise typer.BadParameter("Dashboard requires uvicorn and fastapi: pip install fastapi uvicorn") from exc

    console.print(f"Starting AI Code Reviewer Dashboard at http://{host}:{port}")
    uvicorn.run("ai_code_reviewer.dashboard.app:app", host=host, port=port, reload=False)


@app.command()
def plugins() -> None:
    """List registered language plugins, scanners, and known analysis limits."""
    reg = build_default_registry()
    for p in reg.all():
        lim = p.limits()
        typer.echo(f"- {lim.language.value}: extensions={list(p.extensions)}, scanners={lim.external_scanners}")
        typer.echo(f"  call graph: {lim.call_graph_scope}")
        typer.echo(f"  taint: {lim.taint_tracking_scope}")
