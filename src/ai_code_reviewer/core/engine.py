"""Main review engine orchestrating discovery, plugins, secrets, SQL, verification, and LLM judging."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from ai_code_reviewer import __version__
from ai_code_reviewer.config import ReviewerConfig
from ai_code_reviewer.core.discovery import discover_git_diff, discover_repo
from ai_code_reviewer.core.embedded_sql import scan_embedded_sql
from ai_code_reviewer.core.llm.base import LLMJudge
from ai_code_reviewer.core.llm.cloud import OpenAICompatJudge
from ai_code_reviewer.core.llm.ollama import OllamaJudge
from ai_code_reviewer.core.plugin import AnalysisContext, PluginRegistry
from ai_code_reviewer.core.secrets import scan_secrets
from ai_code_reviewer.core.semgrep_runner import run_semgrep
from ai_code_reviewer.core.verifier import verify_and_normalize_findings
from ai_code_reviewer.models import (
    Finding,
    LanguageId,
    LLMVerdictStatus,
    ScannerStatus,
    ScanReport,
    SkippedItem,
    SourceFile,
)


def build_default_registry() -> PluginRegistry:
    """Register all available language plugins."""
    registry = PluginRegistry()
    # Import plugins defensively as they are added incrementally
    for mod_path, cls_name in [
        ("ai_code_reviewer.plugins.python_plugin", "PythonPlugin"),
        ("ai_code_reviewer.plugins.javascript_plugin", "JavaScriptPlugin"),
        ("ai_code_reviewer.plugins.java_plugin", "JavaPlugin"),
        ("ai_code_reviewer.plugins.csharp_plugin", "CSharpPlugin"),
        ("ai_code_reviewer.plugins.c_plugin", "CPlugin"),
        ("ai_code_reviewer.plugins.cpp_plugin", "CppPlugin"),
        ("ai_code_reviewer.plugins.sql_plugin", "SQLPlugin"),
    ]:
        try:
            mod = __import__(mod_path, fromlist=[cls_name])
            cls = getattr(mod, cls_name)
            registry.register(cls())
        except ImportError:
            continue
    return registry


def _create_llm_judge(config: ReviewerConfig, skipped: list[SkippedItem]) -> LLMJudge | None:
    if not config.llm.enabled:
        return None
    provider = config.llm.provider.lower()
    if provider == "ollama":
        judge = OllamaJudge(
            model=config.llm.model,
            base_url=config.llm.base_url,
            timeout_seconds=config.llm.timeout_seconds,
            redact_secrets_flag=config.llm.redact_secrets,
        )
        if not judge.is_available():
            skipped.append(
                SkippedItem(
                    kind="llm",
                    target=f"ollama:{config.llm.model}",
                    reason=f"Ollama server not reachable at {config.llm.base_url}; skipping LLM judging.",
                )
            )
            return None
        return judge
    if provider == "openai_compat":
        return OpenAICompatJudge(
            model=config.llm.model,
            base_url=config.llm.base_url,
            api_key_env=config.llm.api_key_env,
            timeout_seconds=config.llm.timeout_seconds,
        )
    skipped.append(
        SkippedItem(
            kind="llm",
            target=provider,
            reason=f"Unsupported LLM provider '{provider}'; skipping LLM judging.",
        )
    )
    return None


def run_review(
    target: Path,
    config: ReviewerConfig | None = None,
    *,
    registry: PluginRegistry | None = None,
    git_ref: str | None = None,
    diff_text: str | None = None,
    llm_judge: LLMJudge | None = None,
    scanners_only: bool = False,
) -> ScanReport:
    """Run a complete read-only security review on a repository or git diff."""
    cfg = config or ReviewerConfig()
    reg = registry or build_default_registry()
    root = target.resolve()
    if root.is_file():
        scan_root = root.parent
    else:
        scan_root = root

    skipped: list[SkippedItem] = []
    scanner_statuses: list[ScannerStatus] = []

    if git_ref is not None or diff_text is not None:
        mode = "diff"
        files, file_texts = discover_git_diff(
            scan_root,
            git_ref or "HEAD",
            cfg.scan,
            reg,
            skipped,
            diff_text=diff_text,
        )
    else:
        mode = "repo"
        files, file_texts = discover_repo(root, cfg.scan, reg, skipped)

    ctx = AnalysisContext(
        root=scan_root,
        config=cfg,
        files=files,
        file_texts=file_texts,
        skipped=skipped,
        scanner_statuses=scanner_statuses,
    )

    raw_findings: list[Finding] = []

    # Group files by detected language
    by_lang: dict[LanguageId, list[SourceFile]] = {}
    for sf in files:
        by_lang.setdefault(sf.language, []).append(sf)

    # Shared Semgrep pass across all selected files (when enabled)
    if cfg.scanners.semgrep.enabled and files:
        raw_findings.extend(
            run_semgrep(
                scan_root,
                files,
                config_ref=cfg.scanners.semgrep.config,
                timeout_seconds=cfg.scanners.semgrep.timeout_seconds,
                language_label="all",
                skipped=skipped,
                scanner_statuses=scanner_statuses,
            )
        )

    # Per-language plugin passes (isolated so one plugin failure never crashes the run)
    limits_list = []
    for lang, lang_files in sorted(by_lang.items(), key=lambda x: x[0].value):
        plugin = reg.get(lang)
        if plugin is None:
            continue
        limits_list.append(plugin.limits())
        try:
            raw_findings.extend(plugin.analyze(ctx, lang_files, scanners_only=scanners_only))
        except Exception as exc:
            skipped.append(
                SkippedItem(
                    kind="scanner",
                    target=f"plugin:{lang.value}",
                    reason=f"Plugin raised unexpected error (contained): {exc}",
                )
            )

    if not scanners_only:
        # Shared secrets detector
        if cfg.scanners.secrets.enabled:
            secret_count = 0
            for sf in files:
                hits = scan_secrets(sf, ctx.get_text(sf.path), min_entropy=cfg.scanners.secrets.min_entropy)
                raw_findings.extend(hits)
                secret_count += len(hits)
            scanner_statuses.append(
                ScannerStatus(
                    name="secrets",
                    language="all",
                    available=True,
                    executed=True,
                    findings_count=secret_count,
                    note="Regex + Shannon entropy + placeholder filter (masked evidence)",
                )
            )

        # Shared embedded SQL detector (for host languages)
        if cfg.scanners.embedded_sql.enabled:
            esql_count = 0
            for sf in files:
                if sf.language == LanguageId.SQL:
                    continue
                hits = scan_embedded_sql(sf, ctx.get_text(sf.path))
                raw_findings.extend(hits)
                esql_count += len(hits)
            scanner_statuses.append(
                ScannerStatus(
                    name="embedded-sql",
                    language="non-sql",
                    available=True,
                    executed=True,
                    findings_count=esql_count,
                    note="Detects dynamic SQL string construction in host languages",
                )
            )

    # If reviewing a git diff, restrict findings to modified/added lines
    if mode == "diff":
        diff_lines_by_file = {sf.path: sf.changed_lines for sf in files if sf.changed_lines is not None}
        filtered_raw: list[Finding] = []
        for f in raw_findings:
            allowed = diff_lines_by_file.get(f.file)
            if allowed is None:
                continue
            if f.line in allowed:
                filtered_raw.append(f)
        raw_findings = filtered_raw

    # Verify every cited file and line, verify evidence, normalize CWE/OWASP, deduplicate
    findings = verify_and_normalize_findings(scan_root, raw_findings, file_texts, skipped)

    # LLM judge step (optional, scoped context only, prompt-injection hardened)
    judge = llm_judge if llm_judge is not None else _create_llm_judge(cfg, skipped)
    filtered_fps: list[Finding] = []
    if judge is not None and findings:
        judged: list[Finding] = []
        for idx, f in enumerate(findings):
            if idx >= cfg.llm.max_findings:
                judged.append(f)
                continue
            text = ctx.get_text(f.file)
            judgment = judge.judge(f, text, context_lines=cfg.llm.context_lines)
            updates: dict = {"llm_judgment": judgment}
            if judgment.severity_adjustment is not None and not judgment.injection_warning:
                updates["severity"] = judgment.severity_adjustment
            if judgment.suggested_fix and not f.suggested_fix:
                updates["suggested_fix"] = judgment.suggested_fix
            if judgment.confidence is not None:
                updates["confidence"] = judgment.confidence
                updates["confidence_score"] = judgment.confidence.score
            updated_f = f.model_copy(update=updates)
            if judgment.status == LLMVerdictStatus.FALSE_POSITIVE and not cfg.report.include_false_positives:
                filtered_fps.append(updated_f)
            else:
                judged.append(updated_f)
        findings = judged

    # Apply minimum severity filter
    min_rank = cfg.report.min_severity.rank
    findings = [f for f in findings if f.severity.rank >= min_rank]
    findings.sort(key=lambda x: (-x.severity.rank, -x.confidence_score, x.file, x.line))

    files_by_lang = {lang.value: len(lfs) for lang, lfs in sorted(by_lang.items(), key=lambda x: x[0].value)}
    sev_counter = Counter(f.severity.value for f in findings)
    cwe_counter = Counter(f.cwe for f in findings if f.cwe)

    return ScanReport(
        tool_version=__version__,
        generated_at=datetime.now(timezone.utc).isoformat(),
        target_root=str(scan_root),
        mode=mode,
        git_ref=git_ref,
        files_scanned=len(files),
        files_by_language=files_by_lang,
        findings=findings,
        filtered_false_positives=filtered_fps,
        skipped=skipped,
        scanners=scanner_statuses,
        language_limits=limits_list,
        summary={
            "total_findings": len(findings),
            "filtered_false_positives": len(filtered_fps),
            "by_severity": dict(sev_counter),
            "by_cwe": dict(cwe_counter.most_common(20)),
        },
    )
