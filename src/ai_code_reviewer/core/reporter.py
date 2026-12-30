"""JSON and Markdown report generators."""

from __future__ import annotations

import json

from ai_code_reviewer.models import ScanReport


def render_json(report: ScanReport) -> str:
    return json.dumps(report.model_dump(mode="json"), indent=2)


def _md_escape(text: str) -> str:
    return text.replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def render_markdown(report: ScanReport) -> str:
    lines: list[str] = []
    lines.append("# AI Code Reviewer Security Report")
    lines.append("")
    lines.append(f"- **Generated:** {report.generated_at}")
    lines.append(f"- **Target:** `{report.target_root}`")
    lines.append(f"- **Mode:** `{report.mode}`" + (f" (ref: `{report.git_ref}`)" if report.git_ref else ""))
    lines.append(f"- **Files scanned:** {report.files_scanned}")
    lines.append(f"- **Findings:** {len(report.findings)}")
    if report.filtered_false_positives:
        lines.append(f"- **Filtered false positives (LLM):** {len(report.filtered_false_positives)}")
    lines.append(f"- **Skipped items:** {len(report.skipped)}")
    lines.append("")

    if report.files_by_language:
        lines.append("## Files by Language")
        lines.append("")
        lines.append("| Language | Files |")
        lines.append("| --- | ---: |")
        for lang, count in sorted(report.files_by_language.items()):
            lines.append(f"| {lang} | {count} |")
        lines.append("")

    sev_counts = report.summary.get("by_severity", {})
    if sev_counts:
        lines.append("## Severity Summary")
        lines.append("")
        lines.append("| Severity | Count |")
        lines.append("| --- | ---: |")
        for sev in ("critical", "high", "medium", "low", "info"):
            if sev in sev_counts:
                lines.append(f"| {sev.upper()} | {sev_counts[sev]} |")
        lines.append("")

    lines.append("## Findings")
    lines.append("")
    if not report.findings:
        lines.append("No security findings reported.")
        lines.append("")
    else:
        for idx, f in enumerate(report.findings, start=1):
            sev = f.severity.value.upper()
            cwe = f.cwe or "N/A"
            owasp = f.owasp or "N/A"
            lines.append(f"### {idx}. [{sev}] {f.title}")
            lines.append("")
            lines.append(f"- **File:** `{f.file}` (line {f.line}" + (f"-{f.end_line}" if f.end_line and f.end_line != f.line else "") + ")")
            lines.append(f"- **CWE:** {cwe}")
            lines.append(f"- **OWASP:** {owasp}")
            lines.append(f"- **Severity:** {sev} | **Confidence:** {f.confidence.value.upper()} ({f.confidence_score:.2f})")
            lines.append(f"- **Source:** `{f.source}` (`{f.rule_id}`) | **Verified:** {'yes' if f.evidence_verified else 'no'}")
            if f.llm_judgment and f.llm_judgment.status.value != "skipped":
                inj = " (PROMPT-INJECTION WARNING)" if f.llm_judgment.injection_warning else ""
                lines.append(
                    f"- **LLM Verdict:** `{f.llm_judgment.status.value}`{inj} — {_md_escape(f.llm_judgment.rationale)}"
                )
            lines.append("")
            lines.append(f"**Evidence:**")
            lines.append("```")
            lines.append(f.evidence)
            lines.append("```")
            lines.append("")
            lines.append(f"**Description:** {f.description}")
            if f.taint_path:
                lines.append("")
                lines.append("**Taint Trace:**")
                for step in f.taint_path:
                    lines.append(f"- `{step.kind}` at `{step.file}:{step.line}` — `{step.symbol}` {step.detail}")
            if f.suggested_fix:
                lines.append("")
                lines.append(f"**Suggested Fix:** {f.suggested_fix}")
            lines.append("")

    if report.scanners:
        lines.append("## Scanners")
        lines.append("")
        lines.append("| Scanner | Language | Available | Executed | Findings | Requires Build | Note |")
        lines.append("| --- | --- | --- | --- | ---: | --- | --- |")
        for sc in report.scanners:
            lines.append(
                f"| `{sc.name}` | {sc.language} | {'yes' if sc.available else 'no'} | "
                f"{'yes' if sc.executed else 'no'} | {sc.findings_count} | "
                f"{'yes' if sc.requires_build else 'no'} | {_md_escape(sc.note)} |"
            )
        lines.append("")

    if report.skipped:
        lines.append("## Skipped Files, Scanners, and Findings")
        lines.append("")
        lines.append("| Kind | Target | Requires Build | Reason |")
        lines.append("| --- | --- | --- | --- |")
        for sk in report.skipped:
            lines.append(
                f"| `{sk.kind}` | `{_md_escape(sk.target)}` | {'yes' if sk.requires_build else 'no'} | "
                f"{_md_escape(sk.reason)} |"
            )
        lines.append("")

    if report.language_limits:
        lines.append("## Analysis Limits per Language")
        lines.append("")
        for lim in report.language_limits:
            lines.append(f"### {lim.language.value}")
            lines.append(f"- **Parser:** {lim.parser}")
            lines.append(f"- **Call graph scope:** {lim.call_graph_scope}")
            lines.append(f"- **Taint tracking scope:** {lim.taint_tracking_scope}")
            lines.append(f"- **External scanners:** {', '.join(lim.external_scanners)}")
            for item in lim.known_limits:
                lines.append(f"- Limit: {item}")
            lines.append("")

    lines.append("## Safety Guarantees")
    lines.append("")
    for note in report.safety_notes:
        lines.append(f"- {note}")
    lines.append("")

    return "\n".join(lines)
