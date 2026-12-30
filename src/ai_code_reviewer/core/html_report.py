"""Standalone self-contained HTML report generator with strict XSS escaping."""

from __future__ import annotations

import html

from ai_code_reviewer.models import ScanReport


def _esc(val: object) -> str:
    return html.escape(str(val or ""), quote=True)


def render_html(report: ScanReport) -> str:
    sev_counts = report.summary.get("by_severity", {})
    cards = "".join(
        f'<div class="card sev-{s}"><div class="label">{s.upper()}</div>'
        f'<div class="num">{int(sev_counts.get(s, 0))}</div></div>'
        for s in ("critical", "high", "medium", "low", "info")
    )

    rows: list[str] = []
    for f in report.findings:
        taint_html = ""
        if f.taint_path:
            steps = "".join(
                f"<li><code>{_esc(st.kind)}</code> at <code>{_esc(st.file)}:{int(st.line)}</code> "
                f"— <code>{_esc(st.symbol)}</code> {_esc(st.detail)}</li>"
                for st in f.taint_path
            )
            taint_html = f'<div class="block"><strong>Taint trace:</strong><ul>{steps}</ul></div>'
        llm_html = ""
        if f.llm_judgment and f.llm_judgment.status.value != "skipped":
            warn = " ⚠ PROMPT-INJECTION GUARD" if f.llm_judgment.injection_warning else ""
            llm_html = (
                f'<div class="block"><strong>LLM Verdict:</strong> '
                f'<code>{_esc(f.llm_judgment.status.value)}</code>{_esc(warn)} — '
                f'{_esc(f.llm_judgment.rationale)}</div>'
            )
        fix_html = (
            f'<div class="block fix"><strong>Suggested Fix:</strong> {_esc(f.suggested_fix)}</div>'
            if f.suggested_fix
            else ""
        )
        rows.append(
            f"""<article class="finding sev-border-{_esc(f.severity.value)}">
  <header>
    <span class="badge sev-{_esc(f.severity.value)}">{_esc(f.severity.value.upper())}</span>
    <h3>{_esc(f.title)}</h3>
  </header>
  <div class="meta">
    <span><strong>File:</strong> <code>{_esc(f.file)}:{int(f.line)}</code></span>
    <span><strong>CWE:</strong> {_esc(f.cwe or "N/A")}</span>
    <span><strong>OWASP:</strong> {_esc(f.owasp or "N/A")}</span>
    <span><strong>Confidence:</strong> {_esc(f.confidence.value.upper())} ({f.confidence_score:.2f})</span>
    <span><strong>Source:</strong> <code>{_esc(f.source)}</code></span>
  </div>
  <pre><code>{_esc(f.evidence)}</code></pre>
  <p>{_esc(f.description)}</p>
  {taint_html}
  {llm_html}
  {fix_html}
</article>"""
        )

    skipped_rows = "".join(
        f"<tr><td><code>{_esc(s.kind)}</code></td><td><code>{_esc(s.target)}</code></td>"
        f"<td>{'yes' if s.requires_build else 'no'}</td><td>{_esc(s.reason)}</td></tr>"
        for s in report.skipped
    )
    skipped_section = (
        f"""<section><h2>Skipped Items ({len(report.skipped)})</h2>
<table><thead><tr><th>Kind</th><th>Target</th><th>Requires Build</th><th>Reason</th></tr></thead>
<tbody>{skipped_rows}</tbody></table></section>"""
        if report.skipped
        else ""
    )

    findings_body = "\n".join(rows) if rows else "<p>No security findings reported.</p>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>AI Code Reviewer Report</title>
<style>
  :root {{ --bg:#0f172a; --panel:#1e293b; --text:#e2e8f0; --muted:#94a3b8; --border:#334155; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--text); line-height:1.5; }}
  main {{ max-width:1100px; margin:0 auto; padding:2rem 1.25rem; }}
  h1,h2,h3 {{ margin-top:0; }}
  .subtitle {{ color:var(--muted); margin-bottom:1.5rem; font-size:0.95rem; }}
  .cards {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(130px,1fr)); gap:0.75rem; margin-bottom:1.75rem; }}
  .card {{ background:var(--panel); border:1px solid var(--border); border-radius:10px; padding:0.9rem 1rem; }}
  .card .label {{ font-size:0.72rem; color:var(--muted); letter-spacing:0.06em; }}
  .card .num {{ font-size:1.8rem; font-weight:700; margin-top:0.2rem; }}
  .finding {{ background:var(--panel); border:1px solid var(--border); border-left-width:5px; border-radius:10px; padding:1rem 1.15rem; margin-bottom:1rem; }}
  .finding header {{ display:flex; align-items:center; gap:0.65rem; flex-wrap:wrap; margin-bottom:0.5rem; }}
  .finding h3 {{ margin:0; font-size:1.05rem; }}
  .meta {{ display:flex; flex-wrap:wrap; gap:0.9rem; color:var(--muted); font-size:0.84rem; margin-bottom:0.7rem; }}
  pre {{ background:#020617; border:1px solid var(--border); border-radius:8px; padding:0.75rem; overflow-x:auto; font-size:0.84rem; margin:0.5rem 0; }}
  .badge {{ padding:0.15rem 0.5rem; border-radius:999px; font-size:0.72rem; font-weight:700; color:#fff; }}
  .sev-critical {{ color:#fca5a5; }} .badge.sev-critical {{ background:#dc2626; }} .sev-border-critical {{ border-left-color:#dc2626; }}
  .sev-high {{ color:#fdba74; }} .badge.sev-high {{ background:#ea580c; }} .sev-border-high {{ border-left-color:#ea580c; }}
  .sev-medium {{ color:#fde047; }} .badge.sev-medium {{ background:#ca8a04; }} .sev-border-medium {{ border-left-color:#ca8a04; }}
  .sev-low {{ color:#93c5fd; }} .badge.sev-low {{ background:#2563eb; }} .sev-border-low {{ border-left-color:#2563eb; }}
  .sev-info {{ color:#cbd5e1; }} .badge.sev-info {{ background:#475569; }} .sev-border-info {{ border-left-color:#475569; }}
  .block {{ font-size:0.88rem; margin-top:0.55rem; }}
  .fix {{ background:rgba(16,185,129,0.1); border:1px solid rgba(16,185,129,0.3); padding:0.5rem 0.7rem; border-radius:6px; }}
  table {{ width:100%; border-collapse:collapse; background:var(--panel); border:1px solid var(--border); border-radius:8px; overflow:hidden; font-size:0.85rem; }}
  th,td {{ text-align:left; padding:0.55rem 0.7rem; border-bottom:1px solid var(--border); vertical-align:top; }}
  th {{ color:var(--muted); font-size:0.78rem; text-transform:uppercase; }}
  code {{ font-family:ui-monospace,SFMono-Regular,Consolas,monospace; }}
</style>
</head>
<body>
<main>
  <h1>AI Code Reviewer Security Report</h1>
  <div class="subtitle">
    Target: <code>{_esc(report.target_root)}</code> · Mode: <code>{_esc(report.mode)}</code> ·
    Files: {int(report.files_scanned)} · Findings: {len(report.findings)} · Generated: {_esc(report.generated_at)}
  </div>
  <div class="cards">{cards}</div>
  <section>
    <h2>Findings</h2>
    {findings_body}
  </section>
  {skipped_section}
</main>
</body>
</html>"""
