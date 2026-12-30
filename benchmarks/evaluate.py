"""Benchmark evaluator: measures precision, recall, F1, and missed bugs per language,
comparing the full AI Code Reviewer pipeline (scanners + Tree-sitter AST/taint + secrets + SQL)
against external scanners alone.

Usage:
    python benchmarks/evaluate.py [--languages python,javascript,...] [--output reports/benchmark.md]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

# Ensure src is importable when invoked directly
ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from ai_code_reviewer.config import ReviewerConfig
from ai_code_reviewer.core.engine import run_review
from ai_code_reviewer.models import Finding


def _cwe_matches(expected: str, actual: str | None, aliases: list[str] | None = None) -> bool:
    if not actual:
        return False
    exp_set = {expected.upper()} | {a.upper() for a in (aliases or [])}
    return actual.upper() in exp_set


def _score_report(
    manifest: dict[str, Any],
    findings: list[Finding],
    line_tolerance: int = 3,
) -> dict[str, Any]:
    expected_bugs: list[dict[str, Any]] = manifest.get("vulnerable_cases", [])
    safe_files: set[str] = {s.replace("\\", "/") for s in manifest.get("safe_files", [])}

    matched_bug_ids: set[str] = set()
    used_finding_idx: set[int] = set()
    missed_bugs: list[dict[str, Any]] = []

    for bug in expected_bugs:
        bfile = bug["file"].replace("\\", "/")
        bline = int(bug["line"])
        bcwe = bug["cwe"]
        aliases = bug.get("cwe_aliases", [])
        hit_idx: int | None = None
        for idx, f in enumerate(findings):
            if idx in used_finding_idx:
                continue
            if f.file.replace("\\", "/") != bfile:
                continue
            if abs(f.line - bline) <= line_tolerance and _cwe_matches(bcwe, f.cwe, aliases):
                hit_idx = idx
                break
        if hit_idx is not None:
            matched_bug_ids.add(bug["id"])
            used_finding_idx.add(hit_idx)
        else:
            missed_bugs.append(bug)

    tp = len(matched_bug_ids)
    fn = len(expected_bugs) - tp

    # False positives: any finding reported in a labelled safe file
    # (extra findings on vulnerable lines with other CWEs are counted separately as noise)
    fp_findings = [
        f for f in findings if f.file.replace("\\", "/") in safe_files
    ]
    fp = len(fp_findings)

    precision = (tp / (tp + fp)) if (tp + fp) > 0 else None
    recall = (tp / (tp + fn)) if (tp + fn) > 0 else 1.0
    if precision is None:
        f1 = 0.0
    else:
        f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0

    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "expected": len(expected_bugs),
        "safe_files": len(safe_files),
        "total_findings": len(findings),
        "precision": round(precision, 4) if precision is not None else None,
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "missed_bugs": [
            {"id": b["id"], "file": b["file"], "line": b["line"], "cwe": b["cwe"]}
            for b in missed_bugs
        ],
        "false_positive_details": [
            {"file": f.file, "line": f.line, "cwe": f.cwe, "rule": f.rule_id, "source": f.source}
            for f in fp_findings
        ],
    }


def evaluate_language(lang_dir: Path) -> dict[str, Any]:
    manifest_path = lang_dir / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    cfg = ReviewerConfig()
    # Keep benchmark offline-safe and deterministic
    cfg.llm.enabled = False

    # 1. Scanners alone
    scanners_report = run_review(lang_dir, cfg, scanners_only=True)
    scanners_score = _score_report(manifest, scanners_report.findings)

    # 2. Full reviewer pipeline (scanners + AST/taint + secrets + embedded SQL)
    full_report = run_review(lang_dir, cfg, scanners_only=False)
    full_score = _score_report(manifest, full_report.findings)

    return {
        "language": manifest["language"],
        "scanners_run": [
            {"name": s.name, "executed": s.executed, "available": s.available, "requires_build": s.requires_build}
            for s in full_report.scanners
        ],
        "scanners_only": scanners_score,
        "full_pipeline": full_score,
    }


def format_markdown(results: list[dict[str, Any]]) -> str:
    lines = [
        "# Benchmark Results: Full Pipeline vs Scanners Alone",
        "",
        "All metrics measured on labelled vulnerable and safe samples in `benchmarks/<lang>/`.",
        "Note: LLM judge was disabled during deterministic CI benchmarking; enable Ollama to measure LLM triage lift.",
        "",
        "| Language | Mode | Expected | TP | FP | FN | Precision | Recall | F1 |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for r in results:
        lang = r["language"]
        for mode_key, mode_label in [("scanners_only", "Scanners only"), ("full_pipeline", "Full pipeline")]:
            s = r[mode_key]
            prec_str = f"{s['precision']*100:.1f}%" if s["precision"] is not None else "N/A"
            lines.append(
                f"| {lang} | {mode_label} | {s['expected']} | {s['tp']} | {s['fp']} | {s['fn']} | "
                f"{prec_str} | {s['recall']*100:.1f}% | {s['f1']*100:.1f}% |"
            )
    lines.append("")
    lines.append("## Missed Bugs & False Positives")
    lines.append("")
    for r in results:
        lines.append(f"### {r['language']}")
        sc_names = ", ".join(
            f"`{s['name']}` ({'ran' if s['executed'] else 'skipped'}{', build required' if s['requires_build'] else ''})"
            for s in r["scanners_run"]
        )
        lines.append(f"- **Scanners:** {sc_names or 'none'}")
        so_missed = r["scanners_only"]["missed_bugs"]
        fp_missed = r["full_pipeline"]["missed_bugs"]
        lines.append(
            f"- **Missed (scanners only):** "
            + (", ".join(f"`{b['id']}` ({b['cwe']} at {b['file']}:{b['line']})" for b in so_missed) if so_missed else "none")
        )
        lines.append(
            f"- **Missed (full pipeline):** "
            + (", ".join(f"`{b['id']}` ({b['cwe']} at {b['file']}:{b['line']})" for b in fp_missed) if fp_missed else "none")
        )
        fp_fps = r["full_pipeline"]["false_positive_details"]
        if fp_fps:
            lines.append(
                f"- **False positives on safe files (full pipeline):** "
                + ", ".join(f"`{x['file']}:{x['line']}` ({x['cwe']}, `{x['source']}`)" for x in fp_fps)
            )
        else:
            lines.append("- **False positives on safe files (full pipeline):** none")
        lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Evaluate AI Code Reviewer against labelled benchmarks.")
    parser.add_argument("--languages", default="", help="Comma-separated languages (default: all with manifest.json).")
    parser.add_argument("--json-out", default="", help="Optional path to write JSON benchmark output.")
    parser.add_argument("--md-out", default="", help="Optional path to write Markdown benchmark output.")
    args = parser.parse_args()

    bench_root = Path(__file__).resolve().parent
    wanted = {x.strip().lower() for x in args.languages.split(",") if x.strip()}
    results: list[dict[str, Any]] = []

    for sub in sorted(bench_root.iterdir()):
        if not sub.is_dir() or not (sub / "manifest.json").is_file():
            continue
        if wanted and sub.name.lower() not in wanted:
            continue
        results.append(evaluate_language(sub))

    md = format_markdown(results)
    print(md)

    if args.json_out:
        out_p = Path(args.json_out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(results, indent=2), encoding="utf-8")
    if args.md_out:
        out_p = Path(args.md_out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(md, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
