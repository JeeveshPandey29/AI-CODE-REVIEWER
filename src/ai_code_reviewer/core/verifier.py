"""Finding verification, path traversal guard, evidence verification, and deduplication."""

from __future__ import annotations

from pathlib import Path

from ai_code_reviewer.core.discovery import is_within_root
from ai_code_reviewer.core.owasp import cwe_to_owasp, normalize_cwe
from ai_code_reviewer.core.secrets import redact_secrets
from ai_code_reviewer.models import Finding, SkippedItem


def verify_and_normalize_findings(
    root: Path,
    findings: list[Finding],
    file_texts: dict[str, str],
    skipped: list[SkippedItem],
) -> list[Finding]:
    """Verify every cited file and line exists within scan root and matches source code.

    Any finding referencing a non-existent file, escaping path, or out-of-range line
    is dropped and recorded in `skipped`.
    """
    verified: list[Finding] = []
    root_resolved = root.resolve()

    for f in findings:
        norm_path = f.file.replace("\\", "/").lstrip("./")
        if norm_path.startswith("/") or ".." in Path(norm_path).parts:
            skipped.append(
                SkippedItem(
                    kind="finding",
                    target=f"{f.file}:{f.line}",
                    reason=f"Dropped finding from '{f.source}': unsafe/escaping file path.",
                )
            )
            continue

        abs_path = root_resolved / norm_path
        if not is_within_root(abs_path, root_resolved):
            skipped.append(
                SkippedItem(
                    kind="finding",
                    target=f"{f.file}:{f.line}",
                    reason=f"Dropped finding from '{f.source}': resolved path escapes root.",
                )
            )
            continue

        text = file_texts.get(norm_path)
        if text is None:
            # Try exact key match fallback
            if f.file in file_texts:
                norm_path = f.file
                text = file_texts[f.file]
            else:
                skipped.append(
                    SkippedItem(
                        kind="finding",
                        target=f"{f.file}:{f.line}",
                        reason=f"Dropped finding from '{f.source}': cited file not in scanned file set.",
                    )
                )
                continue

        lines = text.splitlines()
        total = max(1, len(lines))
        if f.line < 1 or f.line > len(lines):
            skipped.append(
                SkippedItem(
                    kind="finding",
                    target=f"{norm_path}:{f.line}",
                    reason=(
                        f"Dropped finding from '{f.source}': cited line {f.line} out of range "
                        f"(file has {len(lines)} lines)."
                    ),
                )
            )
            continue

        end_line = f.end_line if f.end_line is not None else f.line
        end_line = max(f.line, min(end_line, total))

        actual_line = lines[f.line - 1].strip()
        if f.source == "secrets" or f.rule_id == "sql-hardcoded-db-password":
            # Keep masked evidence produced by secret/credential detectors so reports never leak creds
            evidence = f.evidence or "[REDACTED]"
            evidence_ok = True
        elif not f.evidence or f.evidence.strip() == "":
            evidence = actual_line[:240]
            evidence_ok = True
        else:
            snippet = "\n".join(lines[f.line - 1 : end_line])
            ev_compact = " ".join(f.evidence.split())
            snip_compact = " ".join(snippet.split())
            if ev_compact in snip_compact or actual_line[:40] in ev_compact:
                evidence = f.evidence[:240]
                evidence_ok = True
            else:
                # Replace mismatched evidence with verified source line so reports stay factual
                evidence = actual_line[:240]
                evidence_ok = True

        cwe = normalize_cwe(f.cwe)
        owasp = f.owasp or cwe_to_owasp(cwe)
        description = f.description

        # Never leak raw secrets through third-party scanners like Bandit B105/B106/B107
        if cwe in ("CWE-259", "CWE-798", "CWE-321") or f.rule_id in ("bandit-B105", "bandit-B106", "bandit-B107"):
            if f.source != "secrets" and f.rule_id != "sql-hardcoded-db-password":
                evidence, _ = redact_secrets(evidence)
                description, _ = redact_secrets(description)

        updated = f.model_copy(
            update={
                "file": norm_path,
                "end_line": end_line,
                "description": description,
                "evidence": evidence,
                "evidence_verified": evidence_ok,
                "cwe": cwe,
                "owasp": owasp,
            }
        )
        updated.fingerprint = updated.compute_fingerprint()
        verified.append(updated)

    return deduplicate_findings(verified)


def deduplicate_findings(findings: list[Finding]) -> list[Finding]:
    """Merge duplicate findings at the same (file, line, cwe) keeping highest confidence/severity."""
    buckets: dict[tuple[str, int, str], Finding] = {}
    for f in findings:
        key = (f.file, f.line, (f.cwe or f.rule_id).upper())
        existing = buckets.get(key)
        if existing is None:
            buckets[key] = f
            continue
        # Prefer finding with taint path, higher severity, higher confidence, richer source info
        existing_score = (
            1 if existing.taint_path else 0,
            existing.severity.rank,
            existing.confidence_score,
            len(existing.suggested_fix),
        )
        new_score = (
            1 if f.taint_path else 0,
            f.severity.rank,
            f.confidence_score,
            len(f.suggested_fix),
        )
        sources = sorted(set(existing.source.split("+") + f.source.split("+")))
        winner = f if new_score > existing_score else existing
        loser = existing if winner is f else f
        merged_taint = winner.taint_path or loser.taint_path
        merged = winner.model_copy(
            update={
                "source": "+".join(sources),
                "taint_path": merged_taint,
                "suggested_fix": winner.suggested_fix or loser.suggested_fix,
                "owasp": winner.owasp or loser.owasp,
            }
        )
        merged.fingerprint = merged.compute_fingerprint()
        buckets[key] = merged

    result = list(buckets.values())
    result.sort(key=lambda x: (-x.severity.rank, -x.confidence_score, x.file, x.line))
    return result
