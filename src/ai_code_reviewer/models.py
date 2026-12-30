"""Core Pydantic data models for findings, reports, skips, and metadata."""

from __future__ import annotations

import hashlib
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class LanguageId(str, Enum):
    PYTHON = "python"
    JAVASCRIPT = "javascript"
    JAVA = "java"
    CSHARP = "csharp"
    C = "c"
    CPP = "cpp"
    SQL = "sql"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return {
            Severity.INFO: 0,
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }[self]


class Confidence(str, Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

    @property
    def score(self) -> float:
        return {Confidence.LOW: 0.35, Confidence.MEDIUM: 0.65, Confidence.HIGH: 0.9}[self]


class LLMVerdictStatus(str, Enum):
    CONFIRMED = "confirmed"
    FALSE_POSITIVE = "false_positive"
    UNCERTAIN = "uncertain"
    SKIPPED = "skipped"
    ERROR = "error"


class SourceFile(BaseModel):
    """Represents a source file selected for static analysis (never executed/imported)."""

    path: str = Field(description="Relative POSIX path from scan root.")
    language: LanguageId
    size_bytes: int
    line_count: int
    changed_lines: set[int] | None = Field(
        default=None,
        description="If reviewing a git diff, the set of added/modified 1-indexed line numbers.",
    )
    is_diff: bool = False


class TaintStep(BaseModel):
    file: str
    line: int
    symbol: str
    kind: str  # "source", "propagate", "call", "sink"
    detail: str = ""


class LLMJudgment(BaseModel):
    status: LLMVerdictStatus = LLMVerdictStatus.SKIPPED
    confidence: Confidence | None = None
    severity_adjustment: Severity | None = None
    rationale: str = ""
    suggested_fix: str = ""
    provider: str = ""
    model: str = ""
    injection_warning: bool = False


class Finding(BaseModel):
    """A verified security finding."""

    file: str
    line: int = Field(ge=1)
    end_line: int | None = Field(default=None, ge=1)
    column: int | None = Field(default=None, ge=1)
    language: LanguageId | None = None
    title: str
    description: str
    evidence: str
    cwe: str | None = Field(default=None, description="Normalized CWE identifier, e.g. 'CWE-89'.")
    owasp: str | None = Field(
        default=None,
        description="OWASP Top 10:2025 category when applicable.",
    )
    severity: Severity
    confidence: Confidence
    confidence_score: float = Field(default=0.65, ge=0.0, le=1.0)
    suggested_fix: str = ""
    source: str = Field(description="Analyzer or scanner name that generated the finding.")
    rule_id: str = ""
    taint_path: list[TaintStep] = Field(default_factory=list)
    llm_judgment: LLMJudgment | None = None
    evidence_verified: bool = False
    fingerprint: str = ""

    def compute_fingerprint(self) -> str:
        cwe_part = (self.cwe or "").upper()
        norm_ev = " ".join(self.evidence.split())[:200]
        raw = f"{self.file}|{self.line}|{cwe_part}|{self.rule_id}|{norm_ev}"
        return hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()[:16]


class SkippedItem(BaseModel):
    """Tracks any skipped file, scanner, or analysis step so failures are never silent."""

    kind: str  # "file", "scanner", "llm", "parse"
    target: str
    reason: str
    requires_build: bool = False


class ScannerStatus(BaseModel):
    name: str
    language: str
    available: bool
    executed: bool
    requires_build: bool = False
    findings_count: int = 0
    note: str = ""
    duration_ms: int = 0


class LanguageLimits(BaseModel):
    """Explicitly documents what AST/call-graph/taint analysis can and cannot prove."""

    language: LanguageId
    parser: str
    call_graph_scope: str
    taint_tracking_scope: str
    known_limits: list[str]
    external_scanners: list[str]


class CallGraphNode(BaseModel):
    name: str
    file: str
    line: int
    end_line: int
    language: LanguageId


class CallGraphEdge(BaseModel):
    caller: str
    callee: str
    file: str
    line: int


class ScanReport(BaseModel):
    tool_version: str = "0.1.0"
    generated_at: str
    target_root: str
    mode: str  # "repo" or "diff"
    git_ref: str | None = None
    files_scanned: int
    files_by_language: dict[str, int] = Field(default_factory=dict)
    findings: list[Finding] = Field(default_factory=list)
    filtered_false_positives: list[Finding] = Field(default_factory=list)
    skipped: list[SkippedItem] = Field(default_factory=list)
    scanners: list[ScannerStatus] = Field(default_factory=list)
    language_limits: list[LanguageLimits] = Field(default_factory=list)
    summary: dict[str, Any] = Field(default_factory=dict)
    safety_notes: list[str] = Field(
        default_factory=lambda: [
            "Reviewed code was never executed, built, or imported.",
            "Reviewed files were never modified automatically.",
            "Scanners requiring a build (e.g. .NET Roslyn analyzers) are skipped by default.",
            "Code and comments are treated as untrusted data during LLM judging.",
            "Secrets are redacted before any cloud LLM call.",
        ]
    )
