"""Configuration schema and safe YAML loader."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field

from ai_code_reviewer.models import LanguageId, Severity


class ScanConfig(BaseModel):
    languages: list[LanguageId] = Field(default_factory=list)
    exclude_dirs: list[str] = Field(
        default_factory=lambda: [
            ".git",
            ".venv",
            "venv",
            "node_modules",
            "__pycache__",
            "dist",
            "build",
            "bin",
            "obj",
            "target",
            ".mypy_cache",
            ".pytest_cache",
        ]
    )
    max_file_size_bytes: int = Field(default=1_048_576, ge=1024)
    follow_symlinks: bool = False


class SemgrepConfig(BaseModel):
    enabled: bool = True
    config: str | None = None
    timeout_seconds: int = Field(default=120, ge=5, le=600)


class BanditConfig(BaseModel):
    enabled: bool = True
    timeout_seconds: int = Field(default=60, ge=5, le=600)


class CppcheckConfig(BaseModel):
    enabled: bool = True
    timeout_seconds: int = Field(default=120, ge=5, le=600)


class FlawfinderConfig(BaseModel):
    enabled: bool = True
    timeout_seconds: int = Field(default=60, ge=5, le=600)
    min_level: int = Field(default=1, ge=0, le=5)


class DotnetAnalyzersConfig(BaseModel):
    """Requires building reviewed code (`dotnet build`)! Disabled by default."""

    enabled: bool = False
    allow_build: bool = False
    timeout_seconds: int = Field(default=180, ge=10, le=600)


class EslintSecurityConfig(BaseModel):
    enabled: bool = True
    timeout_seconds: int = Field(default=90, ge=5, le=600)


class SecretsConfig(BaseModel):
    enabled: bool = True
    min_entropy: float = Field(default=3.5, ge=2.0, le=6.0)


class TaintConfig(BaseModel):
    enabled: bool = True


class EmbeddedSQLConfig(BaseModel):
    enabled: bool = True


class ScannersConfig(BaseModel):
    semgrep: SemgrepConfig = Field(default_factory=SemgrepConfig)
    bandit: BanditConfig = Field(default_factory=BanditConfig)
    cppcheck: CppcheckConfig = Field(default_factory=CppcheckConfig)
    flawfinder: FlawfinderConfig = Field(default_factory=FlawfinderConfig)
    dotnet_analyzers: DotnetAnalyzersConfig = Field(default_factory=DotnetAnalyzersConfig)
    eslint_security: EslintSecurityConfig = Field(default_factory=EslintSecurityConfig)
    secrets: SecretsConfig = Field(default_factory=SecretsConfig)
    taint: TaintConfig = Field(default_factory=TaintConfig)
    embedded_sql: EmbeddedSQLConfig = Field(default_factory=EmbeddedSQLConfig)


class LLMConfig(BaseModel):
    enabled: bool = False
    provider: str = "ollama"  # ollama | openai_compat | anthropic | gemini
    model: str = "qwen2.5-coder:7b"
    base_url: str = "http://localhost:11434"
    api_key_env: str | None = None
    redact_secrets: bool = True
    context_lines: int = Field(default=12, ge=3, le=50)
    timeout_seconds: int = Field(default=60, ge=5, le=300)
    max_findings: int = Field(default=50, ge=1, le=500)


class ReportConfig(BaseModel):
    formats: list[str] = Field(default_factory=lambda: ["json", "markdown"])
    min_severity: Severity = Severity.INFO
    include_false_positives: bool = False
    output_dir: str | None = None


class ReviewerConfig(BaseModel):
    scan: ScanConfig = Field(default_factory=ScanConfig)
    scanners: ScannersConfig = Field(default_factory=ScannersConfig)
    llm: LLMConfig = Field(default_factory=LLMConfig)
    report: ReportConfig = Field(default_factory=ReportConfig)


def load_config(config_path: Path | None = None) -> ReviewerConfig:
    """Load configuration using yaml.safe_load (never executes arbitrary YAML tags)."""
    if config_path is None:
        return ReviewerConfig()
    raw = config_path.read_text(encoding="utf-8")
    data: Any = yaml.safe_load(raw) or {}
    if not isinstance(data, dict):
        raise ValueError(f"Config file must be a YAML mapping: {config_path}")
    return ReviewerConfig.model_validate(data)
