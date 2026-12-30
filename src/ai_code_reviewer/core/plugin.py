"""Language plug-in interface and registry."""

from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path

from ai_code_reviewer.config import ReviewerConfig
from ai_code_reviewer.models import (
    Finding,
    LanguageId,
    LanguageLimits,
    ScannerStatus,
    SkippedItem,
    SourceFile,
)


class AnalysisContext:
    """Shared context passed into every language plugin invocation."""

    def __init__(
        self,
        root: Path,
        config: ReviewerConfig,
        files: list[SourceFile],
        file_texts: dict[str, str],
        skipped: list[SkippedItem],
        scanner_statuses: list[ScannerStatus],
    ) -> None:
        self.root = root
        self.config = config
        self.files = files
        self.file_texts = file_texts
        self.skipped = skipped
        self.scanner_statuses = scanner_statuses

    def get_text(self, rel_path: str) -> str:
        return self.file_texts.get(rel_path, "")


class LanguagePlugin(ABC):
    """Abstract base class implemented by every language plugin."""

    language: LanguageId
    extensions: tuple[str, ...]
    shebang_keywords: tuple[str, ...] = ()

    @abstractmethod
    def limits(self) -> LanguageLimits:
        """Declare exact analysis scope and known limits for this language."""

    @abstractmethod
    def analyze(
        self,
        ctx: AnalysisContext,
        files: list[SourceFile],
        *,
        scanners_only: bool = False,
    ) -> list[Finding]:
        """Run language-specific scanners (and AST/taint when not scanners_only)."""

    def matches_content(self, text: str) -> bool:
        """Optional fallback heuristic for extensionless files."""
        return False


class PluginRegistry:
    def __init__(self) -> None:
        self._plugins: dict[LanguageId, LanguagePlugin] = {}

    def register(self, plugin: LanguagePlugin) -> None:
        self._plugins[plugin.language] = plugin

    def get(self, language: LanguageId) -> LanguagePlugin | None:
        return self._plugins.get(language)

    def all(self) -> list[LanguagePlugin]:
        return list(self._plugins.values())

    def by_extension(self, ext: str) -> LanguagePlugin | None:
        ext_l = ext.lower()
        for plugin in self._plugins.values():
            if ext_l in plugin.extensions:
                return plugin
        return None
