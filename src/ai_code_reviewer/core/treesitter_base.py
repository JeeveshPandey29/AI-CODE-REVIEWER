"""Shared Tree-sitter parsing, AST walking, call graph, and taint engine utilities.

Uses the modern py-tree-sitter API (v0.23+):
  Language(grammar.language())
  Parser(language)
  Query(language, s_expr)
  QueryCursor(query).captures(node) / .matches(node)
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

from ai_code_reviewer.models import CallGraphEdge, CallGraphNode, LanguageId, TaintStep

try:
    from tree_sitter import Language, Node, Parser
    TREE_SITTER_AVAILABLE = True
except ImportError:  # pragma: no cover - runtime guard
    Language = Any  # type: ignore[assignment,misc]
    Node = Any  # type: ignore[assignment,misc]
    Parser = Any  # type: ignore[assignment,misc]
    TREE_SITTER_AVAILABLE = False


def make_parser(module_name: str, func_name: str = "language") -> tuple[Any, Any]:
    """Safely load a Tree-sitter grammar module and return (Language, Parser)."""
    import importlib

    if not TREE_SITTER_AVAILABLE:
        raise RuntimeError("tree-sitter package is not installed.")
    mod = importlib.import_module(module_name)
    lang_fn = getattr(mod, func_name)
    lang = Language(lang_fn())
    parser = Parser(lang)
    return lang, parser


def parse_source(parser: Any, text: str) -> tuple[Any, bool]:
    """Parse source text to a Tree-sitter Tree. Returns (tree, has_syntax_errors)."""
    raw = text.encode("utf-8", errors="replace")
    tree = parser.parse(raw)
    return tree, bool(tree.root_node.has_error)


def iter_nodes(root: Any) -> Iterator[Any]:
    """Iterative pre-order AST traversal (safe against deeply nested files / recursion limits)."""
    stack = [root]
    while stack:
        node = stack.pop()
        yield node
        children = node.children
        if children:
            stack.extend(reversed(children))


def node_text(node: Any) -> str:
    if node is None:
        return ""
    raw = getattr(node, "text", b"")
    if isinstance(raw, bytes):
        return raw.decode("utf-8", errors="replace")
    return str(raw)


def node_line(node: Any) -> int:
    """Return 1-indexed start line."""
    return int(node.start_point[0]) + 1


def node_end_line(node: Any) -> int:
    """Return 1-indexed end line."""
    return int(node.end_point[0]) + 1


@dataclass
class CallGraph:
    nodes: dict[str, CallGraphNode] = field(default_factory=dict)
    edges: list[CallGraphEdge] = field(default_factory=list)

    def add_function(self, name: str, file: str, line: int, end_line: int, language: LanguageId) -> None:
        self.nodes[name] = CallGraphNode(
            name=name, file=file, line=line, end_line=end_line, language=language
        )

    def add_edge(self, caller: str, callee: str, file: str, line: int) -> None:
        self.edges.append(CallGraphEdge(caller=caller, callee=callee, file=file, line=line))

    def callers_of(self, callee: str) -> list[CallGraphEdge]:
        return [e for e in self.edges if e.callee == callee]

    def callees_of(self, caller: str) -> list[CallGraphEdge]:
        return [e for e in self.edges if e.caller == caller]


@dataclass
class SinkSpec:
    name: str
    cwe: str
    title: str
    severity: str
    fix: str
    check_arg_index: int | None = None  # None = any argument


@dataclass
class TaintFinding:
    file: str
    line: int
    end_line: int
    sink_name: str
    cwe: str
    title: str
    severity: str
    confidence: str
    fix: str
    evidence: str
    path: list[TaintStep]
