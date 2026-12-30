"""C++ language plugin: Tree-sitter AST, call graph, taint analysis, Cppcheck, and Flawfinder.

Safety:
- Never compiles or executes reviewed C++ code.
"""

from __future__ import annotations

import re
from typing import Any

from ai_code_reviewer.core.ccpp_scanners import map_c_family_sinks, run_cppcheck, run_flawfinder
from ai_code_reviewer.core.owasp import cwe_to_owasp
from ai_code_reviewer.core.plugin import AnalysisContext, LanguagePlugin
from ai_code_reviewer.core.treesitter_base import (
    CallGraph,
    iter_nodes,
    make_parser,
    node_end_line,
    node_line,
    node_text,
    parse_source,
)
from ai_code_reviewer.models import (
    Confidence,
    Finding,
    LanguageId,
    LanguageLimits,
    ScannerStatus,
    Severity,
    SkippedItem,
    SourceFile,
    TaintStep,
)

_CPP_TAINT_SOURCES = ("argv[", "getenv(", "std::cin", "cin >>", "getline(", "fgets(", "recv(", "read(")
_CPP_SINKS = map_c_family_sinks()
_FORMAT_FUNCS = {"printf": 0, "fprintf": 1, "syslog": 1}


def _token_in(var: str, expr: str) -> bool:
    return bool(re.search(rf"(?<![A-Za-z0-9_]){re.escape(var)}(?![A-Za-z0-9_])", expr))


def _is_taint_source(expr: str) -> str | None:
    for src in _CPP_TAINT_SOURCES:
        if src in expr:
            return src
    return None


def _is_string_literal(expr: str) -> bool:
    s = expr.strip()
    return s.startswith('"') and s.endswith('"')


class CppPlugin(LanguagePlugin):
    language = LanguageId.CPP
    extensions = (".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx")

    def __init__(self) -> None:
        self._lang: Any = None
        self._parser: Any = None
        self._init_error: str | None = None

    def _ensure_parser(self) -> Any:
        if self._parser is None and self._init_error is None:
            try:
                self._lang, self._parser = make_parser("tree_sitter_cpp")
            except Exception as exc:
                self._init_error = str(exc)
        return self._parser

    def limits(self) -> LanguageLimits:
        return LanguageLimits(
            language=LanguageId.CPP,
            parser="tree-sitter-cpp",
            call_graph_scope="Single-file C++ function/method definitions and call expressions.",
            taint_tracking_scope=(
                "Intraprocedural taint tracking from argv/getenv/std::cin/getline/recv/read to "
                "unsafe C-family sinks (gets, strcpy, strcat, sprintf, system, popen, printf format string), "
                "raw SQL string concatenation, and simple delete-after-use hints."
            ),
            known_limits=[
                "Templates, overloads, virtual dispatch, preprocessor macros, and STL iterator invalidation are NOT resolved.",
                "Full lifetime/ownership analysis (use-after-free, double-free, data races) requires compiler-level analyzers (Cppcheck, Clang Static Analyzer, ASan/TSan).",
                "OWASP Top 10 web categories are intentionally omitted (N/A) for pure memory-safety CWEs.",
            ],
            external_scanners=["semgrep", "cppcheck", "flawfinder"],
        )

    def _analyze_file(
        self,
        sf: SourceFile,
        text: str,
        skipped: list[SkippedItem],
    ) -> tuple[CallGraph, list[Finding]]:
        cg = CallGraph()
        findings: list[Finding] = []
        parser = self._ensure_parser()
        if parser is None:
            skipped.append(
                SkippedItem(kind="parse", target=sf.path, reason=f"tree-sitter-cpp unavailable: {self._init_error}")
            )
            return cg, findings

        tree, has_errors = parse_source(parser, text)
        if has_errors:
            skipped.append(
                SkippedItem(kind="parse", target=sf.path, reason="C++ syntax errors detected; AST analysis ran on partial tree.")
            )

        root = tree.root_node
        lines = text.splitlines()
        funcs = [n for n in iter_nodes(root) if n.type == "function_definition"]

        for fn in funcs:
            decl = fn.child_by_field_name("declarator")
            fname = _extract_cpp_func_name(decl) or "<func>"
            cg.add_function(fname, sf.path, node_line(fn), node_end_line(fn), self.language)
            body = fn.child_by_field_name("body")
            if body is None:
                continue

            tainted: dict[str, TaintStep] = {}
            deleted_vars: dict[str, int] = {}
            if "argv" in node_text(decl) and fname == "main":
                tainted["argv"] = TaintStep(file=sf.path, line=node_line(fn), symbol="param:argv", kind="source", detail="CLI arguments")

            for node in iter_nodes(body):
                ln = node_line(node)
                if node.type == "init_declarator":
                    lhs = node_text(node.child_by_field_name("declarator")).lstrip("*&").split("[")[0].strip()
                    rhs = node_text(node.child_by_field_name("value")).strip()
                    if lhs and rhs:
                        src = _is_taint_source(rhs)
                        if src:
                            tainted[lhs] = TaintStep(file=sf.path, line=ln, symbol=lhs, kind="source", detail=f"from {src}")
                        else:
                            for var, origin in list(tainted.items()):
                                if var != lhs and _token_in(var, rhs):
                                    tainted[lhs] = TaintStep(file=sf.path, line=ln, symbol=f"{var} -> {lhs}", kind="propagate", detail=f"origin: {origin.symbol}")
                                    break
                elif node.type == "assignment_expression":
                    lhs = node_text(node.child_by_field_name("left")).strip()
                    rhs = node_text(node.child_by_field_name("right")).strip()
                    deleted_vars.pop(lhs, None)
                    src = _is_taint_source(rhs)
                    if src:
                        tainted[lhs] = TaintStep(file=sf.path, line=ln, symbol=lhs, kind="source", detail=f"from {src}")
                    else:
                        for var, origin in list(tainted.items()):
                            if var != lhs and _token_in(var, rhs):
                                tainted[lhs] = TaintStep(file=sf.path, line=ln, symbol=f"{var} -> {lhs}", kind="propagate", detail=f"origin: {origin.symbol}")
                                break
                elif node.type == "delete_expression":
                    txt = node_text(node)
                    m = re.search(r"delete\s*(?:\[\s*\])?\s*([A-Za-z_][A-Za-z0-9_]*)", txt)
                    if m:
                        v = m.group(1)
                        if v in deleted_vars:
                            f = Finding(
                                file=sf.path, line=ln, end_line=node_end_line(node), language=self.language,
                                title=f"Possible double free on `{v}`",
                                description=f"Pointer `{v}` was already deleted at line {deleted_vars[v]} without reassignment (CWE-415).",
                                evidence=lines[ln - 1].strip()[:240] if ln <= len(lines) else txt[:240],
                                cwe="CWE-415", owasp=None,
                                severity=Severity.HIGH, confidence=Confidence.MEDIUM, confidence_score=0.72,
                                suggested_fix="Use smart pointers (std::unique_ptr / std::shared_ptr) or set pointer to nullptr after delete.",
                                source="cpp-ast", rule_id="cpp-double-free",
                            )
                            f.fingerprint = f.compute_fingerprint()
                            findings.append(f)
                        else:
                            deleted_vars[v] = ln
                elif node.type == "call_expression":
                    fn_n = node.child_by_field_name("function")
                    call_name = node_text(fn_n).strip()
                    short_name = call_name.split("::")[-1]
                    cg.add_edge(fname, call_name, sf.path, ln)
                    args_n = node.child_by_field_name("arguments")
                    named_args = list(args_n.named_children) if args_n else []
                    args_txt = node_text(args_n) if args_n else ""

                    if short_name == "getline" and len(named_args) >= 2:
                        dst = node_text(named_args[1]).strip()
                        tainted[dst] = TaintStep(file=sf.path, line=ln, symbol=dst, kind="source", detail="std::getline input")
                        continue

                    if short_name in _FORMAT_FUNCS:
                        fmt_idx = _FORMAT_FUNCS[short_name]
                        if fmt_idx < len(named_args):
                            fmt_arg = node_text(named_args[fmt_idx]).strip()
                            if not _is_string_literal(fmt_arg):
                                has_src = _is_taint_source(fmt_arg) is not None or any(_token_in(v, fmt_arg) for v in tainted)
                                if has_src or len(named_args) == fmt_idx + 1:
                                    f = Finding(
                                        file=sf.path, line=ln, end_line=node_end_line(node), language=self.language,
                                        title=f"Format string vulnerability in {call_name}()",
                                        description=f"Non-literal format string `{fmt_arg}` passed to `{call_name}()` (CWE-134).",
                                        evidence=lines[ln - 1].strip()[:240] if ln <= len(lines) else node_text(node)[:240],
                                        cwe="CWE-134", owasp=cwe_to_owasp("CWE-134"),
                                        severity=Severity.HIGH if has_src else Severity.MEDIUM,
                                        confidence=Confidence.HIGH if has_src else Confidence.MEDIUM,
                                        confidence_score=0.86 if has_src else 0.65,
                                        suggested_fix="Use a constant format string or C++ streams/std::format.",
                                        source="cpp-taint" if has_src else "cpp-ast", rule_id=f"cpp-format-{short_name}",
                                    )
                                    f.fingerprint = f.compute_fingerprint()
                                    findings.append(f)

                    if short_name in _CPP_SINKS:
                        cwe, title, sev, fix = _CPP_SINKS[short_name]
                        has_src = _is_taint_source(args_txt) is not None or any(_token_in(v, args_txt) for v in tainted)
                        if short_name == "system" and named_args and _is_string_literal(node_text(named_args[0])):
                            continue
                        if short_name in ("strcpy", "strcat", "sprintf", "vsprintf", "gets", "mktemp", "tmpnam") or has_src:
                            conf = Confidence.HIGH if (has_src or short_name == "gets") else Confidence.MEDIUM
                            f = Finding(
                                file=sf.path, line=ln, end_line=node_end_line(node), language=self.language,
                                title=title,
                                description=f"Unsafe call `{call_name}()` ({cwe}).",
                                evidence=lines[ln - 1].strip()[:240] if ln <= len(lines) else node_text(node)[:240],
                                cwe=cwe, owasp=cwe_to_owasp(cwe),
                                severity=sev, confidence=conf, confidence_score=conf.score,
                                suggested_fix=fix,
                                source="cpp-taint" if has_src else "cpp-ast",
                                rule_id=f"cpp-ast-{cwe.lower()}-{short_name}",
                                taint_path=[TaintStep(file=sf.path, line=ln, symbol=call_name, kind="sink", detail=cwe)],
                            )
                            f.fingerprint = f.compute_fingerprint()
                            findings.append(f)

                elif node.type == "binary_expression" and ">>" in node_text(node):
                    # Handle `std::cin >> var;`
                    txt = node_text(node)
                    if "cin" in txt:
                        right = node.child_by_field_name("right")
                        if right is not None:
                            vname = node_text(right).strip()
                            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", vname):
                                tainted[vname] = TaintStep(file=sf.path, line=ln, symbol=vname, kind="source", detail="std::cin input")

        return cg, findings

    def analyze(
        self,
        ctx: AnalysisContext,
        files: list[SourceFile],
        *,
        scanners_only: bool = False,
    ) -> list[Finding]:
        findings: list[Finding] = []
        if ctx.config.scanners.cppcheck.enabled:
            findings.extend(
                run_cppcheck(
                    ctx.root, files, language_label="cpp",
                    timeout_seconds=ctx.config.scanners.cppcheck.timeout_seconds,
                    skipped=ctx.skipped, scanner_statuses=ctx.scanner_statuses,
                )
            )
        if ctx.config.scanners.flawfinder.enabled:
            findings.extend(
                run_flawfinder(
                    ctx.root, files, language_label="cpp",
                    min_level=ctx.config.scanners.flawfinder.min_level,
                    timeout_seconds=ctx.config.scanners.flawfinder.timeout_seconds,
                    skipped=ctx.skipped, scanner_statuses=ctx.scanner_statuses,
                )
            )
        if not scanners_only and ctx.config.scanners.taint.enabled:
            count = 0
            for sf in files:
                _, hits = self._analyze_file(sf, ctx.get_text(sf.path), ctx.skipped)
                findings.extend(hits)
                count += len(hits)
            ctx.scanner_statuses.append(
                ScannerStatus(
                    name="cpp-ast-taint", language="cpp",
                    available=self._init_error is None, executed=self._init_error is None,
                    findings_count=count,
                    note="Tree-sitter call graph + intraprocedural taint + double-free hint (no compiler needed)",
                )
            )
        return findings


def _extract_cpp_func_name(decl: Any) -> str:
    if decl is None:
        return ""
    cur = decl
    for _ in range(8):
        if cur.type in ("identifier", "qualified_identifier", "field_identifier"):
            return node_text(cur).strip()
        sub = cur.child_by_field_name("declarator")
        if sub is not None:
            cur = sub
        else:
            break
    return ""
