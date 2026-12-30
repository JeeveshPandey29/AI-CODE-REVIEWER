"""Python language plugin: Tree-sitter AST, call graph, taint analysis, and Bandit runner.

Safety:
- Never imports, executes, or evaluates reviewed Python files.
- Bandit is invoked strictly in static AST mode (`-f json`) with no target execution.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from ai_code_reviewer.core.owasp import cwe_to_owasp, normalize_cwe
from ai_code_reviewer.core.plugin import AnalysisContext, LanguagePlugin
from ai_code_reviewer.core.scanners import run_scanner_command, which_tool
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

# Known untrusted user-input sources in Python web/CLI code
_PY_TAINT_SOURCES = (
    "input",
    "request.args",
    "request.form",
    "request.json",
    "request.data",
    "request.values",
    "request.get_json",
    "request.headers",
    "request.cookies",
    "request.files",
    "request.GET",
    "request.POST",
    "request.body",
    "request.query_params",
    "sys.argv",
    "os.environ",
    "os.getenv",
    "flask.request",
)

# Dangerous sinks: call name suffix -> (cwe, title, severity, fix, shell_only_hint)
_PY_SINKS: dict[str, tuple[str, str, Severity, str]] = {
    "eval": ("CWE-95", "Dynamic code execution via eval()", Severity.CRITICAL, "Avoid eval(); use ast.literal_eval() for literals or explicit parsing."),
    "exec": ("CWE-95", "Dynamic code execution via exec()", Severity.CRITICAL, "Remove exec() on dynamic input; use structured dispatch tables."),
    "os.system": ("CWE-78", "OS command injection via os.system()", Severity.CRITICAL, "Use subprocess.run([...], shell=False) with an explicit argument list."),
    "os.popen": ("CWE-78", "OS command injection via os.popen()", Severity.CRITICAL, "Use subprocess.run([...], shell=False, capture_output=True)."),
    "subprocess.call": ("CWE-78", "Command execution via subprocess.call()", Severity.HIGH, "Pass a list of arguments and ensure shell=False."),
    "subprocess.run": ("CWE-78", "Command execution via subprocess.run()", Severity.HIGH, "Pass a list of arguments and ensure shell=False."),
    "subprocess.Popen": ("CWE-78", "Command execution via subprocess.Popen()", Severity.HIGH, "Pass a list of arguments and ensure shell=False."),
    "subprocess.check_output": ("CWE-78", "Command execution via subprocess.check_output()", Severity.HIGH, "Pass a list of arguments and ensure shell=False."),
    "pickle.loads": ("CWE-502", "Insecure deserialization via pickle.loads()", Severity.CRITICAL, "Do not unpickle untrusted data; use JSON or a safe schema-validated format."),
    "pickle.load": ("CWE-502", "Insecure deserialization via pickle.load()", Severity.CRITICAL, "Do not unpickle untrusted data; use JSON or a safe schema-validated format."),
    "marshal.loads": ("CWE-502", "Insecure deserialization via marshal.loads()", Severity.HIGH, "Avoid marshal on untrusted input; use JSON."),
    "yaml.load": ("CWE-502", "Unsafe YAML deserialization via yaml.load()", Severity.HIGH, "Use yaml.safe_load() instead of yaml.load()."),
    "cursor.execute": ("CWE-89", "SQL injection via cursor.execute()", Severity.HIGH, "Use parameterized queries: cursor.execute('SELECT ... WHERE id = ?', (val,))."),
    "cur.execute": ("CWE-89", "SQL injection via cur.execute()", Severity.HIGH, "Use parameterized queries instead of string formatting."),
    "conn.execute": ("CWE-89", "SQL injection via conn.execute()", Severity.HIGH, "Use parameterized queries instead of string formatting."),
    "execute": ("CWE-89", "Possible SQL injection via execute()", Severity.HIGH, "Use parameterized queries with placeholders."),
    "render_template_string": ("CWE-1336", "Server-Side Template Injection (SSTI)", Severity.CRITICAL, "Render a static template file with render_template() and pass data as context."),
    "open": ("CWE-22", "Path traversal via open()", Severity.HIGH, "Resolve the path and verify it stays inside an allowed base directory."),
    "send_file": ("CWE-22", "Path traversal via send_file()", Severity.HIGH, "Use send_from_directory() with validated filenames."),
    "requests.get": ("CWE-918", "Possible SSRF via requests.get()", Severity.HIGH, "Validate URL scheme/host against an allowlist and block private/loopback IPs."),
    "requests.post": ("CWE-918", "Possible SSRF via requests.post()", Severity.HIGH, "Validate URL scheme/host against an allowlist and block private/loopback IPs."),
    "urllib.request.urlopen": ("CWE-918", "Possible SSRF via urlopen()", Severity.HIGH, "Validate destination host/scheme against an allowlist and block internal IPs."),
    "hashlib.md5": ("CWE-328", "Weak hash algorithm (MD5)", Severity.MEDIUM, "Use SHA-256/SHA-3 for integrity, or Argon2/bcrypt/scrypt for passwords."),
    "hashlib.sha1": ("CWE-328", "Weak hash algorithm (SHA-1)", Severity.MEDIUM, "Use SHA-256/SHA-3 for integrity, or Argon2/bcrypt/scrypt for passwords."),
}

_BANDIT_SEV_MAP = {
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
}
_BANDIT_CONF_MAP = {
    "HIGH": Confidence.HIGH,
    "MEDIUM": Confidence.MEDIUM,
    "LOW": Confidence.LOW,
}


def _resolve_call_name(call_node: Any) -> str:
    fn = call_node.child_by_field_name("function")
    return node_text(fn).strip()


def _is_taint_source_expr(text: str) -> str | None:
    for src in _PY_TAINT_SOURCES:
        if src in text:
            return src
    return None


def _has_shell_true(call_node: Any) -> bool:
    args = call_node.child_by_field_name("arguments")
    if args is None:
        return False
    for child in args.children:
        if child.type == "keyword_argument":
            name = node_text(child.child_by_field_name("name")).strip()
            val = node_text(child.child_by_field_name("value")).strip()
            if name == "shell" and val == "True":
                return True
    return False


def _has_safe_yaml_loader(call_node: Any) -> bool:
    args = call_node.child_by_field_name("arguments")
    if args is None:
        return False
    txt = node_text(args)
    return "SafeLoader" in txt or "CSafeLoader" in txt


def _first_arg_text(call_node: Any) -> str:
    args = call_node.child_by_field_name("arguments")
    if args is None:
        return ""
    for child in args.named_children:
        return node_text(child).strip()
    return ""


def _is_constant_string_literal(node_str: str) -> bool:
    """True only for plain quoted literals without f-string/format/concat."""
    s = node_str.strip()
    if s.startswith(("f\"", "f'", "F\"", "F'")):
        return False
    if any(op in s for op in (" + ", ".format(", " % ")):
        return False
    return (s.startswith('"') and s.endswith('"')) or (s.startswith("'") and s.endswith("'"))


def _match_sink(call_name: str) -> tuple[str, tuple[str, str, Severity, str]] | None:
    if call_name in _PY_SINKS:
        return call_name, _PY_SINKS[call_name]
    # Suffix matching for aliased objects, e.g. self.cursor.execute or db.execute
    parts = call_name.split(".")
    if len(parts) >= 2:
        last_two = ".".join(parts[-2:])
        if last_two in _PY_SINKS:
            return last_two, _PY_SINKS[last_two]
    if parts[-1] == "execute" and len(parts) >= 2:
        return "execute", _PY_SINKS["execute"]
    return None


def _is_safe_sanitizer_call(expr_text: str) -> bool:
    return any(
        tok in expr_text
        for tok in (
            "shlex.quote(",
            "os.path.basename(",
            "secure_filename(",
            "ast.literal_eval(",
            "html.escape(",
            "markupsafe.escape(",
            "bleach.clean(",
            "int(",
            "float(",
        )
    )


def _find_bandit_argv() -> list[str] | None:
    exe = which_tool("bandit")
    if exe:
        return [exe]
    # Fallback to module execution inside current Python (e.g. .venv)
    return [sys.executable, "-m", "bandit"]


class PythonPlugin(LanguagePlugin):
    language = LanguageId.PYTHON
    extensions = (".py", ".pyw")
    shebang_keywords = ("python", "python3")

    def __init__(self) -> None:
        self._lang: Any = None
        self._parser: Any = None
        self._init_error: str | None = None

    def _ensure_parser(self) -> Any:
        if self._parser is None and self._init_error is None:
            try:
                self._lang, self._parser = make_parser("tree_sitter_python")
            except Exception as exc:
                self._init_error = str(exc)
        return self._parser

    def limits(self) -> LanguageLimits:
        return LanguageLimits(
            language=LanguageId.PYTHON,
            parser="tree-sitter-python",
            call_graph_scope="Single-file function definitions and direct/attribute call edges.",
            taint_tracking_scope=(
                "Intraprocedural taint tracking from web/CLI sources (request.*, input, sys.argv, "
                "os.environ/getenv) through local assignments and simple single-file function parameter "
                "forwarding to dangerous sinks (eval, exec, subprocess, os.system, pickle, yaml, SQL, "
                "open/send_file, requests/urlopen, render_template_string)."
            ),
            known_limits=[
                "Dynamic dispatch (getattr, monkey-patching, decorators, metaclasses) is not resolved.",
                "Cross-file/cross-module taint flows are not tracked yet.",
                "Container aliasing (dicts/lists mutated indirectly) and ORM abstractions may be missed.",
                "Weak-hash findings cannot tell security-sensitive hashing from non-crypto checksums without LLM review.",
            ],
            external_scanners=["semgrep", "bandit"],
        )

    def _build_call_graph_and_taint(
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
                SkippedItem(
                    kind="parse",
                    target=sf.path,
                    reason=f"tree-sitter-python unavailable: {self._init_error}",
                )
            )
            return cg, findings

        tree, has_errors = parse_source(parser, text)
        if has_errors:
            skipped.append(
                SkippedItem(
                    kind="parse",
                    target=sf.path,
                    reason="Python syntax errors detected; AST analysis ran on partial error-recovered tree.",
                )
            )

        root = tree.root_node
        lines = text.splitlines()

        # Collect top-level & nested function definitions and analyze each scope
        func_nodes = [n for n in iter_nodes(root) if n.type == "function_definition"]
        # Map func_name -> list of parameter names
        func_params: dict[str, list[str]] = {}
        func_tainted_call_args: dict[str, set[int]] = {}

        for fn in func_nodes:
            name_node = fn.child_by_field_name("name")
            fn_name = node_text(name_node).strip()
            if not fn_name:
                continue
            cg.add_function(fn_name, sf.path, node_line(fn), node_end_line(fn), self.language)
            params_node = fn.child_by_field_name("parameters")
            params: list[str] = []
            if params_node is not None:
                for p in params_node.named_children:
                    pname = node_text(p).split(":")[0].split("=")[0].lstrip("*").strip()
                    if pname and pname not in ("self", "cls"):
                        params.append(pname)
            func_params[fn_name] = params

        def _analyze_scope(scope_node: Any, scope_name: str, initial_tainted: dict[str, TaintStep]) -> None:
            tainted: dict[str, TaintStep] = dict(initial_tainted)
            # Walk statements in source order (shallowly avoiding recursing into nested defs)
            stack_nodes = list(scope_node.children)
            ordered: list[Any] = []
            while stack_nodes:
                cur = stack_nodes.pop(0)
                if cur.type == "function_definition" and cur is not scope_node:
                    continue
                ordered.append(cur)
                if cur.children:
                    stack_nodes = list(cur.children) + stack_nodes

            for node in ordered:
                if node.type == "assignment":
                    left = node.child_by_field_name("left")
                    right = node.child_by_field_name("right")
                    if left is None or right is None:
                        continue
                    lhs = node_text(left).strip()
                    rhs = node_text(right).strip()
                    if not lhs:
                        continue
                    src = _is_taint_source_expr(rhs)
                    ln = node_line(node)
                    if src:
                        tainted[lhs] = TaintStep(
                            file=sf.path, line=ln, symbol=lhs, kind="source", detail=f"from {src}"
                        )
                    else:
                        if _is_safe_sanitizer_call(rhs):
                            tainted.pop(lhs, None)
                            continue
                        # Propagate taint from any tainted identifier referenced on RHS
                        for var, origin in list(tainted.items()):
                            if var != lhs and var in rhs.replace(".", " ").replace("(", " ").replace(")", " ").replace("[", " ").replace("]", " ").replace(",", " ").replace("+", " ").replace("{", " ").replace("}", " ").split():
                                tainted[lhs] = TaintStep(
                                    file=sf.path,
                                    line=ln,
                                    symbol=f"{var} -> {lhs}",
                                    kind="propagate",
                                    detail=f"origin: {origin.symbol} (line {origin.line})",
                                )
                                break
                elif node.type == "call":
                    call_name = _resolve_call_name(node)
                    ln = node_line(node)
                    if call_name:
                        cg.add_edge(scope_name, call_name, sf.path, ln)
                    args_node = node.child_by_field_name("arguments")
                    args_text = node_text(args_node) if args_node else ""
                    named_args = list(args_node.named_children) if args_node else []

                    # Record tainted arguments forwarded to single-file functions
                    short_callee = call_name.split(".")[-1]
                    if short_callee in func_params:
                        for arg_idx, arg_node in enumerate(named_args):
                            atxt = node_text(arg_node)
                            if _is_taint_source_expr(atxt) or any(
                                _token_in(v, atxt) for v in tainted
                            ):
                                func_tainted_call_args.setdefault(short_callee, set()).add(arg_idx)

                    matched = _match_sink(call_name)
                    if matched is None:
                        continue
                    sink_key, (cwe, title, sev, fix) = matched

                    # Special checks to cut false positives
                    if sink_key == "yaml.load" and _has_safe_yaml_loader(node):
                        continue
                    if sink_key in ("subprocess.call", "subprocess.run", "subprocess.Popen", "subprocess.check_output"):
                        shell_true = _has_shell_true(node)
                        first_arg = _first_arg_text(node)
                        if not shell_true and first_arg.startswith("["):
                            continue
                    if sink_key in ("hashlib.md5", "hashlib.sha1"):
                        # Flag weak hashes directly (low/medium FP rate, LLM can triage checksum vs crypto)
                        f = Finding(
                            file=sf.path,
                            line=ln,
                            end_line=node_end_line(node),
                            language=self.language,
                            title=title,
                            description=f"Call to `{call_name}` uses a cryptographically weak hash algorithm.",
                            evidence=lines[ln - 1].strip()[:240] if ln <= len(lines) else node_text(node)[:240],
                            cwe=cwe,
                            owasp=cwe_to_owasp(cwe),
                            severity=sev,
                            confidence=Confidence.MEDIUM,
                            confidence_score=0.65,
                            suggested_fix=fix,
                            source="python-ast",
                            rule_id=f"py-ast-{cwe.lower()}-{sink_key.replace('.', '-')}",
                        )
                        f.fingerprint = f.compute_fingerprint()
                        findings.append(f)
                        continue
                    if sink_key in ("pickle.loads", "pickle.load", "marshal.loads", "yaml.load"):
                        # Always flag unsafe deserializers
                        f = Finding(
                            file=sf.path,
                            line=ln,
                            end_line=node_end_line(node),
                            language=self.language,
                            title=title,
                            description=f"Unsafe deserialization call `{call_name}` can execute arbitrary code on untrusted input.",
                            evidence=lines[ln - 1].strip()[:240] if ln <= len(lines) else node_text(node)[:240],
                            cwe=cwe,
                            owasp=cwe_to_owasp(cwe),
                            severity=sev,
                            confidence=Confidence.HIGH,
                            confidence_score=0.88,
                            suggested_fix=fix,
                            source="python-ast",
                            rule_id=f"py-ast-{cwe.lower()}-{sink_key.replace('.', '-')}",
                        )
                        f.fingerprint = f.compute_fingerprint()
                        findings.append(f)
                        continue

                    # Check SQL parameterized safety
                    if cwe == "CWE-89":
                        first_arg = _first_arg_text(node)
                        if _is_constant_string_literal(first_arg):
                            continue

                    # Trace direct source or tainted variable into sink arguments
                    # For open/send_file/requests/urlopen/SQL/subprocess check ONLY the first arg
                    # so safe env=os.environ.copy() or cwd= kwargs don't falsely taint a static command list!
                    check_text = (
                        _first_arg_text(node)
                        if (cwe in ("CWE-22", "CWE-918", "CWE-89") or sink_key.startswith("subprocess."))
                        else args_text
                    )
                    if not check_text:
                        continue
                    if _is_safe_sanitizer_call(check_text) and cwe not in ("CWE-89",):
                        continue

                    taint_steps: list[TaintStep] = []
                    direct_src = _is_taint_source_expr(check_text)
                    if direct_src:
                        taint_steps.append(
                            TaintStep(file=sf.path, line=ln, symbol=direct_src, kind="source", detail="direct argument")
                        )
                    else:
                        for var, origin in tainted.items():
                            if _token_in(var, check_text):
                                taint_steps.append(origin)
                                break

                    # High-risk sinks with dynamic non-literal arg (even without known web source)
                    is_dynamic_exec = sink_key in ("eval", "exec", "os.system", "os.popen", "render_template_string") and not _is_constant_string_literal(check_text)
                    is_shell_cmd = sink_key.startswith("subprocess.") and _has_shell_true(node) and not _is_constant_string_literal(_first_arg_text(node))
                    is_dynamic_sql = cwe == "CWE-89" and not _is_constant_string_literal(_first_arg_text(node)) and (
                        "f\"" in check_text or "f'" in check_text or ".format(" in check_text or "+" in check_text or "%" in check_text
                    )

                    if taint_steps or is_dynamic_exec or is_shell_cmd or is_dynamic_sql:
                        taint_steps.append(
                            TaintStep(file=sf.path, line=ln, symbol=call_name, kind="sink", detail=cwe)
                        )
                        has_source = any(s.kind == "source" or s.kind == "propagate" for s in taint_steps)
                        conf = Confidence.HIGH if has_source else Confidence.MEDIUM
                        f = Finding(
                            file=sf.path,
                            line=ln,
                            end_line=node_end_line(node),
                            language=self.language,
                            title=title,
                            description=(
                                f"Untrusted or dynamic data flows into `{call_name}` ({cwe})."
                                if has_source
                                else f"Dynamic expression passed into dangerous sink `{call_name}` ({cwe})."
                            ),
                            evidence=lines[ln - 1].strip()[:240] if ln <= len(lines) else node_text(node)[:240],
                            cwe=cwe,
                            owasp=cwe_to_owasp(cwe),
                            severity=sev,
                            confidence=conf,
                            confidence_score=conf.score,
                            suggested_fix=fix,
                            source="python-taint" if has_source else "python-ast",
                            rule_id=f"py-taint-{cwe.lower()}-{sink_key.replace('.', '-')}",
                            taint_path=taint_steps,
                        )
                        f.fingerprint = f.compute_fingerprint()
                        findings.append(f)

        # Pass 1: module scope and direct function scopes
        _analyze_scope(root, "<module>", {})
        for fn in func_nodes:
            fn_name = node_text(fn.child_by_field_name("name")).strip()
            body = fn.child_by_field_name("body")
            if body is not None:
                _analyze_scope(body, fn_name or "<lambda>", {})

        # Pass 2: simple single-file interprocedural forwarding for tainted call args
        if func_tainted_call_args:
            for fn in func_nodes:
                fn_name = node_text(fn.child_by_field_name("name")).strip()
                if fn_name not in func_tainted_call_args:
                    continue
                params = func_params.get(fn_name, [])
                init_taint: dict[str, TaintStep] = {}
                for idx in func_tainted_call_args[fn_name]:
                    if idx < len(params):
                        pname = params[idx]
                        init_taint[pname] = TaintStep(
                            file=sf.path,
                            line=node_line(fn),
                            symbol=f"param:{pname}",
                            kind="source",
                            detail=f"tainted argument passed to {fn_name}()",
                        )
                body = fn.child_by_field_name("body")
                if init_taint and body is not None:
                    _analyze_scope(body, fn_name, init_taint)

        return cg, findings

    def _run_bandit(
        self,
        root: Path,
        files: list[SourceFile],
        timeout_seconds: int,
        skipped: list[SkippedItem],
        scanner_statuses: list[ScannerStatus],
    ) -> list[Finding]:
        base_argv = _find_bandit_argv()
        if not base_argv:
            msg = "Bandit not installed; skipped."
            scanner_statuses.append(
                ScannerStatus(name="bandit", language="python", available=False, executed=False, note=msg)
            )
            skipped.append(SkippedItem(kind="scanner", target="bandit", reason=msg))
            return []

        target_paths = [str((root / f.path).resolve()) for f in files]
        argv = [*base_argv, "-f", "json", "-q", *target_paths]
        res = run_scanner_command(argv, cwd=root, timeout_seconds=timeout_seconds)
        if res.error:
            scanner_statuses.append(
                ScannerStatus(
                    name="bandit",
                    language="python",
                    available=res.available,
                    executed=res.executed,
                    duration_ms=res.duration_ms,
                    note=res.error,
                )
            )
            skipped.append(SkippedItem(kind="scanner", target="bandit", reason=res.error))
            return []

        try:
            payload = json.loads(res.stdout) if res.stdout.strip() else {}
        except json.JSONDecodeError as exc:
            # Handle case where module 'bandit' isn't installed
            if "No module named bandit" in res.stderr:
                msg = "Bandit not installed; skipped."
                scanner_statuses.append(
                    ScannerStatus(name="bandit", language="python", available=False, executed=False, note=msg)
                )
                skipped.append(SkippedItem(kind="scanner", target="bandit", reason=msg))
                return []
            err = f"Failed to parse Bandit JSON output: {exc}"
            scanner_statuses.append(
                ScannerStatus(
                    name="bandit",
                    language="python",
                    available=True,
                    executed=True,
                    duration_ms=res.duration_ms,
                    note=err,
                )
            )
            skipped.append(SkippedItem(kind="scanner", target="bandit", reason=err))
            return []

        findings: list[Finding] = []
        for item in payload.get("results", []):
            raw_file = str(item.get("filename", ""))
            try:
                rel_path = Path(raw_file).resolve().relative_to(root.resolve()).as_posix()
            except (ValueError, OSError):
                rel_path = raw_file.replace("\\", "/")
            line_no = max(1, int(item.get("line_number", 1)))
            line_range = item.get("line_range") or [line_no]
            end_line = max(line_no, max(int(x) for x in line_range))
            cwe_obj = item.get("issue_cwe") or {}
            cwe = normalize_cwe(cwe_obj.get("id")) if isinstance(cwe_obj, dict) else None
            sev = _BANDIT_SEV_MAP.get(str(item.get("issue_severity", "MEDIUM")).upper(), Severity.MEDIUM)
            conf = _BANDIT_CONF_MAP.get(str(item.get("issue_confidence", "MEDIUM")).upper(), Confidence.MEDIUM)
            test_id = str(item.get("test_id", "B000"))
            test_name = str(item.get("test_name", "bandit_issue"))
            issue_text = str(item.get("issue_text", "")).strip()

            f = Finding(
                file=rel_path,
                line=line_no,
                end_line=end_line,
                language=self.language,
                title=f"Bandit {test_id}: {test_name.replace('_', ' ')}",
                description=issue_text,
                evidence="",  # populated & verified directly from source file by verifier
                cwe=cwe,
                owasp=cwe_to_owasp(cwe),
                severity=sev,
                confidence=conf,
                confidence_score=conf.score,
                suggested_fix=str(item.get("more_info", "")),
                source="bandit",
                rule_id=f"bandit-{test_id}",
            )
            f.fingerprint = f.compute_fingerprint()
            findings.append(f)

        for err_obj in payload.get("errors", []) or []:
            skipped.append(
                SkippedItem(
                    kind="file",
                    target=str(err_obj.get("filename", "unknown")),
                    reason=f"Bandit skipped file: {err_obj.get('reason', 'unknown error')}",
                )
            )

        scanner_statuses.append(
            ScannerStatus(
                name="bandit",
                language="python",
                available=True,
                executed=True,
                findings_count=len(findings),
                duration_ms=res.duration_ms,
                note="Static AST scan (never imports/runs target code)",
            )
        )
        return findings

    def analyze(
        self,
        ctx: AnalysisContext,
        files: list[SourceFile],
        *,
        scanners_only: bool = False,
    ) -> list[Finding]:
        findings: list[Finding] = []

        if ctx.config.scanners.bandit.enabled:
            findings.extend(
                self._run_bandit(
                    ctx.root,
                    files,
                    ctx.config.scanners.bandit.timeout_seconds,
                    ctx.skipped,
                    ctx.scanner_statuses,
                )
            )

        if not scanners_only and ctx.config.scanners.taint.enabled:
            ast_count = 0
            for sf in files:
                _, ast_hits = self._build_call_graph_and_taint(sf, ctx.get_text(sf.path), ctx.skipped)
                findings.extend(ast_hits)
                ast_count += len(ast_hits)
            ctx.scanner_statuses.append(
                ScannerStatus(
                    name="python-ast-taint",
                    language="python",
                    available=self._init_error is None,
                    executed=self._init_error is None,
                    findings_count=ast_count,
                    note="Tree-sitter call graph + intraprocedural/single-file taint tracing",
                )
            )

        return findings


def _token_in(var: str, expr: str) -> bool:
    """Word-boundary check so variable `id` doesn't falsely match `valid`."""
    import re
    return bool(re.search(rf"(?<![A-Za-z0-9_]){re.escape(var)}(?![A-Za-z0-9_])", expr))
