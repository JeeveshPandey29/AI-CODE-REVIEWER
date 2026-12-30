"""JavaScript language plugin: Tree-sitter AST, call graph, taint analysis, and eslint-plugin-security.

Safety:
- Never executes reviewed JS via node/npm/eval.
- Runs ESLint strictly as a static parser with an isolated flat config (`eslint.config.mjs`)
  pointing to eslint-plugin-security if installed locally or globally; never loads target repo's
  eslint config (which can execute arbitrary JS code!).
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from ai_code_reviewer.core.owasp import cwe_to_owasp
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

_JS_TAINT_SOURCES = (
    "req.query",
    "req.params",
    "req.body",
    "req.headers",
    "req.cookies",
    "req.url",
    "req.originalUrl",
    "request.query",
    "request.body",
    "location.search",
    "location.hash",
    "location.href",
    "document.URL",
    "document.cookie",
    "window.name",
    "process.argv",
    "process.env",
)

# call_name / suffix -> (cwe, title, severity, fix)
_JS_CALL_SINKS: dict[str, tuple[str, str, Severity, str]] = {
    "eval": ("CWE-95", "Dynamic code execution via eval()", Severity.CRITICAL, "Avoid eval(); use JSON.parse() or structured lookup tables."),
    "Function": ("CWE-95", "Dynamic code execution via Function constructor", Severity.CRITICAL, "Remove dynamic Function() construction; use static functions."),
    "child_process.exec": ("CWE-78", "OS command injection via exec()", Severity.CRITICAL, "Use execFile() or spawn() with an argument array and shell: false."),
    "child_process.execSync": ("CWE-78", "OS command injection via execSync()", Severity.CRITICAL, "Use execFileSync() with an explicit argument array and shell: false."),
    "exec": ("CWE-78", "Possible OS command injection via exec()", Severity.HIGH, "Use execFile()/spawn() with an argument array instead of a shell string."),
    "execSync": ("CWE-78", "Possible OS command injection via execSync()", Severity.HIGH, "Use execFileSync() with an argument array instead of a shell string."),
    "setTimeout": ("CWE-95", "Dynamic string evaluated in setTimeout()", Severity.HIGH, "Pass a function reference instead of a code string to setTimeout()."),
    "setInterval": ("CWE-95", "Dynamic string evaluated in setInterval()", Severity.HIGH, "Pass a function reference instead of a code string to setInterval()."),
    "document.write": ("CWE-79", "Cross-site scripting (XSS) via document.write()", Severity.HIGH, "Use textContent or safe DOM APIs instead of document.write()."),
    "document.writeln": ("CWE-79", "Cross-site scripting (XSS) via document.writeln()", Severity.HIGH, "Use textContent or safe DOM APIs instead of document.writeln()."),
    "res.send": ("CWE-79", "Reflected XSS via res.send()", Severity.MEDIUM, "HTML-encode untrusted values or return structured JSON via res.json()."),
    "res.redirect": ("CWE-601", "Open redirect via res.redirect()", Severity.MEDIUM, "Validate redirect URLs against a strict allowlist of paths/hosts."),
    "db.query": ("CWE-89", "SQL injection via db.query()", Severity.HIGH, "Use parameterized queries: db.query('SELECT ... WHERE id = $1', [id])."),
    "pool.query": ("CWE-89", "SQL injection via pool.query()", Severity.HIGH, "Use parameterized queries with placeholders ($1 / ?)."),
    "connection.query": ("CWE-89", "SQL injection via connection.query()", Severity.HIGH, "Use parameterized queries with bound values."),
    "query": ("CWE-89", "Possible SQL injection via query()", Severity.HIGH, "Use parameterized queries instead of string interpolation."),
    "fs.readFile": ("CWE-22", "Path traversal via fs.readFile()", Severity.HIGH, "Resolve path with path.resolve() and verify it starts with the allowed base directory."),
    "fs.readFileSync": ("CWE-22", "Path traversal via fs.readFileSync()", Severity.HIGH, "Resolve path with path.resolve() and verify it stays within the allowed base directory."),
    "res.sendFile": ("CWE-22", "Path traversal via res.sendFile()", Severity.HIGH, "Use res.sendFile(filename, { root: safeDir }) and validate filename."),
    "fetch": ("CWE-918", "Possible SSRF via fetch()", Severity.HIGH, "Validate URL scheme/host against an allowlist and block internal IP ranges."),
    "axios.get": ("CWE-918", "Possible SSRF via axios.get()", Severity.HIGH, "Validate destination host/scheme against an allowlist and block internal IPs."),
    "axios.post": ("CWE-918", "Possible SSRF via axios.post()", Severity.HIGH, "Validate destination host/scheme against an allowlist and block internal IPs."),
    "http.get": ("CWE-918", "Possible SSRF via http.get()", Severity.HIGH, "Validate destination URL and block loopback/private IP addresses."),
    "https.get": ("CWE-918", "Possible SSRF via https.get()", Severity.HIGH, "Validate destination URL and block loopback/private IP addresses."),
    "Object.assign": ("CWE-1321", "Possible prototype pollution via Object.assign()", Severity.HIGH, "Validate keys and reject __proto__, constructor, and prototype before merging."),
    "vm.runInNewContext": ("CWE-94", "Code injection via vm.runInNewContext()", Severity.HIGH, "Node's vm module is not a security sandbox; avoid running untrusted code."),
    "crypto.createHash": ("CWE-328", "Weak hash algorithm (MD5/SHA-1)", Severity.MEDIUM, "Use sha256 or sha512 for integrity, or argon2/scrypt/bcrypt for passwords."),
    "RegExp": ("CWE-1333", "Possible ReDoS via dynamic new RegExp()", Severity.MEDIUM, "Avoid constructing RegExp directly from untrusted input; escape metacharacters or use RE2."),
}

_ESLINT_RULE_CWE: dict[str, str] = {
    "security/detect-eval-with-expression": "CWE-95",
    "security/detect-child-process": "CWE-78",
    "security/detect-non-literal-fs-filename": "CWE-22",
    "security/detect-non-literal-regexp": "CWE-1333",
    "security/detect-non-literal-require": "CWE-94",
    "security/detect-object-injection": "CWE-1321",
    "security/detect-unsafe-regex": "CWE-1333",
    "security/detect-buffer-noassert": "CWE-119",
    "security/detect-disable-mustache-escape": "CWE-79",
    "security/detect-no-csrf-before-method-override": "CWE-352",
    "security/detect-pseudoRandomBytes": "CWE-338",
    "security/detect-possible-timing-attacks": "CWE-208",
    "security/detect-bidi-characters": "CWE-1007",
}

_SQL_HINT_RE = re.compile(r"(?i)\b(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER)\b")


def _token_in(var: str, expr: str) -> bool:
    return bool(re.search(rf"(?<![A-Za-z0-9_$]){re.escape(var)}(?![A-Za-z0-9_$])", expr))


def _is_taint_source(text: str) -> str | None:
    for src in _JS_TAINT_SOURCES:
        if src in text:
            return src
    return None


def _is_constant_literal(text: str) -> bool:
    s = text.strip()
    if s.startswith("`") and "${" in s:
        return False
    if " + " in s:
        return False
    return (
        (s.startswith('"') and s.endswith('"'))
        or (s.startswith("'") and s.endswith("'"))
        or (s.startswith("`") and s.endswith("`"))
    )


def _match_sink(name: str) -> tuple[str, tuple[str, str, Severity, str]] | None:
    if name in _JS_CALL_SINKS:
        return name, _JS_CALL_SINKS[name]
    parts = name.split(".")
    if len(parts) >= 2:
        last_two = ".".join(parts[-2:])
        if last_two in _JS_CALL_SINKS:
            return last_two, _JS_CALL_SINKS[last_two]
    tail = parts[-1]
    if tail in ("query", "exec", "execSync"):
        return tail, _JS_CALL_SINKS[tail]
    return None


def _first_arg_text(call_node: Any) -> str:
    args = call_node.child_by_field_name("arguments")
    if args is None:
        return ""
    for ch in args.named_children:
        return node_text(ch).strip()
    return ""


def _is_safe_sanitizer(text: str) -> bool:
    return any(
        tok in text
        for tok in (
            "path.basename(",
            "escapeHtml(",
            "DOMPurify.sanitize(",
            "encodeURIComponent(",
            "Number(",
            "parseInt(",
            "validator.escape(",
        )
    )


class JavaScriptPlugin(LanguagePlugin):
    language = LanguageId.JAVASCRIPT
    extensions = (".js", ".mjs", ".cjs", ".jsx")
    shebang_keywords = ("node", "nodejs")

    def __init__(self) -> None:
        self._lang: Any = None
        self._parser: Any = None
        self._init_error: str | None = None

    def _ensure_parser(self) -> Any:
        if self._parser is None and self._init_error is None:
            try:
                self._lang, self._parser = make_parser("tree_sitter_javascript")
            except Exception as exc:
                self._init_error = str(exc)
        return self._parser

    def limits(self) -> LanguageLimits:
        return LanguageLimits(
            language=LanguageId.JAVASCRIPT,
            parser="tree-sitter-javascript",
            call_graph_scope="Single-file function/arrow/method definitions and direct/member calls.",
            taint_tracking_scope=(
                "Intraprocedural taint tracking from Express/DOM/Node sources (req.*, location.*, "
                "document.cookie, process.argv/env) through const/let/var and assignments, plus simple "
                "single-file function argument forwarding, to dangerous sinks (eval, exec, SQL query, "
                "innerHTML/document.write, fs.readFile, fetch/axios, res.redirect, Object.assign, RegExp, weak hash)."
            ),
            known_limits=[
                "Higher-order callbacks, Promises/async middleware chains, and closures across files are not resolved.",
                "Bundled/minified JS and dynamic property lookups (`obj[key]`) can obscure dataflow.",
                "Framework-specific auto-escaping (e.g. React JSX text vs dangerouslySetInnerHTML) is handled heuristically.",
                "ESLint is only run with an isolated config using eslint-plugin-security if installed; target repo configs are never loaded for safety.",
            ],
            external_scanners=["semgrep", "eslint-plugin-security"],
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
                SkippedItem(
                    kind="parse",
                    target=sf.path,
                    reason=f"tree-sitter-javascript unavailable: {self._init_error}",
                )
            )
            return cg, findings

        tree, has_errors = parse_source(parser, text)
        if has_errors:
            skipped.append(
                SkippedItem(
                    kind="parse",
                    target=sf.path,
                    reason="JavaScript syntax errors detected; AST analysis ran on partial tree.",
                )
            )

        root = tree.root_node
        lines = text.splitlines()

        # Collect function-like definitions
        func_nodes: list[tuple[str, Any, list[str]]] = []
        for n in iter_nodes(root):
            if n.type == "function_declaration":
                name = node_text(n.child_by_field_name("name")).strip() or "<anon>"
                params_n = n.child_by_field_name("parameters")
                params = _extract_params(params_n)
                cg.add_function(name, sf.path, node_line(n), node_end_line(n), self.language)
                func_nodes.append((name, n, params))
            elif n.type == "method_definition":
                name = node_text(n.child_by_field_name("name")).strip() or "<method>"
                params = _extract_params(n.child_by_field_name("parameters"))
                cg.add_function(name, sf.path, node_line(n), node_end_line(n), self.language)
                func_nodes.append((name, n, params))
            elif n.type == "variable_declarator":
                val = n.child_by_field_name("value")
                if val is not None and val.type in ("arrow_function", "function_expression"):
                    name = node_text(n.child_by_field_name("name")).strip() or "<arrow>"
                    params = _extract_params(val.child_by_field_name("parameters"))
                    cg.add_function(name, sf.path, node_line(n), node_end_line(n), self.language)
                    func_nodes.append((name, val, params))

        func_params = {name: params for name, _, params in func_nodes}
        forwarded_args: dict[str, set[int]] = {}

        def _walk_scope(scope_node: Any, scope_name: str, initial_taint: dict[str, TaintStep]) -> None:
            tainted: dict[str, TaintStep] = dict(initial_taint)
            # Pre-order without descending into nested function bodies
            stack = list(reversed(scope_node.children))
            ordered: list[Any] = []
            while stack:
                cur = stack.pop()
                if cur is not scope_node and cur.type in (
                    "function_declaration",
                    "arrow_function",
                    "function_expression",
                    "method_definition",
                ):
                    continue
                ordered.append(cur)
                if cur.children:
                    stack.extend(reversed(cur.children))

            for node in ordered:
                ln = node_line(node)
                if node.type == "variable_declarator":
                    name_n = node.child_by_field_name("name")
                    val_n = node.child_by_field_name("value")
                    if name_n is None or val_n is None:
                        continue
                    lhs = node_text(name_n).strip()
                    rhs = node_text(val_n).strip()
                    # Support destructuring: const { id, name } = req.query
                    src = _is_taint_source(rhs)
                    targets = _extract_binding_names(lhs)
                    if src:
                        for t in targets:
                            tainted[t] = TaintStep(
                                file=sf.path, line=ln, symbol=t, kind="source", detail=f"from {src}"
                            )
                    elif _is_safe_sanitizer(rhs):
                        for t in targets:
                            tainted.pop(t, None)
                    else:
                        for var, origin in list(tainted.items()):
                            if var not in targets and _token_in(var, rhs):
                                for t in targets:
                                    tainted[t] = TaintStep(
                                        file=sf.path,
                                        line=ln,
                                        symbol=f"{var} -> {t}",
                                        kind="propagate",
                                        detail=f"origin: {origin.symbol} (line {origin.line})",
                                    )
                                break

                elif node.type == "assignment_expression":
                    left_n = node.child_by_field_name("left")
                    right_n = node.child_by_field_name("right")
                    if left_n is None or right_n is None:
                        continue
                    lhs = node_text(left_n).strip()
                    rhs = node_text(right_n).strip()

                    # DOM XSS sinks: el.innerHTML = untrusted, el.outerHTML = untrusted
                    if lhs.endswith((".innerHTML", ".outerHTML")) and not _is_constant_literal(rhs):
                        if not _is_safe_sanitizer(rhs):
                            steps: list[TaintStep] = []
                            src = _is_taint_source(rhs)
                            if src:
                                steps.append(TaintStep(file=sf.path, line=ln, symbol=src, kind="source", detail="direct"))
                            else:
                                for var, origin in tainted.items():
                                    if _token_in(var, rhs):
                                        steps.append(origin)
                                        break
                            steps.append(TaintStep(file=sf.path, line=ln, symbol=lhs, kind="sink", detail="CWE-79"))
                            has_src = any(s.kind in ("source", "propagate") for s in steps)
                            conf = Confidence.HIGH if has_src else Confidence.MEDIUM
                            f = Finding(
                                file=sf.path,
                                line=ln,
                                end_line=node_end_line(node),
                                language=self.language,
                                title="DOM XSS via innerHTML/outerHTML assignment",
                                description="Assigning dynamic or untrusted HTML to innerHTML/outerHTML risks XSS (CWE-79).",
                                evidence=lines[ln - 1].strip()[:240] if ln <= len(lines) else node_text(node)[:240],
                                cwe="CWE-79",
                                owasp=cwe_to_owasp("CWE-79"),
                                severity=Severity.HIGH,
                                confidence=conf,
                                confidence_score=conf.score,
                                suggested_fix="Use textContent for plain text or sanitize HTML with DOMPurify.sanitize().",
                                source="javascript-taint" if has_src else "javascript-ast",
                                rule_id="js-dom-innerhtml",
                                taint_path=steps,
                            )
                            f.fingerprint = f.compute_fingerprint()
                            findings.append(f)
                        continue

                    # Track generic variable reassignment
                    src = _is_taint_source(rhs)
                    if src:
                        tainted[lhs] = TaintStep(file=sf.path, line=ln, symbol=lhs, kind="source", detail=f"from {src}")
                    elif _is_safe_sanitizer(rhs):
                        tainted.pop(lhs, None)
                    else:
                        for var, origin in list(tainted.items()):
                            if var != lhs and _token_in(var, rhs):
                                tainted[lhs] = TaintStep(
                                    file=sf.path, line=ln, symbol=f"{var} -> {lhs}", kind="propagate",
                                    detail=f"origin: {origin.symbol} (line {origin.line})",
                                )
                                break

                elif node.type == "jsx_attribute":
                    txt = node_text(node)
                    if "dangerouslySetInnerHTML" in txt:
                        f = Finding(
                            file=sf.path,
                            line=ln,
                            end_line=node_end_line(node),
                            language=self.language,
                            title="XSS risk via React dangerouslySetInnerHTML",
                            description="dangerouslySetInnerHTML bypasses React's automatic HTML escaping.",
                            evidence=lines[ln - 1].strip()[:240] if ln <= len(lines) else txt[:240],
                            cwe="CWE-79",
                            owasp=cwe_to_owasp("CWE-79"),
                            severity=Severity.HIGH if "DOMPurify" not in txt else Severity.LOW,
                            confidence=Confidence.MEDIUM,
                            confidence_score=0.7,
                            suggested_fix="Render JSX text normally or sanitize with DOMPurify.sanitize() before passing to __html.",
                            source="javascript-ast",
                            rule_id="js-react-dangerous-html",
                        )
                        f.fingerprint = f.compute_fingerprint()
                        findings.append(f)

                elif node.type in ("call_expression", "new_expression"):
                    fn_field = node.child_by_field_name("function" if node.type == "call_expression" else "constructor")
                    call_name = node_text(fn_field).strip()
                    if call_name:
                        cg.add_edge(scope_name, call_name, sf.path, ln)
                    args_n = node.child_by_field_name("arguments")
                    args_text = node_text(args_n) if args_n else ""
                    named_args = list(args_n.named_children) if args_n else []

                    # Record tainted args forwarded to single-file functions
                    short_callee = call_name.split(".")[-1]
                    if short_callee in func_params:
                        for idx, an in enumerate(named_args):
                            at = node_text(an)
                            if _is_taint_source(at) or any(_token_in(v, at) for v in tainted):
                                forwarded_args.setdefault(short_callee, set()).add(idx)

                    matched = _match_sink(call_name)
                    if matched is None:
                        continue
                    sink_key, (cwe, title, sev, fix) = matched

                    first_arg = _first_arg_text(node)
                    # Reduce false positives on safe calls
                    if sink_key in ("setTimeout", "setInterval"):
                        # Only flag string/template literal or tainted non-function first arg
                        if first_arg.startswith(("(", "function", "()")) or "=>" in first_arg:
                            continue
                        if not first_arg.startswith(('"', "'", "`")) and not any(_token_in(v, first_arg) for v in tainted):
                            continue
                    if sink_key == "crypto.createHash":
                        if not re.search(r"""(?i)["'`](?:md5|sha1|sha-1)["'`]""", first_arg):
                            continue
                        f = Finding(
                            file=sf.path,
                            line=ln,
                            end_line=node_end_line(node),
                            language=self.language,
                            title=title,
                            description=f"Weak hash algorithm used in `{call_name}({first_arg})`.",
                            evidence=lines[ln - 1].strip()[:240] if ln <= len(lines) else node_text(node)[:240],
                            cwe=cwe,
                            owasp=cwe_to_owasp(cwe),
                            severity=sev,
                            confidence=Confidence.HIGH,
                            confidence_score=0.85,
                            suggested_fix=fix,
                            source="javascript-ast",
                            rule_id="js-weak-hash",
                        )
                        f.fingerprint = f.compute_fingerprint()
                        findings.append(f)
                        continue
                    if sink_key in ("db.query", "pool.query", "connection.query", "query"):
                        # Safe parameterized literal query
                        if _is_constant_literal(first_arg):
                            continue
                        if len(named_args) >= 2 and not ("${" in first_arg or "+" in first_arg):
                            continue
                        if not _SQL_HINT_RE.search(first_arg) and not any(_token_in(v, first_arg) for v in tainted):
                            continue
                    if sink_key == "res.send" and ("res.json" in call_name or _is_constant_literal(first_arg)):
                        continue
                    if sink_key == "Object.assign":
                        # Only flag when merging request/untrusted source into an object
                        if not (_is_taint_source(args_text) or any(_token_in(v, args_text) for v in tainted)):
                            continue
                    if sink_key == "RegExp" and _is_constant_literal(first_arg):
                        continue

                    check_text = first_arg if cwe in ("CWE-22", "CWE-918", "CWE-89", "CWE-601", "CWE-1333") else args_text
                    if not check_text or (_is_safe_sanitizer(check_text) and cwe not in ("CWE-89",)):
                        continue

                    steps = []
                    src = _is_taint_source(check_text)
                    if src:
                        steps.append(TaintStep(file=sf.path, line=ln, symbol=src, kind="source", detail="direct argument"))
                    else:
                        for var, origin in tainted.items():
                            if _token_in(var, check_text):
                                steps.append(origin)
                                break

                    is_high_risk_dynamic = sink_key in ("eval", "Function", "child_process.exec", "child_process.execSync", "vm.runInNewContext") and not _is_constant_literal(first_arg)
                    is_dynamic_sql = cwe == "CWE-89" and ("${" in first_arg or "+" in first_arg)

                    if steps or is_high_risk_dynamic or is_dynamic_sql:
                        steps.append(TaintStep(file=sf.path, line=ln, symbol=call_name, kind="sink", detail=cwe))
                        has_src = any(s.kind in ("source", "propagate") for s in steps)
                        conf = Confidence.HIGH if has_src else Confidence.MEDIUM
                        f = Finding(
                            file=sf.path,
                            line=ln,
                            end_line=node_end_line(node),
                            language=self.language,
                            title=title,
                            description=(
                                f"Untrusted or dynamic data flows into `{call_name}` ({cwe})."
                                if has_src
                                else f"Dynamic expression passed into dangerous sink `{call_name}` ({cwe})."
                            ),
                            evidence=lines[ln - 1].strip()[:240] if ln <= len(lines) else node_text(node)[:240],
                            cwe=cwe,
                            owasp=cwe_to_owasp(cwe),
                            severity=sev,
                            confidence=conf,
                            confidence_score=conf.score,
                            suggested_fix=fix,
                            source="javascript-taint" if has_src else "javascript-ast",
                            rule_id=f"js-taint-{cwe.lower()}-{sink_key.replace('.', '-')}",
                            taint_path=steps,
                        )
                        f.fingerprint = f.compute_fingerprint()
                        findings.append(f)

        # Pass 1: module scope + all function scopes
        _walk_scope(root, "<module>", {})
        for fname, fnode, _ in func_nodes:
            body = fnode.child_by_field_name("body")
            if body is not None:
                _walk_scope(body, fname, {})

        # Pass 2: simple single-file interprocedural taint forwarding
        if forwarded_args:
            for fname, fnode, params in func_nodes:
                if fname not in forwarded_args:
                    continue
                init_taint: dict[str, TaintStep] = {}
                for idx in forwarded_args[fname]:
                    if idx < len(params):
                        pname = params[idx]
                        init_taint[pname] = TaintStep(
                            file=sf.path,
                            line=node_line(fnode),
                            symbol=f"param:{pname}",
                            kind="source",
                            detail=f"tainted argument passed to {fname}()",
                        )
                body = fnode.child_by_field_name("body")
                if init_taint and body is not None:
                    _walk_scope(body, fname, init_taint)

        return cg, findings

    def _run_eslint_security(
        self,
        root: Path,
        files: list[SourceFile],
        timeout_seconds: int,
        skipped: list[SkippedItem],
        scanner_statuses: list[ScannerStatus],
    ) -> list[Finding]:
        eslint_exe = which_tool("eslint")
        flat_cfg = Path(__file__).resolve().parent.parent / "rules" / "eslint" / "eslint.config.mjs"
        if not eslint_exe:
            msg = (
                "ESLint CLI not installed; skipped eslint-plugin-security. "
                "Install via `npm install -g eslint eslint-plugin-security`."
            )
            scanner_statuses.append(
                ScannerStatus(name="eslint-plugin-security", language="javascript", available=False, executed=False, note=msg)
            )
            skipped.append(SkippedItem(kind="scanner", target="eslint-plugin-security", reason=msg))
            return []

        if not flat_cfg.is_file():
            msg = "Bundled isolated ESLint flat config not found; skipped."
            scanner_statuses.append(
                ScannerStatus(name="eslint-plugin-security", language="javascript", available=True, executed=False, note=msg)
            )
            skipped.append(SkippedItem(kind="scanner", target="eslint-plugin-security", reason=msg))
            return []

        target_paths = [str((root / f.path).resolve()) for f in files]
        # --no-config-lookup guarantees target repo's eslint.config.js is NEVER executed!
        argv = [
            eslint_exe,
            "--no-config-lookup",
            "--config",
            str(flat_cfg),
            "--format",
            "json",
            *target_paths,
        ]
        res = run_scanner_command(argv, cwd=root, timeout_seconds=timeout_seconds)
        if res.error:
            scanner_statuses.append(
                ScannerStatus(
                    name="eslint-plugin-security",
                    language="javascript",
                    available=res.available,
                    executed=res.executed,
                    duration_ms=res.duration_ms,
                    note=res.error,
                )
            )
            skipped.append(SkippedItem(kind="scanner", target="eslint-plugin-security", reason=res.error))
            return []

        if not res.stdout.strip().startswith("["):
            msg = f"eslint-plugin-security unavailable or misconfigured: {res.stderr.strip()[:200]}"
            scanner_statuses.append(
                ScannerStatus(
                    name="eslint-plugin-security",
                    language="javascript",
                    available=False,
                    executed=False,
                    duration_ms=res.duration_ms,
                    note=msg,
                )
            )
            skipped.append(SkippedItem(kind="scanner", target="eslint-plugin-security", reason=msg))
            return []

        try:
            payload = json.loads(res.stdout)
        except json.JSONDecodeError as exc:
            err = f"Failed to parse ESLint JSON output: {exc}"
            scanner_statuses.append(
                ScannerStatus(
                    name="eslint-plugin-security",
                    language="javascript",
                    available=True,
                    executed=True,
                    duration_ms=res.duration_ms,
                    note=err,
                )
            )
            skipped.append(SkippedItem(kind="scanner", target="eslint-plugin-security", reason=err))
            return []

        findings: list[Finding] = []
        for file_entry in payload:
            raw_path = str(file_entry.get("filePath", ""))
            try:
                rel_path = Path(raw_path).resolve().relative_to(root.resolve()).as_posix()
            except (ValueError, OSError):
                rel_path = raw_path.replace("\\", "/")
            for msg_obj in file_entry.get("messages", []):
                rule_id = str(msg_obj.get("ruleId") or "")
                if not rule_id.startswith("security/"):
                    continue
                line_no = max(1, int(msg_obj.get("line", 1)))
                end_line = max(line_no, int(msg_obj.get("endLine", line_no)))
                cwe = _ESLINT_RULE_CWE.get(rule_id)
                sev = Severity.HIGH if int(msg_obj.get("severity", 1)) >= 2 else Severity.MEDIUM
                f = Finding(
                    file=rel_path,
                    line=line_no,
                    end_line=end_line,
                    language=self.language,
                    title=f"ESLint {rule_id}",
                    description=str(msg_obj.get("message", "")).strip(),
                    evidence="",
                    cwe=cwe,
                    owasp=cwe_to_owasp(cwe),
                    severity=sev,
                    confidence=Confidence.MEDIUM,
                    confidence_score=0.6,
                    suggested_fix="Refactor to avoid unsafe dynamic pattern flagged by eslint-plugin-security.",
                    source="eslint-plugin-security",
                    rule_id=rule_id,
                )
                f.fingerprint = f.compute_fingerprint()
                findings.append(f)

        scanner_statuses.append(
            ScannerStatus(
                name="eslint-plugin-security",
                language="javascript",
                available=True,
                executed=True,
                findings_count=len(findings),
                duration_ms=res.duration_ms,
                note="Isolated flat config (--no-config-lookup); never loads target eslint config",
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
        if ctx.config.scanners.eslint_security.enabled:
            findings.extend(
                self._run_eslint_security(
                    ctx.root,
                    files,
                    ctx.config.scanners.eslint_security.timeout_seconds,
                    ctx.skipped,
                    ctx.scanner_statuses,
                )
            )
        if not scanners_only and ctx.config.scanners.taint.enabled:
            count = 0
            for sf in files:
                _, ast_hits = self._analyze_file(sf, ctx.get_text(sf.path), ctx.skipped)
                findings.extend(ast_hits)
                count += len(ast_hits)
            ctx.scanner_statuses.append(
                ScannerStatus(
                    name="javascript-ast-taint",
                    language="javascript",
                    available=self._init_error is None,
                    executed=self._init_error is None,
                    findings_count=count,
                    note="Tree-sitter call graph + intraprocedural/single-file taint tracing",
                )
            )
        return findings


def _extract_params(params_node: Any) -> list[str]:
    if params_node is None:
        return []
    out: list[str] = []
    for ch in params_node.named_children:
        raw = node_text(ch).split("=")[0].lstrip(".").strip()
        if raw:
            out.extend(_extract_binding_names(raw))
    return out


def _extract_binding_names(lhs: str) -> list[str]:
    """Extract identifier names from simple or destructured bindings like `{ id, name: userName }`."""
    s = lhs.strip()
    if s.startswith("{") and s.endswith("}"):
        names: list[str] = []
        for part in s[1:-1].split(","):
            p = part.strip()
            if not p:
                continue
            if ":" in p:
                p = p.split(":")[-1].strip()
            p = p.split("=")[0].lstrip(".").strip()
            if re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]*", p):
                names.append(p)
        return names
    if s.startswith("[") and s.endswith("]"):
        return [
            p.split("=")[0].lstrip(".").strip()
            for p in s[1:-1].split(",")
            if re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]*", p.split("=")[0].lstrip(".").strip())
        ]
    return [s] if re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]*", s) else []
