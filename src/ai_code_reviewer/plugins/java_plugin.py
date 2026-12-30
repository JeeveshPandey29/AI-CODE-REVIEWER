"""Java language plugin: Tree-sitter AST, call graph, and taint analysis.

Safety:
- Never compiles (`javac`/`mvn`/`gradle`) or runs reviewed Java code.
"""

from __future__ import annotations

import re
from typing import Any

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

_JAVA_TAINT_SOURCES = (
    "getParameter(",
    "getParameterValues(",
    "getHeader(",
    "getQueryString(",
    "getInputStream(",
    "getReader(",
    "getCookies(",
    "@RequestParam",
    "@PathVariable",
    "@RequestBody",
    "@RequestHeader",
    "System.getenv(",
    "System.getProperty(",
    "args[",
)

_JAVA_SINKS: dict[str, tuple[str, str, Severity, str]] = {
    "executeQuery": ("CWE-89", "SQL injection via executeQuery()", Severity.HIGH, "Use PreparedStatement with '?' placeholders and setString/setInt."),
    "executeUpdate": ("CWE-89", "SQL injection via executeUpdate()", Severity.HIGH, "Use PreparedStatement with bound parameters."),
    "execute": ("CWE-89", "Possible SQL injection via Statement.execute()", Severity.HIGH, "Use PreparedStatement with bound parameters."),
    "createNativeQuery": ("CWE-89", "SQL injection via createNativeQuery()", Severity.HIGH, "Use parameterized JPQL/native queries with setParameter()."),
    "exec": ("CWE-78", "OS command injection via Runtime.exec()", Severity.CRITICAL, "Use ProcessBuilder with a fixed command array and validate arguments."),
    "readObject": ("CWE-502", "Insecure deserialization via ObjectInputStream.readObject()", Severity.CRITICAL, "Avoid Java native deserialization on untrusted data; use JSON or ObjectInputFilter."),
    "readUnshared": ("CWE-502", "Insecure deserialization via readUnshared()", Severity.CRITICAL, "Avoid Java native deserialization on untrusted data; use JSON."),
    "eval": ("CWE-95", "Dynamic code execution via ScriptEngine.eval()", Severity.CRITICAL, "Do not evaluate untrusted expressions with ScriptEngine."),
    "readAllBytes": ("CWE-22", "Path traversal via Files.readAllBytes()", Severity.HIGH, "Normalize path with toRealPath() and verify startsWith(allowedBaseDir)."),
    "readString": ("CWE-22", "Path traversal via Files.readString()", Severity.HIGH, "Normalize path with toRealPath() and verify startsWith(allowedBaseDir)."),
    "openConnection": ("CWE-918", "Possible SSRF via URL.openConnection()", Severity.HIGH, "Validate URL scheme/host against an allowlist and block private/loopback IPs."),
    "openStream": ("CWE-918", "Possible SSRF via URL.openStream()", Severity.HIGH, "Validate URL scheme/host against an allowlist and block private/loopback IPs."),
    "write": ("CWE-79", "Possible reflected XSS via response writer", Severity.MEDIUM, "HTML-encode untrusted output (e.g. OWASP Java Encoder) or return JSON."),
    "println": ("CWE-79", "Possible reflected XSS via response writer", Severity.MEDIUM, "HTML-encode untrusted output before writing to HTTP response."),
}


def _token_in(var: str, expr: str) -> bool:
    return bool(re.search(rf"(?<![A-Za-z0-9_]){re.escape(var)}(?![A-Za-z0-9_])", expr))


def _is_taint_source(expr: str) -> str | None:
    for src in _JAVA_TAINT_SOURCES:
        if src in expr:
            return src
    return None


def _is_constant_literal(expr: str) -> bool:
    s = expr.strip()
    return s.startswith('"') and s.endswith('"') and "+" not in s


def _is_safe_sanitizer(expr: str) -> bool:
    return any(
        tok in expr
        for tok in (
            "Encode.forHtml(",
            "StringEscapeUtils.escapeHtml",
            "Integer.parseInt(",
            "Long.parseLong(",
            "UUID.fromString(",
            "FilenameUtils.getName(",
        )
    )


class JavaPlugin(LanguagePlugin):
    language = LanguageId.JAVA
    extensions = (".java",)

    def __init__(self) -> None:
        self._lang: Any = None
        self._parser: Any = None
        self._init_error: str | None = None

    def _ensure_parser(self) -> Any:
        if self._parser is None and self._init_error is None:
            try:
                self._lang, self._parser = make_parser("tree_sitter_java")
            except Exception as exc:
                self._init_error = str(exc)
        return self._parser

    def limits(self) -> LanguageLimits:
        return LanguageLimits(
            language=LanguageId.JAVA,
            parser="tree-sitter-java",
            call_graph_scope="Single-file class method definitions and method invocation edges.",
            taint_tracking_scope=(
                "Intraprocedural taint tracking from Servlet/Spring sources (getParameter, getHeader, "
                "@RequestParam/@PathVariable/@RequestBody, args[]) through local variable declarations "
                "and assignments to SQL, Runtime.exec, ProcessBuilder, ObjectInputStream.readObject, "
                "XXE factories, Files/File, URL.openConnection, ScriptEngine.eval, weak crypto/hash."
            ),
            known_limits=[
                "No bytecode compilation or type resolution (never runs javac/mvn/gradle).",
                "Cross-class/Spring DI bean wiring and reflection are not resolved.",
                "PreparedStatement vs Statement is inferred from variable names/receiver expressions.",
                "XXE detection checks the surrounding method body for disallow-doctype-decl hardening.",
            ],
            external_scanners=["semgrep"],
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
                SkippedItem(kind="parse", target=sf.path, reason=f"tree-sitter-java unavailable: {self._init_error}")
            )
            return cg, findings

        tree, has_errors = parse_source(parser, text)
        if has_errors:
            skipped.append(
                SkippedItem(kind="parse", target=sf.path, reason="Java syntax errors detected; AST analysis ran on partial tree.")
            )

        root = tree.root_node
        lines = text.splitlines()
        methods = [n for n in iter_nodes(root) if n.type == "method_declaration"]

        for m in methods:
            mname = node_text(m.child_by_field_name("name")).strip() or "<method>"
            cg.add_function(mname, sf.path, node_line(m), node_end_line(m), self.language)
            body = m.child_by_field_name("body")
            if body is None:
                continue

            body_text = node_text(body)
            tainted: dict[str, TaintStep] = {}

            # Seed tainted parameters from Spring annotations
            params_n = m.child_by_field_name("parameters")
            if params_n is not None:
                for p in params_n.named_children:
                    ptxt = node_text(p)
                    pname_n = p.child_by_field_name("name")
                    pname = node_text(pname_n).strip() if pname_n else ""
                    if pname and _is_taint_source(ptxt):
                        tainted[pname] = TaintStep(
                            file=sf.path, line=node_line(p), symbol=f"param:{pname}", kind="source", detail="annotated HTTP input"
                        )

            for node in iter_nodes(body):
                ln = node_line(node)
                if node.type == "variable_declarator":
                    name_n = node.child_by_field_name("name")
                    val_n = node.child_by_field_name("value")
                    if name_n is None or val_n is None:
                        continue
                    lhs = node_text(name_n).strip()
                    rhs = node_text(val_n).strip()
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

                elif node.type == "object_creation_expression":
                    type_n = node.child_by_field_name("type")
                    tname = node_text(type_n).strip() if type_n else ""
                    args_n = node.child_by_field_name("arguments")
                    args_txt = node_text(args_n) if args_n else ""
                    if tname in ("File", "URL", "ProcessBuilder"):
                        has_src = _is_taint_source(args_txt) is not None or any(_token_in(v, args_txt) for v in tainted)
                        if has_src and not _is_safe_sanitizer(args_txt):
                            cwe_map = {
                                "File": ("CWE-22", "Path traversal via new File()", Severity.HIGH, "Validate canonical path stays inside an allowed base directory."),
                                "URL": ("CWE-918", "Possible SSRF via new URL()", Severity.HIGH, "Validate URL scheme/host against an allowlist and block private IPs."),
                                "ProcessBuilder": ("CWE-78", "Command injection via ProcessBuilder", Severity.HIGH, "Pass fixed executable and validate/allowlist arguments."),
                            }
                            cwe, title, sev, fix = cwe_map[tname]
                            f = Finding(
                                file=sf.path,
                                line=ln,
                                end_line=node_end_line(node),
                                language=self.language,
                                title=title,
                                description=f"Untrusted input passed to `new {tname}(...)` ({cwe}).",
                                evidence=lines[ln - 1].strip()[:240] if ln <= len(lines) else node_text(node)[:240],
                                cwe=cwe,
                                owasp=cwe_to_owasp(cwe),
                                severity=sev,
                                confidence=Confidence.HIGH,
                                confidence_score=0.85,
                                suggested_fix=fix,
                                source="java-taint",
                                rule_id=f"java-taint-{cwe.lower()}-new-{tname.lower()}",
                                taint_path=[TaintStep(file=sf.path, line=ln, symbol=f"new {tname}", kind="sink", detail=cwe)],
                            )
                            f.fingerprint = f.compute_fingerprint()
                            findings.append(f)

                elif node.type == "method_invocation":
                    name_n = node.child_by_field_name("name")
                    obj_n = node.child_by_field_name("object")
                    method_name = node_text(name_n).strip() if name_n else ""
                    obj_text = node_text(obj_n).strip() if obj_n else ""
                    full_call = f"{obj_text}.{method_name}" if obj_text else method_name
                    cg.add_edge(mname, full_call, sf.path, ln)
                    args_n = node.child_by_field_name("arguments")
                    args_txt = node_text(args_n) if args_n else ""
                    named_args = list(args_n.named_children) if args_n else []
                    first_arg = node_text(named_args[0]).strip() if named_args else ""

                    # XXE factory detection
                    if method_name == "newInstance" and any(
                        fac in obj_text for fac in ("DocumentBuilderFactory", "SAXParserFactory", "XMLInputFactory", "TransformerFactory")
                    ):
                        if "disallow-doctype-decl" not in body_text and "SUPPORT_DTD" not in body_text and "FEATURE_SECURE_PROCESSING" not in body_text:
                            f = Finding(
                                file=sf.path,
                                line=ln,
                                end_line=node_end_line(node),
                                language=self.language,
                                title="XML External Entity (XXE) risk in XML parser factory",
                                description=f"`{full_call}()` is initialized without disabling DOCTYPE / external entities in this method.",
                                evidence=lines[ln - 1].strip()[:240] if ln <= len(lines) else node_text(node)[:240],
                                cwe="CWE-611",
                                owasp=cwe_to_owasp("CWE-611"),
                                severity=Severity.HIGH,
                                confidence=Confidence.MEDIUM,
                                confidence_score=0.72,
                                suggested_fix="Set feature 'http://apache.org/xml/features/disallow-doctype-decl' to true (or disable DTD/external entities).",
                                source="java-ast",
                                rule_id="java-xxe-factory",
                            )
                            f.fingerprint = f.compute_fingerprint()
                            findings.append(f)
                        continue

                    # Weak hash / weak cipher
                    if method_name == "getInstance" and "MessageDigest" in obj_text:
                        if re.search(r"""(?i)"(?:MD5|SHA-?1)" """, first_arg + " "):
                            f = Finding(
                                file=sf.path,
                                line=ln,
                                end_line=node_end_line(node),
                                language=self.language,
                                title="Weak hash algorithm via MessageDigest.getInstance()",
                                description=f"Cryptographically weak digest `{first_arg}` used.",
                                evidence=lines[ln - 1].strip()[:240] if ln <= len(lines) else node_text(node)[:240],
                                cwe="CWE-328",
                                owasp=cwe_to_owasp("CWE-328"),
                                severity=Severity.MEDIUM,
                                confidence=Confidence.HIGH,
                                confidence_score=0.88,
                                suggested_fix="Use SHA-256 or SHA-3 for integrity, or Argon2/PBKDF2/bcrypt for passwords.",
                                source="java-ast",
                                rule_id="java-weak-hash",
                            )
                            f.fingerprint = f.compute_fingerprint()
                            findings.append(f)
                        continue

                    if method_name == "getInstance" and "Cipher" in obj_text:
                        if re.search(r"""(?i)"(?:DES|DESede|RC4|Blowfish|AES/ECB)""", first_arg):
                            f = Finding(
                                file=sf.path,
                                line=ln,
                                end_line=node_end_line(node),
                                language=self.language,
                                title="Weak cipher or insecure ECB mode",
                                description=f"Insecure cipher transformation `{first_arg}` passed to Cipher.getInstance().",
                                evidence=lines[ln - 1].strip()[:240] if ln <= len(lines) else node_text(node)[:240],
                                cwe="CWE-327",
                                owasp=cwe_to_owasp("CWE-327"),
                                severity=Severity.HIGH,
                                confidence=Confidence.HIGH,
                                confidence_score=0.9,
                                suggested_fix="Use 'AES/GCM/NoPadding' with a random 96-bit IV.",
                                source="java-ast",
                                rule_id="java-weak-cipher",
                            )
                            f.fingerprint = f.compute_fingerprint()
                            findings.append(f)
                        continue

                    if method_name not in _JAVA_SINKS:
                        continue
                    cwe, title, sev, fix = _JAVA_SINKS[method_name]

                    # Narrow write/println to HTTP response writers to avoid System.out noise
                    if method_name in ("write", "println"):
                        if not any(h in obj_text.lower() for h in ("writer", "response", "resp", "out")):
                            continue
                        if "system.out" in obj_text.lower() or "system.err" in obj_text.lower():
                            continue

                    # Safe literal SQL or PreparedStatement with no args
                    if cwe == "CWE-89":
                        if not named_args:
                            continue
                        if _is_constant_literal(first_arg):
                            continue
                        if "prepared" in obj_text.lower() and not ("+" in first_arg):
                            continue

                    # Unsafe deserialization always flagged
                    if cwe == "CWE-502":
                        f = Finding(
                            file=sf.path,
                            line=ln,
                            end_line=node_end_line(node),
                            language=self.language,
                            title=title,
                            description=f"Call to `{full_call}()` performs native Java deserialization (CWE-502).",
                            evidence=lines[ln - 1].strip()[:240] if ln <= len(lines) else node_text(node)[:240],
                            cwe=cwe,
                            owasp=cwe_to_owasp(cwe),
                            severity=sev,
                            confidence=Confidence.HIGH,
                            confidence_score=0.86,
                            suggested_fix=fix,
                            source="java-ast",
                            rule_id=f"java-ast-{cwe.lower()}-{method_name.lower()}",
                        )
                        f.fingerprint = f.compute_fingerprint()
                        findings.append(f)
                        continue

                    check_txt = first_arg if cwe in ("CWE-89", "CWE-22", "CWE-78") and first_arg else (obj_text if cwe == "CWE-918" else args_txt)
                    if _is_safe_sanitizer(check_txt):
                        continue

                    steps: list[TaintStep] = []
                    src = _is_taint_source(check_txt)
                    if src:
                        steps.append(TaintStep(file=sf.path, line=ln, symbol=src, kind="source", detail="direct"))
                    else:
                        for var, origin in tainted.items():
                            if _token_in(var, check_txt):
                                steps.append(origin)
                                break

                    is_dynamic_sql = cwe == "CWE-89" and ("+" in first_arg or "String.format" in first_arg)
                    is_exec = cwe == "CWE-78" and not _is_constant_literal(first_arg)
                    is_script_eval = method_name == "eval" and not _is_constant_literal(first_arg)

                    if steps or is_dynamic_sql or is_exec or is_script_eval:
                        steps.append(TaintStep(file=sf.path, line=ln, symbol=full_call, kind="sink", detail=cwe))
                        has_src = any(s.kind in ("source", "propagate") for s in steps)
                        conf = Confidence.HIGH if has_src else Confidence.MEDIUM
                        f = Finding(
                            file=sf.path,
                            line=ln,
                            end_line=node_end_line(node),
                            language=self.language,
                            title=title,
                            description=(
                                f"Untrusted data flows into `{full_call}()` ({cwe})."
                                if has_src
                                else f"Dynamic expression passed into `{full_call}()` ({cwe})."
                            ),
                            evidence=lines[ln - 1].strip()[:240] if ln <= len(lines) else node_text(node)[:240],
                            cwe=cwe,
                            owasp=cwe_to_owasp(cwe),
                            severity=sev,
                            confidence=conf,
                            confidence_score=conf.score,
                            suggested_fix=fix,
                            source="java-taint" if has_src else "java-ast",
                            rule_id=f"java-taint-{cwe.lower()}-{method_name.lower()}",
                            taint_path=steps,
                        )
                        f.fingerprint = f.compute_fingerprint()
                        findings.append(f)

        return cg, findings

    def analyze(
        self,
        ctx: AnalysisContext,
        files: list[SourceFile],
        *,
        scanners_only: bool = False,
    ) -> list[Finding]:
        findings: list[Finding] = []
        if not scanners_only and ctx.config.scanners.taint.enabled:
            count = 0
            for sf in files:
                _, hits = self._analyze_file(sf, ctx.get_text(sf.path), ctx.skipped)
                findings.extend(hits)
                count += len(hits)
            ctx.scanner_statuses.append(
                ScannerStatus(
                    name="java-ast-taint",
                    language="java",
                    available=self._init_error is None,
                    executed=self._init_error is None,
                    findings_count=count,
                    note="Tree-sitter call graph + intraprocedural taint (no javac/build required)",
                )
            )
        return findings
