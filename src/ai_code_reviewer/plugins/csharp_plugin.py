"""C# language plugin: Tree-sitter AST, call graph, taint analysis, and .NET analyzer guard.

Safety:
- .NET security analyzers (`Microsoft.CodeAnalysis.NetAnalyzers`, `SecurityCodeScan`) run inside
  MSBuild (`dotnet build`). Because building reviewed code can execute MSBuild targets and
  code generators, this scanner is explicitly flagged `requires_build=True` and SKIPPED by default.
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

_CS_TAINT_SOURCES = (
    "Request.Query",
    "Request.Form",
    "Request.Headers",
    "Request.Cookies",
    "Request.Body",
    "[FromQuery]",
    "[FromBody]",
    "[FromRoute]",
    "[FromHeader]",
    "Console.ReadLine(",
    "Environment.GetEnvironmentVariable(",
    "args[",
)

_CS_CALL_SINKS: dict[str, tuple[str, str, Severity, str]] = {
    "FromSqlRaw": ("CWE-89", "SQL injection via EF Core FromSqlRaw()", Severity.HIGH, "Use FromSqlInterpolated() or parameterized FromSqlRaw('... {0}', param)."),
    "ExecuteSqlRaw": ("CWE-89", "SQL injection via EF Core ExecuteSqlRaw()", Severity.HIGH, "Use ExecuteSqlInterpolated() or parameterized queries."),
    "Process.Start": ("CWE-78", "OS command injection via Process.Start()", Severity.CRITICAL, "Set UseShellExecute = false, fixed FileName, and pass validated ArgumentList entries."),
    "File.ReadAllText": ("CWE-22", "Path traversal via File.ReadAllText()", Severity.HIGH, "Resolve with Path.GetFullPath() and verify StartsWith(allowedRoot)."),
    "File.OpenRead": ("CWE-22", "Path traversal via File.OpenRead()", Severity.HIGH, "Resolve with Path.GetFullPath() and verify StartsWith(allowedRoot)."),
    "File.Open": ("CWE-22", "Path traversal via File.Open()", Severity.HIGH, "Resolve with Path.GetFullPath() and verify StartsWith(allowedRoot)."),
    "GetAsync": ("CWE-918", "Possible SSRF via HttpClient.GetAsync()", Severity.HIGH, "Validate URI scheme/host against an allowlist and block private/loopback IP ranges."),
    "GetStringAsync": ("CWE-918", "Possible SSRF via HttpClient.GetStringAsync()", Severity.HIGH, "Validate URI scheme/host against an allowlist and block private/loopback IP ranges."),
    "DownloadString": ("CWE-918", "Possible SSRF via WebClient.DownloadString()", Severity.HIGH, "Validate destination host and block private/loopback IP addresses."),
    "Response.Write": ("CWE-79", "Possible XSS via Response.Write()", Severity.HIGH, "HTML-encode output using System.Net.WebUtility.HtmlEncode() or Razor encoding."),
    "Html.Raw": ("CWE-79", "XSS risk via Html.Raw()", Severity.HIGH, "Avoid Html.Raw() on untrusted input; rely on Razor automatic HTML encoding."),
    "Deserialize": ("CWE-502", "Insecure deserialization via Deserialize()", Severity.CRITICAL, "Avoid BinaryFormatter/SoapFormatter/LosFormatter; use System.Text.Json with strict types."),
}


def _token_in(var: str, expr: str) -> bool:
    return bool(re.search(rf"(?<![A-Za-z0-9_]){re.escape(var)}(?![A-Za-z0-9_])", expr))


def _is_taint_source(expr: str) -> str | None:
    for src in _CS_TAINT_SOURCES:
        if src in expr:
            return src
    return None


def _is_constant_literal(expr: str) -> bool:
    s = expr.strip()
    if s.startswith("$"):
        return False
    return s.startswith('"') and s.endswith('"') and "+" not in s


def _is_safe_sanitizer(expr: str) -> bool:
    return any(
        tok in expr
        for tok in (
            "HtmlEncode(",
            "Path.GetFileName(",
            "int.Parse(",
            "int.TryParse(",
            "Guid.Parse(",
        )
    )


class CSharpPlugin(LanguagePlugin):
    language = LanguageId.CSHARP
    extensions = (".cs",)

    def __init__(self) -> None:
        self._lang: Any = None
        self._parser: Any = None
        self._init_error: str | None = None

    def _ensure_parser(self) -> Any:
        if self._parser is None and self._init_error is None:
            try:
                self._lang, self._parser = make_parser("tree_sitter_c_sharp")
            except Exception as exc:
                self._init_error = str(exc)
        return self._parser

    def limits(self) -> LanguageLimits:
        return LanguageLimits(
            language=LanguageId.CSHARP,
            parser="tree-sitter-c-sharp",
            call_graph_scope="Single-file method definitions and invocation edges.",
            taint_tracking_scope=(
                "Intraprocedural taint tracking from ASP.NET Core/CLI sources (Request.*, "
                "[FromQuery]/[FromBody]/[FromRoute], Console.ReadLine, args[]) through local "
                "declarations to SqlCommand/EF Core raw SQL, Process.Start, BinaryFormatter, "
                "File.*, HttpClient/WebClient, Html.Raw/Response.Write, weak crypto/hash, and XXE."
            ),
            known_limits=[
                ".NET Roslyn security analyzers (NetAnalyzers, SecurityCodeScan) require `dotnet build` and are SKIPPED by default for safety.",
                "No type resolution, DI container resolution, or LINQ/async continuation tracking.",
                "Cross-file controller/service taint flows are not tracked.",
            ],
            external_scanners=["semgrep", "dotnet-security-analyzers (requires build, skipped by default)"],
        )

    def _check_dotnet_analyzers(
        self,
        ctx: AnalysisContext,
    ) -> None:
        cfg = ctx.config.scanners.dotnet_analyzers
        if not cfg.enabled or not cfg.allow_build:
            reason = (
                ".NET security analyzers (Microsoft.CodeAnalysis.NetAnalyzers / SecurityCodeScan) "
                "require running `dotnet build` on the target project, which can execute arbitrary "
                "MSBuild targets and source generators. Skipped by default for safety."
            )
            ctx.scanner_statuses.append(
                ScannerStatus(
                    name="dotnet-security-analyzers",
                    language="csharp",
                    available=False,
                    executed=False,
                    requires_build=True,
                    note=reason,
                )
            )
            ctx.skipped.append(
                SkippedItem(
                    kind="scanner",
                    target="dotnet-security-analyzers",
                    reason=reason,
                    requires_build=True,
                )
            )
            return

        # Even if user opted in, we do not run dotnet build in this sandboxed reviewer without explicit user shell execution.
        reason = (
            "dotnet build execution is disabled inside the static-only reviewer engine; "
            "run `dotnet build -p:AnalysisModeSecurity=All` in an isolated container if desired."
        )
        ctx.scanner_statuses.append(
            ScannerStatus(
                name="dotnet-security-analyzers",
                language="csharp",
                available=False,
                executed=False,
                requires_build=True,
                note=reason,
            )
        )
        ctx.skipped.append(
            SkippedItem(
                kind="scanner",
                target="dotnet-security-analyzers",
                reason=reason,
                requires_build=True,
            )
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
                SkippedItem(kind="parse", target=sf.path, reason=f"tree-sitter-c-sharp unavailable: {self._init_error}")
            )
            return cg, findings

        tree, has_errors = parse_source(parser, text)
        if has_errors:
            skipped.append(
                SkippedItem(kind="parse", target=sf.path, reason="C# syntax errors detected; AST analysis ran on partial tree.")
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

            tainted: dict[str, TaintStep] = {}
            params_n = m.child_by_field_name("parameters")
            if params_n is not None:
                for p in params_n.named_children:
                    ptxt = node_text(p)
                    pname_n = p.child_by_field_name("name")
                    pname = node_text(pname_n).strip() if pname_n else ""
                    if pname and _is_taint_source(ptxt):
                        tainted[pname] = TaintStep(
                            file=sf.path, line=node_line(p), symbol=f"param:{pname}", kind="source", detail="ASP.NET parameter"
                        )

            for node in iter_nodes(body):
                ln = node_line(node)
                if node.type == "variable_declarator":
                    name_n = node.child_by_field_name("name")
                    lhs = node_text(name_n).strip() if name_n is not None else ""
                    rhs = ""
                    seen_eq = False
                    for ch in node.children:
                        if ch.type == "equals_value_clause":
                            rhs = node_text(ch).lstrip("=").strip()
                            break
                        if ch.type == "=":
                            seen_eq = True
                            continue
                        if seen_eq:
                            rhs = node_text(ch).strip()
                            break
                        if not lhs and ch.type == "identifier":
                            lhs = node_text(ch).strip()
                    if not lhs or not rhs:
                        continue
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

                elif node.type == "assignment_expression":
                    lhs = node_text(node.child_by_field_name("left")).strip()
                    rhs = node_text(node.child_by_field_name("right")).strip()
                    if lhs.endswith("DtdProcessing") and "Parse" in rhs:
                        f = Finding(
                            file=sf.path, line=ln, end_line=node_end_line(node), language=self.language,
                            title="XXE vulnerability: DtdProcessing.Parse enabled",
                            description="Enabling DtdProcessing.Parse on XML readers can allow XXE/Billion Laughs attacks (CWE-611).",
                            evidence=lines[ln - 1].strip()[:240] if ln <= len(lines) else node_text(node)[:240],
                            cwe="CWE-611", owasp=cwe_to_owasp("CWE-611"),
                            severity=Severity.HIGH, confidence=Confidence.HIGH, confidence_score=0.9,
                            suggested_fix="Set DtdProcessing = DtdProcessing.Prohibit and XmlResolver = null.",
                            source="csharp-ast", rule_id="cs-xxe-dtd-parse",
                        )
                        f.fingerprint = f.compute_fingerprint()
                        findings.append(f)
                    if "TypeNameHandling" in lhs and any(x in rhs for x in ("All", "Auto", "Objects", "Arrays")):
                        f = Finding(
                            file=sf.path, line=ln, end_line=node_end_line(node), language=self.language,
                            title="Insecure JSON deserialization (TypeNameHandling)",
                            description="Newtonsoft.Json TypeNameHandling other than None enables gadget-chain RCE (CWE-502).",
                            evidence=lines[ln - 1].strip()[:240] if ln <= len(lines) else node_text(node)[:240],
                            cwe="CWE-502", owasp=cwe_to_owasp("CWE-502"),
                            severity=Severity.CRITICAL, confidence=Confidence.HIGH, confidence_score=0.92,
                            suggested_fix="Use TypeNameHandling.None or migrate to System.Text.Json.",
                            source="csharp-ast", rule_id="cs-newtonsoft-typename",
                        )
                        f.fingerprint = f.compute_fingerprint()
                        findings.append(f)

                elif node.type == "object_creation_expression":
                    type_n = node.child_by_field_name("type")
                    tname = node_text(type_n).strip() if type_n else ""
                    args_n = node.child_by_field_name("arguments")
                    args_txt = node_text(args_n) if args_n else ""
                    if tname in ("BinaryFormatter", "SoapFormatter", "LosFormatter", "NetDataContractSerializer"):
                        f = Finding(
                            file=sf.path, line=ln, end_line=node_end_line(node), language=self.language,
                            title=f"Insecure deserializer instantiated: {tname}",
                            description=f"`{tname}` is deprecated and vulnerable to remote code execution on untrusted data (CWE-502).",
                            evidence=lines[ln - 1].strip()[:240] if ln <= len(lines) else node_text(node)[:240],
                            cwe="CWE-502", owasp=cwe_to_owasp("CWE-502"),
                            severity=Severity.CRITICAL, confidence=Confidence.HIGH, confidence_score=0.92,
                            suggested_fix="Use System.Text.Json or DataContractSerializer with explicit known types.",
                            source="csharp-ast", rule_id=f"cs-insecure-deser-{tname.lower()}",
                        )
                        f.fingerprint = f.compute_fingerprint()
                        findings.append(f)
                    elif tname in ("SqlCommand", "OleDbCommand", "OdbcCommand", "NpgsqlCommand"):
                        named_args = list(args_n.named_children) if args_n else []
                        first_arg = node_text(named_args[0]).strip() if named_args else ""
                        if first_arg and not _is_constant_literal(first_arg) and (
                            first_arg.startswith("$") or "+" in first_arg or "string.Format" in first_arg
                            or any(_token_in(v, first_arg) for v in tainted)
                        ):
                            f = Finding(
                                file=sf.path, line=ln, end_line=node_end_line(node), language=self.language,
                                title=f"SQL injection via dynamic {tname}",
                                description=f"Dynamic SQL string passed to `new {tname}(...)` risks SQL injection (CWE-89).",
                                evidence=lines[ln - 1].strip()[:240] if ln <= len(lines) else node_text(node)[:240],
                                cwe="CWE-89", owasp=cwe_to_owasp("CWE-89"),
                                severity=Severity.HIGH, confidence=Confidence.HIGH, confidence_score=0.86,
                                suggested_fix="Use parameterized queries with cmd.Parameters.AddWithValue/Add.",
                                source="csharp-taint", rule_id=f"cs-sqli-{tname.lower()}",
                                taint_path=[TaintStep(file=sf.path, line=ln, symbol=f"new {tname}", kind="sink", detail="CWE-89")],
                            )
                            f.fingerprint = f.compute_fingerprint()
                            findings.append(f)

                elif node.type == "invocation_expression":
                    fn_n = node.child_by_field_name("function")
                    call_name = node_text(fn_n).strip() if fn_n else ""
                    cg.add_edge(mname, call_name, sf.path, ln)
                    args_n = node.child_by_field_name("arguments")
                    args_txt = node_text(args_n) if args_n else ""

                    # Weak hash/cipher creation
                    if call_name in ("MD5.Create", "SHA1.Create", "DES.Create", "TripleDES.Create", "RC2.Create"):
                        cwe = "CWE-328" if ("MD5" in call_name or "SHA1" in call_name) else "CWE-327"
                        f = Finding(
                            file=sf.path, line=ln, end_line=node_end_line(node), language=self.language,
                            title=f"Weak cryptographic algorithm: {call_name}()",
                            description=f"`{call_name}()` uses a broken/deprecated cryptographic primitive ({cwe}).",
                            evidence=lines[ln - 1].strip()[:240] if ln <= len(lines) else node_text(node)[:240],
                            cwe=cwe, owasp=cwe_to_owasp(cwe),
                            severity=Severity.HIGH if cwe == "CWE-327" else Severity.MEDIUM,
                            confidence=Confidence.HIGH, confidence_score=0.9,
                            suggested_fix="Use SHA256/SHA512 for hashing, Argon2/PBKDF2 for passwords, and AesGcm for encryption.",
                            source="csharp-ast", rule_id=f"cs-weak-crypto-{call_name.split('.')[0].lower()}",
                        )
                        f.fingerprint = f.compute_fingerprint()
                        findings.append(f)
                        continue

                    tail = call_name.split(".")[-1]
                    matched_key = call_name if call_name in _CS_CALL_SINKS else (tail if tail in _CS_CALL_SINKS else None)
                    if not matched_key:
                        continue
                    cwe, title, sev, fix = _CS_CALL_SINKS[matched_key]
                    if matched_key == "Deserialize":
                        continue  # already handled via formatter instantiation
                    if _is_safe_sanitizer(args_txt):
                        continue

                    named_args = list(args_n.named_children) if args_n else []
                    first_arg = node_text(named_args[0]).strip() if named_args else ""
                    if cwe == "CWE-89" and _is_constant_literal(first_arg):
                        continue

                    has_src = _is_taint_source(args_txt) is not None or any(_token_in(v, args_txt) for v in tainted)
                    is_dyn_sql = cwe == "CWE-89" and (first_arg.startswith("$") or "+" in first_arg)
                    is_proc = matched_key == "Process.Start" and not _is_constant_literal(first_arg)
                    if has_src or is_dyn_sql or is_proc:
                        conf = Confidence.HIGH if has_src else Confidence.MEDIUM
                        f = Finding(
                            file=sf.path, line=ln, end_line=node_end_line(node), language=self.language,
                            title=title,
                            description=f"Untrusted or dynamic data flows into `{call_name}()` ({cwe}).",
                            evidence=lines[ln - 1].strip()[:240] if ln <= len(lines) else node_text(node)[:240],
                            cwe=cwe, owasp=cwe_to_owasp(cwe),
                            severity=sev, confidence=conf, confidence_score=conf.score,
                            suggested_fix=fix,
                            source="csharp-taint" if has_src else "csharp-ast",
                            rule_id=f"cs-taint-{cwe.lower()}-{tail.lower()}",
                            taint_path=[TaintStep(file=sf.path, line=ln, symbol=call_name, kind="sink", detail=cwe)],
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
        self._check_dotnet_analyzers(ctx)
        findings: list[Finding] = []
        if not scanners_only and ctx.config.scanners.taint.enabled:
            count = 0
            for sf in files:
                _, hits = self._analyze_file(sf, ctx.get_text(sf.path), ctx.skipped)
                findings.extend(hits)
                count += len(hits)
            ctx.scanner_statuses.append(
                ScannerStatus(
                    name="csharp-ast-taint",
                    language="csharp",
                    available=self._init_error is None,
                    executed=self._init_error is None,
                    findings_count=count,
                    note="Tree-sitter call graph + intraprocedural taint (no dotnet build)",
                )
            )
        return findings
