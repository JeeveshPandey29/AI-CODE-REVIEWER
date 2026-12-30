# AI Code Reviewer

A read-only, plug-in-based security code reviewer in Python covering **Python**, **JavaScript**, **Java**, **C#**, **C**, **C++**, and **SQL**.

It combines **Tree-sitter** AST/call-graph/taint analysis, external static scanners, hardcoded secret detection, embedded SQL detection, and an optional **LLM judge** (local **Ollama** or OpenAI-compatible cloud API with mandatory secret redaction and prompt-injection defenses).

---

## Safety Guarantees

- **Never runs, builds, or imports reviewed code.** All analysis is strictly static.
- **Scanners that require a build are skipped by default.** `.NET` Roslyn security analyzers (`Microsoft.CodeAnalysis.NetAnalyzers` / `SecurityCodeScan`) require `dotnet build` and are explicitly flagged `requires_build: true` and skipped.
- **Never loads untrusted scanner configs.** ESLint is invoked with `--no-config-lookup` using a bundled isolated flat config so a target repo's `eslint.config.js` can never execute.
- **Never modifies source files automatically.** The CLI refuses to overwrite source files with report outputs.
- **Treats code and comments as untrusted.** LLM prompts isolate code inside randomized nonce delimiters, validate strict JSON schemas with Pydantic, detect prompt-injection markers, and block automatic `false_positive` dismissal on medium+ severity findings when injection text is present.
- **Verifies every cited file and line.** Findings referencing non-existent files, escaping paths (`..`), or out-of-range lines are dropped and recorded in `skipped`.
- **Redacts secrets before cloud calls** and masks credentials in report evidence (`secrets` and `sql-hardcoded-db-password`).
- **Safe subprocess & XML handling.** No `shell=True`, bounded timeouts, `git diff` ref argument-injection protection, `yaml.safe_load`, and `defusedxml` for Cppcheck XML v2 parsing.
- **Never crashes on bad files.** Binary files, oversized files, symlinks, encoding errors, syntax errors, and missing scanners are gracefully skipped and reported.

---

## Architecture

```text
src/ai_code_reviewer/
  cli.py                 # Typer CLI: scan, plugins
  config.py              # Pydantic config schema + yaml.safe_load
  models.py              # Finding, ScanReport, SkippedItem, ScannerStatus, LanguageLimits
  core/
    engine.py            # Orchestrator (repo or git diff)
    discovery.py         # Language auto-detection (.h C/C++ disambiguation, shebangs), git diff parser
    plugin.py            # LanguagePlugin ABC & PluginRegistry
    treesitter_base.py   # Shared py-tree-sitter (v0.23+/0.27) AST, call graph & iterative walker
    owasp.py             # CWE -> OWASP Top 10:2025 mapping (omits N/A memory-safety CWEs)
    secrets.py           # Hardcoded secret scanner + mandatory redaction engine
    embedded_sql.py      # Dynamic SQL string detection inside host languages
    semgrep_runner.py    # Offline-safe Semgrep JSON runner (bundled local rules)
    ccpp_scanners.py     # Cppcheck XML v2 (defusedxml) + Flawfinder CSV runners
    verifier.py          # Path/line/evidence verification + deduplication
    reporter.py          # JSON and Markdown report generators
    llm/
      base.py            # Prompt-injection guard, scoped slicing, strict JSON schema validation
      ollama.py          # Local Ollama (/api/chat with JSON schema structured output)
      cloud.py           # OpenAI-compatible cloud judge with forced redact=True
  plugins/
    python_plugin.py     # Bandit + Tree-sitter call graph & taint (incl. single-file interprocedural)
    javascript_plugin.py # eslint-plugin-security (isolated flat config) + Tree-sitter call graph & taint
    java_plugin.py       # Tree-sitter call graph & taint (XXE, deser, SQLi, CMDi, crypto, SSRF, XSS)
    csharp_plugin.py     # .NET analyzer guard (skipped: requires build) + Tree-sitter call graph & taint
    c_plugin.py          # Cppcheck + Flawfinder + Tree-sitter call graph & taint
    cpp_plugin.py        # Cppcheck + Flawfinder + Tree-sitter call graph, taint & double-free hint
    sql_plugin.py        # Tree-sitter SQL + custom SQL rules (dynamic EXEC, xp_cmdshell, grants, etc.)
  rules/
    semgrep/             # Bundled offline-safe Semgrep YAML rules
    eslint/              # Isolated ESLint v9/v10 flat config
```

---

## Installation

### Core + Tree-sitter grammars + Python scanners (tested on Python 3.11)

```powershell
python -m venv --system-site-packages .venv
.venv\Scripts\python.exe -m pip install -e ".[dev]"
# Install Python-based static scanners:
.venv\Scripts\python.exe -m pip install bandit flawfinder
```

### Optional external scanners

- **Semgrep**: `pip install semgrep` (note: native Windows support is officially beta; WSL/Linux CI recommended)
- **Cppcheck**: install via `winget install Cppcheck.Cppcheck` (Windows) or `apt install cppcheck` (Linux)
- **eslint-plugin-security**: `npm install -g eslint eslint-plugin-security`
- **.NET security analyzers** (`Microsoft.CodeAnalysis.NetAnalyzers`, `SecurityCodeScan`): **require `dotnet build`**, skipped by default for safety.

---

## Usage

### List registered plugins & limits

```powershell
.venv\Scripts\python.exe -m ai_code_reviewer plugins
```

### Scan a whole repository (JSON + Markdown + SARIF + HTML)

```powershell
$env:PYTHONPATH = "src"
.venv\Scripts\python.exe -m ai_code_reviewer scan path\to\repo --format all --output reports --save-history
```

### Launch the interactive Web Dashboard

```powershell
$env:PYTHONPATH = "src"
.venv\Scripts\python.exe -m ai_code_reviewer dashboard --port 8000
```

Then open `http://127.0.0.1:8000`. Features:
- **GitHub Link & PR Analysis**: paste `https://github.com/owner/repo`, `.../tree/<branch>`, `.../pull/<num>`, or `owner/repo`. Shallow-clones read-only with git hooks, symlinks, and submodules disabled, enforces size limits, and deletes the temp clone immediately after scanning.
- **Local Folder / Git Diff Scan** with optional Ollama LLM judging toggle.
- **Findings Explorer**: KPI cards, severity & language bar charts, search + filters, expandable **redacted code viewer** (stored inside scan snapshots so it never reads arbitrary host files), taint trace, OWASP Top 10:2025, suggested fix, and **Triage status/notes** (`Open`, `Confirmed`, `False Positive`, `Accepted Risk`).
- **History & Compare**: diff any two saved scans to see **New**, **Fixed**, and **Persisting** findings.
- **One-Click Exports**: `JSON`, `Markdown`, `SARIF 2.1.0` (GitHub Code Scanning / VS Code), and self-contained XSS-escaped `HTML`.
- **Benchmarks & Scanners**: view live scanner status, build-required skips (`.NET`), per-language limits, and benchmark metrics.

### Analyze a GitHub URL from the CLI

```powershell
$env:PYTHONPATH = "src"
.venv\Scripts\python.exe -m ai_code_reviewer github https://github.com/owner/repo --format all --output reports
# Or a Pull Request diff:
.venv\Scripts\python.exe -m ai_code_reviewer github https://github.com/owner/repo/pull/123 --format markdown
```

### Scan only a git diff

```powershell
.venv\Scripts\python.exe -m ai_code_reviewer scan . --diff origin/main...HEAD --format markdown
```

### Scan with a local Ollama model (no code leaves your machine)

```powershell
ollama pull qwen2.5-coder:7b
.venv\Scripts\python.exe -m ai_code_reviewer scan . --llm --llm-provider ollama --llm-model qwen2.5-coder:7b
```

### Scan with a config file

Copy [ai-code-reviewer.example.yml](file:///e:/Downloads/AI%20CODE%20REVIEWER/ai-code-reviewer.example.yml) to `ai-code-reviewer.yml` and pass `--config ai-code-reviewer.yml`.

### Baseline mode (external scanners only)

```powershell
.venv\Scripts\python.exe -m ai_code_reviewer scan . --scanners-only --format json
```

---

## Analysis Limits per Language

| Language | Parser | Call Graph & Taint Scope | Key Limits |
| --- | --- | --- | --- |
| **Python** | `tree-sitter-python` | Single-file call graph + intraprocedural & simple single-file parameter forwarding | No dynamic dispatch (`getattr`, monkey-patching), cross-module taint, or ORM model resolution. |
| **JavaScript** | `tree-sitter-javascript` | Single-file call graph (functions/arrows/methods) + destructuring & parameter forwarding | Higher-order callbacks, Promise chains, dynamic property indexing (`obj[k]`), and cross-file flows are not resolved. |
| **Java** | `tree-sitter-java` | Single-file method call graph + Servlet/Spring source-to-sink taint | No `javac`/bytecode compilation, DI bean wiring, or reflection. |
| **C#** | `tree-sitter-c-sharp` | Single-file method call graph + ASP.NET source-to-sink taint | `.NET` Roslyn analyzers require `dotnet build` and are skipped by default. No type/DI resolution. |
| **C** | `tree-sitter-c` | Single-file call graph + intraprocedural taint (`argv`, `getenv`, `fgets`, `recv`, etc.) | Preprocessor macros are not expanded; pointer aliasing and heap lifetimes require compiler/IR analyzers. OWASP omitted for pure memory CWEs. |
| **C++** | `tree-sitter-cpp` | Single-file call graph + taint + simple double-free heuristic | Templates, overloads, virtual dispatch, macros, and full ownership/UAF tracking are not resolved. |
| **SQL** | `tree-sitter-sql` | `CREATE FUNCTION/PROCEDURE` + custom security rules | Dialect differences may trigger partial parse errors; live RBAC/RLS state is outside static scope. |

---

## Benchmark Results (Real Local Run)

Measured with `python benchmarks/evaluate.py --md-out BENCHMARKS.md` against labelled vulnerable and safe samples in `benchmarks/<lang>/` (see full details in [BENCHMARKS.md](file:///e:/Downloads/AI%20CODE%20REVIEWER/BENCHMARKS.md)).
LLM judging was disabled during deterministic benchmarking. On this Windows machine, `bandit` and `flawfinder` were installed and ran; `semgrep`, `cppcheck`, and `eslint-plugin-security` were not installed and were cleanly skipped; `dotnet-security-analyzers` was skipped because it requires a build.

| Language | Mode | Expected | TP | FP | FN | Precision | Recall | F1 |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| c | Scanners only | 7 | 5 | 2 | 2 | 71.4% | 71.4% | 71.4% |
| c | Full pipeline | 7 | 7 | 2 | 0 | 77.8% | 100.0% | 87.5% |
| cpp | Scanners only | 5 | 3 | 0 | 2 | 100.0% | 60.0% | 75.0% |
| cpp | Full pipeline | 5 | 5 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| csharp | Scanners only | 9 | 0 | 0 | 9 | N/A | 0.0% | 0.0% |
| csharp | Full pipeline | 9 | 9 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| java | Scanners only | 10 | 0 | 0 | 10 | N/A | 0.0% | 0.0% |
| java | Full pipeline | 10 | 10 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| javascript | Scanners only | 10 | 0 | 0 | 10 | N/A | 0.0% | 0.0% |
| javascript | Full pipeline | 10 | 10 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| python | Scanners only | 10 | 7 | 2 | 3 | 77.8% | 70.0% | 73.7% |
| python | Full pipeline | 10 | 10 | 2 | 0 | 83.3% | 100.0% | 90.9% |
| sql | Scanners only | 7 | 0 | 0 | 7 | N/A | 0.0% | 0.0% |
| sql | Full pipeline | 7 | 7 | 0 | 0 | 100.0% | 100.0% | 100.0% |

> **Caveat:** These are curated synthetic unit-level benchmark samples (58 labelled bugs across 7 languages). Real-world repositories will have lower recall and higher false-positive rates, which is why external scanners (Semgrep, Cppcheck, eslint-plugin-security) and LLM judging should be combined in production.

---

## Testing & CI

Run all unit tests:

```powershell
.venv\Scripts\python.exe -m pytest -v
```

GitHub Actions workflow: [.github/workflows/ai-code-review.yml](file:///e:/Downloads/AI%20CODE%20REVIEWER/.github/workflows/ai-code-review.yml) runs unit tests, benchmarks, and read-only PR diff scanning (`contents: read`).
