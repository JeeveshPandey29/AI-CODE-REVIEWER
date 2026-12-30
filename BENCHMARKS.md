# Benchmark Results: Full Pipeline vs Scanners Alone

All metrics measured on labelled vulnerable and safe samples in `benchmarks/<lang>/`.
Note: LLM judge was disabled during deterministic CI benchmarking; enable Ollama to measure LLM triage lift.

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

## Missed Bugs & False Positives

### c
- **Scanners:** `semgrep` (skipped), `cppcheck` (skipped), `flawfinder` (ran), `c-ast-taint` (ran), `secrets` (ran), `embedded-sql` (ran)
- **Missed (scanners only):** `c-fopen` (CWE-22 at vulnerable/vuln.c:28), `c-sqli-sprintf` (CWE-89 at vulnerable/vuln.c:33)
- **Missed (full pipeline):** none
- **False positives on safe files (full pipeline):** `safe/safe.c:5` (CWE-119, `flawfinder`), `safe/safe.c:9` (CWE-119, `flawfinder`)

### cpp
- **Scanners:** `semgrep` (skipped), `cppcheck` (skipped), `flawfinder` (ran), `cpp-ast-taint` (ran), `secrets` (ran), `embedded-sql` (ran)
- **Missed (scanners only):** `cpp-double-free` (CWE-415 at vulnerable/vuln.cpp:26), `cpp-sqli-concat` (CWE-89 at vulnerable/vuln.cpp:30)
- **Missed (full pipeline):** none
- **False positives on safe files (full pipeline):** none

### csharp
- **Scanners:** `semgrep` (skipped), `dotnet-security-analyzers` (skipped, build required), `csharp-ast-taint` (ran), `secrets` (ran), `embedded-sql` (ran)
- **Missed (scanners only):** `cs-secret-stripe` (CWE-798 at vulnerable/VulnController.cs:12), `cs-sqli` (CWE-89 at vulnerable/VulnController.cs:16), `cs-cmdi` (CWE-78 at vulnerable/VulnController.cs:22), `cs-deser` (CWE-502 at vulnerable/VulnController.cs:26), `cs-md5` (CWE-328 at vulnerable/VulnController.cs:31), `cs-path` (CWE-22 at vulnerable/VulnController.cs:37), `cs-xxe` (CWE-611 at vulnerable/VulnController.cs:42), `cs-ssrf` (CWE-918 at vulnerable/VulnController.cs:47), `cs-xss` (CWE-79 at vulnerable/VulnController.cs:53)
- **Missed (full pipeline):** none
- **False positives on safe files (full pipeline):** none

### java
- **Scanners:** `semgrep` (skipped), `java-ast-taint` (ran), `secrets` (ran), `embedded-sql` (ran)
- **Missed (scanners only):** `java-secret-google` (CWE-798 at vulnerable/VulnController.java:10), `java-sqli` (CWE-89 at vulnerable/VulnController.java:15), `java-cmdi` (CWE-78 at vulnerable/VulnController.java:20), `java-deser` (CWE-502 at vulnerable/VulnController.java:25), `java-xxe` (CWE-611 at vulnerable/VulnController.java:29), `java-md5` (CWE-328 at vulnerable/VulnController.java:34), `java-ecb` (CWE-327 at vulnerable/VulnController.java:39), `java-path` (CWE-22 at vulnerable/VulnController.java:44), `java-ssrf` (CWE-918 at vulnerable/VulnController.java:49), `java-xss` (CWE-79 at vulnerable/VulnController.java:55)
- **Missed (full pipeline):** none
- **False positives on safe files (full pipeline):** none

### javascript
- **Scanners:** `semgrep` (skipped), `eslint-plugin-security` (skipped), `javascript-ast-taint` (ran), `secrets` (ran), `embedded-sql` (ran)
- **Missed (scanners only):** `js-secret-gh` (CWE-798 at vulnerable/app_vuln.js:5), `js-sqli-template` (CWE-89 at vulnerable/app_vuln.js:9), `js-cmdi-exec` (CWE-78 at vulnerable/app_vuln.js:14), `js-eval` (CWE-95 at vulnerable/app_vuln.js:18), `js-dom-xss` (CWE-79 at vulnerable/app_vuln.js:23), `js-path-traversal` (CWE-22 at vulnerable/app_vuln.js:28), `js-ssrf-fetch` (CWE-918 at vulnerable/app_vuln.js:33), `js-weak-md5` (CWE-328 at vulnerable/app_vuln.js:37), `js-proto-pollution` (CWE-1321 at vulnerable/app_vuln.js:41), `js-open-redirect` (CWE-601 at vulnerable/app_vuln.js:45)
- **Missed (full pipeline):** none
- **False positives on safe files (full pipeline):** none

### python
- **Scanners:** `semgrep` (skipped), `bandit` (ran), `python-ast-taint` (ran), `secrets` (ran), `embedded-sql` (ran)
- **Missed (scanners only):** `py-ssti` (CWE-1336 at vulnerable/app_vuln.py:39), `py-path-traversal` (CWE-22 at vulnerable/app_vuln.py:44), `py-ssrf` (CWE-918 at vulnerable/app_vuln.py:54)
- **Missed (full pipeline):** none
- **False positives on safe files (full pipeline):** `safe/app_safe.py:3` (CWE-78, `bandit`), `safe/app_safe.py:21` (CWE-78, `bandit`)

### sql
- **Scanners:** `semgrep` (skipped), `sql-custom-rules` (ran), `secrets` (ran), `embedded-sql` (ran)
- **Missed (scanners only):** `sql-dyn-exec` (CWE-89 at vulnerable/vuln.sql:5), `sql-xp-cmdshell` (CWE-78 at vulnerable/vuln.sql:8), `sql-grant-public` (CWE-732 at vulnerable/vuln.sql:10), `sql-hardcoded-pw` (CWE-798 at vulnerable/vuln.sql:12), `sql-md5` (CWE-328 at vulnerable/vuln.sql:14), `sql-sec-definer` (CWE-426 at vulnerable/vuln.sql:20), `sql-delete-no-where` (CWE-284 at vulnerable/vuln.sql:22)
- **Missed (full pipeline):** none
- **False positives on safe files (full pipeline):** none
