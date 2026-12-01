# Vulnora AI (`vulnora`) — Project & Technology Summary

**Version:** `0.1.0` | **License:** MIT | **Python:** `>=3.11` (classifiers through `3.14`)  
**Package Entry Point:** `vulnora = "vulnora.cli:main"`

---

## 1. Executive Summary

**Vulnora AI** is a standalone, language-agnostic security CLI, Git guard engine, MCP server, and interactive Terminal UI (TUI) designed to turn any Git repository into a **self-vaccinating codebase**.

Instead of only reporting vulnerabilities like traditional linters, Vulnora AI closes the remediation and prevention loop:
1. **Concurrent Multi-Scanner Detection:** Runs up to 6 security tools (SAST, secret scanning, SCA, container/IaC, and DAST) in parallel with smart auto-gating and diff scoping.
2. **3-Tier AST Immune Memory:** Normalizes and anonymizes vulnerable code structures via Tree-sitter so recurring or variable-renamed vulnerabilities can be matched locally in sub-10ms without external AI calls.
3. **Zero-Secret Pre-Egress Redaction:** Scrubs credentials, tokens, keys, and high-entropy strings before anything leaves the machine (LLM prompts, clipboard copies, or exported antibody packs).
4. **Surgical AI Remediation & Verification Loop:** Compiles AST-bounded prompts, generates minimal JSON-structured patches via a 4-tier LLM cascade (Groq, Gemini, OpenAI, Ollama), applies the fix, re-runs only the flagging scanner to verify resolution, and automatically rolls back on failure.
5. **Lifelong Agent Immunity (`AGENTS.md` & MCP):** Distills verified fixes into line-budgeted preventative rules in `AGENTS.md` and serves immune memory and guardrails over a local JSON-RPC 2.0 **Model Context Protocol (MCP)** stdio server to AI coding assistants.
6. **Git Pre-Push Protection:** Hooks into `.git/hooks/pre-push` to protect branches (`main`, `master`, `production`, `staging`) via either the interactive Textual TUI or headless CI blocking.

---

## 2. End-to-End Architecture

```mermaid
flowchart TD
    A["CLI / Git pre-push Hook / Textual TUI"] --> B["ScannerOrchestrator (ThreadPoolExecutor, 6 Adapters)"]
    B --> C{"ImmuneMemoryStore (.vulnora/memory.json)"}
    C -- "Tier 1 Exact / Tier 2 AST (>=85%) / Tier 3 Partial" --> D["Reuse Verified Resolution & Guardrail"]
    C -- "Cache Miss / New Finding" --> E["SecretRedactor (Regex + Shannon Entropy)"]
    E --> F["SurgicalPromptCompiler (Tree-sitter Enclosing Block)"]
    F --> G["CloudAIClient (Groq -> Gemini -> OpenAI -> Ollama)"]
    G --> H["FixVerifier (Patch + Single-Scanner Re-run)"]
    H -- "Still Vulnerable" --> I["Auto-Rollback Original File"]
    H -- "Verified Clean" --> J["Commit Antibody to memory.json & Update AGENTS.md"]
    J --> K["Portable Antibody Packs (JSON/YAML) & MCP Stdio Server"]
```

---

## 3. Complete Technology Stack

### 3.1 Core Language, Packaging & Tooling
| Technology | Purpose | Where Used |
|---|---|---|
| **Python (`>=3.11`, up to `3.14`)** | Primary runtime and pure-Python orchestration engine | Entire `vulnora/` package |
| **`setuptools>=68.0`, `wheel`** | PEP 517/518 package build backend and console script entry point | `pyproject.toml` |
| **`pytest>=8.0`, `pytest-mock>=3.12`** | Unit and integration test suite (194 tests across 21 modules) | `tests/` |

### 3.2 Third-Party Runtime Dependencies (`pyproject.toml`)
| Package | Version Constraint | Role in Vulnora AI |
|---|---|---|
| **`PyYAML`** | `>=6.0.1` | Parses and writes `.vulnora/config.yaml` and `.yaml`/`.yml` antibody packs (`vulnora/core/config.py`, `vulnora/immune/antibody_pack.py`). |
| **`tree-sitter-language-pack`** | `>=0.7.0` | Multi-language AST parsing, enclosing function/block extraction, and identifier/literal anonymization across Python, JS/TS/TSX, Go, Rust, Java, Kotlin, C/C++, C#, Ruby, PHP, Swift, YAML, JSON, HCL/Terraform, Dockerfile, and Makefile (`vulnora/immune/ast_normalizer.py`). Includes a deterministic regex/token fallback if unavailable. |
| **`textual`** (+ `rich`) | `>=0.75.0` | Async, keyboard-driven split-pane Terminal UI (`VulnoraTUIApp`), reactive widgets (`SentinelMascotPanel`, `ImmunityMetricsPanel`, `FindingsListView`, `CodeDiffTabs`), password-masked `ApiKeyModal`, `RichLog`, and `@work` background threads (`vulnora/tui/app.py`, `vulnora/tui/widgets.py`). |
| **`pyperclip`** | `>=1.8.2` | Cross-platform system clipboard integration for `[C]opy` of scrubbed code snippets, prompts, diffs, and rules (`vulnora/tui/app.py`). |
| **`google-genai`** | `>=1.0.0` | Official Google Gemini Python SDK used as the primary Gemini client path in `CloudAIClient` (with an automatic REST fallback via `urllib.request`) and in `models_check.py`. |
| **`bandit`** | `>=1.7.0` | Bundled Python AST static security analyzer (`vulnora/scanners/bandit.py`). |
| **`semgrep`** | `>=1.0.0` | Bundled polyglot semantic SAST engine (`vulnora/scanners/semgrep.py`). |

### 3.3 Python Standard Library Modules Leveraged
- **Concurrency & Subprocesses:** `concurrent.futures.ThreadPoolExecutor` (parallel scanner execution), `subprocess.run(..., shell=False)` with explicit timeouts across Git and scanner adapters (`vulnora/core/git_engine.py`, `vulnora/scanners/base.py`), `threading`.
- **Networking (Zero-SDK HTTP/REST):** `urllib.request` and `urllib.error` for Groq, OpenAI, Ollama, Gemini REST fallback (`vulnora/engine/cloud_ai.py`), and GitHub release binary downloads (`vulnora/scanners/installer.py`).
- **Cryptography, Hashing & Entropy:** `hashlib` (SHA-256 deterministic finding fingerprints and exact code hashes), `math.log2` (Shannon entropy secret scoring), `re` (credential/token pattern detection).
- **Diffing & Structural Similarity:** `difflib.unified_diff` (patch diff generation) and `difflib.SequenceMatcher` (structural AST similarity scoring).
- **Archives, Filesystem & Atomic I/O:** `tarfile`, `zipfile`, `tempfile`, `shutil.which`, `stat` (`0o600` credentials, `0o755` binaries), `os.replace` (atomic `.tmp` → `memory.json` writes).
- **CLI & Protocol I/O:** `argparse`, `json`, `sys.stdin` / `sys.stdout` (JSON-RPC 2.0 MCP server).

### 3.4 Security Scanner Fleet & Auto-Gating (`vulnora/scanners/`)
All adapters inherit from `BaseScanner` (`vulnora/scanners/base.py`) and normalize findings into the unified `Finding` dataclass (`vulnora/core/models.py`):

| Scanner | Category | Binary / Install Method | Auto-Gating Condition (`should_run`) |
|---|---|---|---|
| **Gitleaks** | Secret Detection | Standalone binary (`v8.21.2` via `installer.py`) | Always runs (secrets can exist in any file type). |
| **Semgrep** | Polyglot SAST | Bundled Python dependency (`semgrep --config auto --json`) | Always runs across polyglot codebases. |
| **Bandit** | Python AST SAST | Bundled Python dependency (`bandit -r -f json -q`) | Runs only when `.py` or `.pyi` files are in target scope. |
| **OSV-Scanner** | Dependency SCA | Standalone binary (`v1.9.2` via `installer.py`) | Runs on full scans or when lockfiles/manifests (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `Cargo.lock`, `go.sum`, `requirements.txt`, `poetry.lock`, `pom.xml`, etc.) are present. |
| **Trivy** | Container / IaC / FS | Standalone binary (`v0.58.2` via `installer.py`) | Runs on full scans or when Dockerfiles, Terraform (`.tf`, `.tfvars`), YAML, or dependency manifests are present. |
| **OWASP ZAP** | Web DAST | Optional `zap-baseline.py` | Strictly gated; executes only when `--target-url` is explicitly provided. |

**Cross-Platform Binary Bootstrapper (`vulnora/scanners/installer.py`):**
- Auto-detects OS (`linux`, `darwin`, `windows`) and CPU architecture (`amd64`, `arm64`).
- Downloads and safely extracts (path-traversal guarded) pinned release archives for Gitleaks, OSV-Scanner, and Trivy into `~/.vulnora/bin/` (respects `VULNORA_BIN_DIR`, falls back to `.vulnora/bin/` if home is read-only) with `0o755` permissions.
- Prepends `~/.vulnora/bin/` and the active Python environment's `bin/` directory to `PATH` during execution; degrades gracefully (`ScanStatus.NOT_INSTALLED`) if a scanner binary is missing.

### 3.5 AI / LLM Remediation Stack (`vulnora/engine/cloud_ai.py`)
`CloudAIClient` executes an automated **4-tier provider cascade** (`auto` / `cascade`) or explicit provider selection, enforcing strict JSON schema outputs (`root_cause`, `explanation`, `replacement_code`, `agents_rule`):

| Tier | Provider | Default Model | Transport | Auth / Config Source |
|---|---|---|---|---|
| 1 | **Groq** | `llama-3.1-8b-instant` | `urllib.request` REST (`api.groq.com`) | `GROQ_API_KEY` / `.vulnora/credentials.local` |
| 2 | **Google Gemini** | `gemini-3.5-flash-lite` (client default) / `gemini-2.5-flash` (`.vulnora/config.yaml`) | `google-genai` SDK with `urllib.request` REST fallback | `GEMINI_API_KEY` / TUI `[K]` modal / `.vulnora/credentials.local` |
| 3 | **OpenAI** | `gpt-4o-mini` | `urllib.request` REST (`api.openai.com`) | `OPENAI_API_KEY` / `.vulnora/credentials.local` |
| 4 | **Ollama (Local)** | `qwen2.5-coder:latest` (client) / `qwen2.5-coder:7b` (`config.py`) | `urllib.request` REST (`http://localhost:11434/api/chat`) | `VULNORA_AI_ENDPOINT` / local daemon |

- Supports `--dry-run` deterministic mock remediation for offline testing and CI validation.

### 3.6 Model Context Protocol (MCP) Server (`vulnora/engine/mcp_server.py`)
Implements an **MCP JSON-RPC 2.0 server over stdio** (`protocolVersion: "2024-11-05"`, server name `vulnora-mcp-server`) for AI coding agents (Cursor, Claude Code, GitHub Copilot, Antigravity), exposing three tools:
1. `vulnora_query_immune_memory` — Queries `.vulnora/memory.json` by `rule_id` or structural AST similarity on a code snippet.
2. `vulnora_get_security_guardrails` — Reads preventative rules from `AGENTS.md` (optionally filtered by language).
3. `vulnora_check_code_snippet` — Scans in-memory code snippets via `SecretRedactor` (patterns + entropy) and `ASTNormalizer` before the agent writes code to disk.

---

## 4. Repository Structure & Module Architecture

```text
Vulnora.AI/
├── AGENTS.md                        # Self-evolving security guardrails for AI coding agents
├── pyproject.toml                   # Package metadata, dependencies, CLI entry point, pytest config
├── README.md                        # User documentation & quickstart
├── .env.example                     # Environment variable template (Gemini, Groq, OpenAI, Ollama)
├── models_check.py                  # Standalone utility script to list supported Google GenAI models
├── sample_vulnerable.py             # Sample Python file used for testing remediation
├── .vulnora/
│   ├── config.yaml                  # Repository Vulnora configuration (Git, scanners, AI settings)
│   ├── memory.json                  # Local AST immune memory antibody database
│   └── bin/                         # Fallback local directory for standalone scanner binaries
├── vulnora/
│   ├── __init__.py                  # Package version (__version__ = "0.1.0")
│   ├── cli.py                       # Argparse CLI entry point and all subcommand handlers
│   ├── core/
│   │   ├── models.py                # Unified dataclasses & enums (Severity, Finding, ScannerResult, etc.)
│   │   ├── config.py                # YAML config loader/merger, .gitignore hygiene, 0o600 local credentials
│   │   └── git_engine.py            # Subprocess-safe Git wrapper, branch protection, pre-push hook manager
│   ├── scanners/
│   │   ├── base.py                  # BaseScanner ABC & ScanContext (diff-scoped & extension filtering)
│   │   ├── runner.py                # ScannerOrchestrator (ThreadPoolExecutor + finding deduplication)
│   │   ├── installer.py             # Cross-platform scanner binary downloader & PATH manager
│   │   ├── bandit.py                # Bandit adapter
│   │   ├── gitleaks.py              # Gitleaks adapter
│   │   ├── osv_scanner.py           # OSV-Scanner adapter
│   │   ├── semgrep.py               # Semgrep adapter
│   │   ├── trivy.py                 # Trivy adapter
│   │   └── zap.py                   # OWASP ZAP baseline DAST adapter
│   ├── immune/
│   │   ├── ast_normalizer.py        # Tree-sitter AST normalizer, anonymizer & enclosing block extractor
│   │   ├── memory_store.py          # 3-tier sub-10ms antibody cache (.vulnora/memory.json)
│   │   └── antibody_pack.py         # Zero-leakage JSON/YAML antibody pack exporter & importer
│   ├── engine/
│   │   ├── redactor.py              # Pre-egress SecretRedactor (11 regex families + Shannon entropy)
│   │   ├── prompt_compiler.py       # SurgicalPromptCompiler (AST context + redaction + immune hints)
│   │   ├── cloud_ai.py              # 4-tier LLM remediation client (Groq, Gemini, OpenAI, Ollama)
│   │   ├── verifier.py              # FixVerifier (patch application, targeted re-scan, rollback, learning)
│   │   ├── agents_md.py             # Deduplicated, line-budgeted AGENTS.md rule writer
│   │   └── mcp_server.py            # Local MCP JSON-RPC 2.0 stdio server
│   └── tui/
│       ├── app.py                   # Textual VulnoraTUIApp (keybindings, async workers, guard mode)
│       └── widgets.py               # Mascot, Telemetry, FindingsListView, CodeDiffTabs, ApiKeyModal
└── tests/                           # 21 pytest modules (194 unit/integration tests)
```

---

## 5. CLI Command Reference (`vulnora/cli.py`)

Global flags: `--version` / `-v`, `--repo-dir` / `-C`.

| Command | Description |
|---|---|
| `vulnora init` | Initializes `.vulnora/config.yaml`, updates `.gitignore` (`.vulnora/memory.json`, `.vulnora/cache/`, `.vulnora/*.tmp`, `.vulnora/credentials.local`), installs Git pre-push hook (unless `--no-hook`), and optionally bootstraps scanners. |
| `vulnora setup` | Installs and verifies static scanners (`bandit`, `semgrep`, `gitleaks`, `osv-scanner`, `trivy`) with `--force` and `--json` support. |
| `vulnora status` / `check-git` | Displays Git repository diagnostics, protected branches, hook status, and scanner availability (`--json`). |
| `vulnora scan` | Runs concurrent multi-scanner analysis (diff-scoped by default, `--full`, `--target-url` for ZAP DAST, `-s/--scanners`, `--timeout`, `--block`, `--json`). |
| `vulnora immune` | Subcommands `stats`, `export`, `import`, and `inspect` to view hit rates and manage `.vulnora/memory.json` and antibody packs. |
| `vulnora prompt` | Compiles a zero-secret, AST-bounded Markdown prompt (`--file`, `--line`, `--rule`, `--scanner`, `--severity`, `--title`, `-o`, `--json`). |
| `vulnora fix` | Synthesizes a Cloud AI patch (`--provider`, `--model`, `--api-key`, `--dry-run`, `--no-verify`) and runs `FixVerifier` + immune learning. |
| `vulnora verify` | Re-runs the flagging scanner on a target file and, if clean, commits the antibody to `.vulnora/memory.json` and updates `AGENTS.md`. |
| `vulnora mcp` | Starts the local Model Context Protocol JSON-RPC 2.0 server (`--stdio`). |
| `vulnora guard` | Runs the Git pre-push guard (`--hook`, `--full`, `--block`, `--no-tui`, `--target-url`), launching the Textual TUI when a TTY is available or enforcing headless CI exit codes. |
| `vulnora pack` | `export` and `import` portable, sanitized JSON/YAML antibody packs across repositories. |
| `vulnora hook pre-push` | Git hook dispatcher entry point. |
| `vulnora tui` | Launches the interactive Textual split-pane security dashboard. |

---

## 6. Security & Privacy Engineering Guarantees

- **Zero-Secret Pre-Egress Scrubbing (`SecretRedactor`):** Detects and replaces PEM private keys, AWS access/secret keys, GitHub PATs, Google API keys, Slack tokens, Stripe keys, JWTs, Bearer auth headers, database connection URLs, generic credential assignments, custom runtime session secrets (such as active TUI Gemini keys), and high-entropy assignments (`calculate_entropy`) with `***REDACTED***`.
- **Safe Subprocess Execution:** Every Git invocation (`GitEngine._run_git`) and scanner execution (`BaseScanner.run_subprocess`) strictly enforces `shell=False` with list arguments and explicit timeouts.
- **Strict Local Credential Hygiene:** Keys saved via the TUI `[K]` modal are written to `.vulnora/credentials.local` with POSIX `chmod 0o600` (owner read/write only) and automatically added to `.gitignore`.
- **Zero Proprietary Code Leakage in Antibody Packs:** `ASTNormalizer` strips variable/function identifiers (`VAR_N`) and literals (`STR_LIT`, `0`), and `AntibodyPackManager.sanitize_record` strips local file paths, emails, commits, and raw snippets before export.
- **Fail-Safe Patch Verification:** `FixVerifier` re-runs the exact flagging scanner after applying a patch and automatically restores the original file contents if the vulnerability persists.
