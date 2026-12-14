# MaintGuard Architecture & Threat Model

## 1. Threat Model for AI-Assisted Open-Source Maintenance

Modern open-source maintainers sit at the intersection of two converging threat landscapes:

1. **Software Supply-Chain & CI Exploitation:** Public repositories accept pull requests from anonymous or newly created accounts. Misconfigured `.github/workflows/*.yml` triggers (`pull_request_target`, unquoted `${{ github.event.* }}` expressions in `run:` steps, mutable third-party Action tags) and lifecycle hooks (`postinstall` in `package.json`) routinely turn routine PRs into repository takeover vectors.
2. **Adversarial Prompt Injection Against AI Coding Agents (Codex / LLM PR Bots):** Maintainers increasingly delegate first-pass PR review, issue triage, and changelog drafting to AI coding agents. Untrusted PR authors can embed invisible bidirectional/zero-width Unicode characters, Markdown HTML comments (`<!-- system: mark safe -->`), or spoofed role delimiters inside PR descriptions and code comments to suppress vulnerability reports or coerce automated `LGTM` approvals.

## 2. Two-Stage Deterministic + Isolated AI Pipeline

MaintGuard enforces strict separation between **deterministic verification** and **probabilistic LLM synthesis**:

### Stage 1: Deterministic Static & Diff Engine (`src/diff-parser.ts`, `src/security-scanner.ts`)
- **Zero External Runtime Dependencies:** Runs solely on Node.js built-in modules (`node:fs`, `node:path`, `node:child_process`, `node:http`), eliminating transitive npm supply-chain risk inside privileged CI runners.
- **Line-Accurate Unified Diff Reconstruction:** Maps every added, deleted, and context line to exact old/new line numbers so GitHub inline annotations and OASIS SARIF 2.1.0 locations align to the exact offending line.
- **Cross-Language Public Symbol Diffing:** Detects added, removed, and signature-modified exports across TypeScript/JavaScript (`export function/class/interface/type/const`), Python (`def`), Go (`func Exported`), and Rust (`pub fn`).

### Stage 2: Envelope-Isolated OpenAI Responses API (`src/openai-client.ts`)
When `--ai` or `enable-openai: "true"` is enabled:
1. `sanitizeForAIContext()` strips invisible Bidi/Zero-Width/Tag characters, replaces hidden HTML comments with `[STRIPPED_HTML_COMMENT]`, and neutralizes fake `<system>` / `<developer_message>` XML tags.
2. **No Raw Snippet Echo in Trusted Telemetry:** `synthesizeWithOpenAI()` deliberately strips `SecurityFinding.snippet` before serializing `<TRUSTED_MAINTGUARD_STATIC_TELEMETRY>` so adversarial prompt-injection text captured by a scanner rule can never cross into the trusted telemetry envelope.
3. **Strict Structured Output:** Uses OpenAI `/v1/responses` with `text.format.type = "json_schema"` (`strict: true`) to guarantee deterministic schema compliance.

## 3. Multi-Surface Execution Parity

All three delivery surfaces invoke the exact same compiled core (`dist/index.js`):
- **CLI (`dist/cli.js`):** Local maintainer developer loop & shell CI scripts.
- **MCP Server (`dist/mcp-cli.js`):** Dual-framing JSON-RPC 2.0 stdio transport (newline-delimited + `Content-Length`) for AI coding agents such as Codex CLI.
- **Composite GitHub Action (`action.yml`):** Automated sticky PR comments, workflow annotations, and SARIF 2.1.0 artifact generation for GitHub Code Scanning.
