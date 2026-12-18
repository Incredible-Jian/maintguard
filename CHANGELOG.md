# Changelog

All notable changes to **MaintGuard** are documented in this file. This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html) and [Conventional Commits](https://www.conventionalcommits.org/).

## [0.2.1] - 2026-12-18

### Added
- **MCP Tool Annotations & Structured Output (`src/mcp-server.ts`):** Added explicit boolean MCP annotations (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`), human-readable `title`, strict `outputSchema`, `structuredContent` responses, and disambiguated tool descriptions across all 6 MCP tools.
- **Repository Path Containment Guards (`src/governance-auditor.ts`):** Added null-byte rejection, `realpathSync` symlink-escape prevention, and workflow file count/size limits (`MAX_WORKFLOW_FILE_BYTES`, `MAX_WORKFLOW_FILES`).
- **100% MCP Tool Test Coverage (`test/mcp-and-openai.test.mjs`):** Expanded tests from 1/6 to 6/6 MCP tools with `tools/list` contract assertions, SARIF 2.1.0 validation, silent breaking-change checks, and symlink/size boundary tests.
- **Registry & Container Distribution:** Added `server.json` (official MCP Registry), `glama.json`, `smithery.yaml`, `Dockerfile`, and `.dockerignore`.

## [0.2.0] - 2026-12-14

### Added
- **Prompt-Injection & Trojan Source Firewall (`MG-PI-001..005`):** Added zero-width/bidirectional Unicode smuggling detection, hidden Markdown HTML comment scanner, fake `<system>` tag neutralization, and `sanitizeForAIContext()` isolation envelope.
- **OpenAI Responses API Co-Reviewer (`src/openai-client.ts`):** Integrated optional `/v1/responses` strict JSON Schema synthesis with adversarial snippet exclusion from `<TRUSTED_MAINTGUARD_STATIC_TELEMETRY>`.
- **Model Context Protocol (MCP) Server (`src/mcp-server.ts`):** Exposed 6 maintainer tools (`maintguard_review_diff`, `maintguard_scan_security`, `maintguard_audit_workflows`, `maintguard_triage_issue`, `maintguard_plan_release`, `maintguard_audit_governance`) over stdio JSON-RPC 2.0.
- **OASIS SARIF 2.1.0 Exporter (`src/sarif.ts`) & Composite GitHub Action (`action.yml`):** Added sticky PR review reporting, GitHub inline error annotations, and CodeQL/Code Scanning SARIF upload compatibility.
- **Silent Breaking-Change Release Planner (`src/release-planner.ts`):** Cross-checks Conventional Commits against unified diff exported symbol removals and signature changes.

## [0.1.0] - 2026-12-14

### Added
- Initial unified git diff hunk/line parser, cross-language public symbol extractor, GitHub Actions CI workflow auditor (`MG-CI-001..004`), supply-chain lifecycle & credential scanner (`MG-SC-*`, `MG-SEC-*`), `CODEOWNERS` matcher, issue reproduction triager, and repository governance auditor.
