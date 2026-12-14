## Summary

<!-- Describe what problem this Pull Request solves and why it matters to open-source maintainers. -->

## Subsystem Scope

- [ ] Diff Parser / Public API Symbol Detection (`src/diff-parser.ts`)
- [ ] Security & Prompt-Injection Firewall (`src/security-scanner.ts`, `src/sarif.ts`)
- [ ] PR Review / Issue Triage / Release Planner (`src/pr-analyzer.ts`, `src/issue-triager.ts`, `src/release-planner.ts`)
- [ ] OpenAI Responses API / MCP Server (`src/openai-client.ts`, `src/mcp-server.ts`)
- [ ] CLI / GitHub Action / Documentation

## Maintainer Checklist

- [ ] Zero runtime npm dependencies policy preserved (`dependencies` in `package.json` remains empty)
- [ ] Unit tests added or updated (`npm test` passes locally)
- [ ] Self-governance & workflow security check passes (`npm run self-audit`)
- [ ] Breaking exported symbol changes (if any) are documented using Conventional Commits (`!` or `BREAKING CHANGE:`)
