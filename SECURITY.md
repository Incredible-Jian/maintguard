# Security Policy

## Supported Versions

MaintGuard is security-critical infrastructure for open-source maintainers and AI coding agent pipelines. The following release lines receive active security patches:

| Version | Supported |
| :--- | :--- |
| `0.2.x` | Yes |
| `< 0.2.0` | No (upgrade to `>= 0.2.0`) |

## Reporting a Vulnerability

**Please do NOT report security vulnerabilities—especially scanner bypasses, Trojan Source evasions, SARIF injection vectors, or prompt-injection boundary escapes—through public GitHub Issues.**

### Preferred Disclosure Channel
1. Navigate to the [**GitHub Security Advisories**](https://github.com/Incredible-Jian/maintguard/security/advisories/new) tab on this repository and submit a private advisory report.
2. Include:
   - Affected rule ID or module (e.g., `src/security-scanner.ts`, `src/openai-client.ts`, `action.yml`).
   - Minimal reproduction diff, workflow YAML, or payload demonstrating the bypass or vulnerability.
   - Potential downstream impact on open-source maintainer CI pipelines or MCP agent hosts.

### Response & Disclosure SLA
- **Initial Acknowledgement:** Within 48 hours.
- **Triage & Severity Assessment:** Within 5 business days.
- **Patch & Coordinated Advisory Release:** Target within 14 days for Critical/High findings, accompanied by regression tests and credit in release notes.

## Security Design Invariants
- **Zero Runtime Dependencies:** MaintGuard ships with zero third-party runtime npm packages to minimize transitive supply-chain attack surface.
- **Untrusted Envelope Isolation:** Raw snippets containing adversarial prompt-injection payloads are never echoed inside `<TRUSTED_MAINTGUARD_STATIC_TELEMETRY>` blocks forwarded to OpenAI's `/v1/responses` endpoint.
- **Least-Privilege CI:** All official workflows run with `permissions: contents: read` by default and avoid `pull_request_target` fork code execution.
