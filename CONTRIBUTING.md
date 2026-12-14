# Contributing to MaintGuard

Thank you for helping keep open-source maintainers and AI coding workflows safe and sustainable!

## Prerequisites

- **Node.js:** `>= 20.0.0` (tested in CI on Node 20 and Node 22 across Linux and Windows)
- **Zero Runtime Dependencies Policy:** Do **not** add runtime `dependencies` to `package.json` without prior architectural consensus in an Issue. Keeping the runtime dependency tree empty protects downstream repositories that run MaintGuard inside privileged CI pipelines.

## Local Development Workflow

```bash
# 1. Install devDependencies (TypeScript & Node type definitions only)
npm ci

# 2. Run strict TypeScript typecheck and build
npm run build

# 3. Execute the full automated test suite
npm test

# 4. Run deterministic performance benchmark
npm run bench

# 5. Self-dogfood governance & workflow security checks
npm run self-audit
```

## Adding or Updating Security Rules

Every new rule in `src/security-scanner.ts` must:
1. Follow the `MG-<DOMAIN>-<NNN>` naming convention (`MG-PI-*` Prompt Injection, `MG-CI-*` CI Workflow, `MG-SC-*` Supply Chain, `MG-SEC-*` Secrets).
2. Include an accurate CWE identifier, actionable `remediation` guidance, and secret masking if applicable.
3. Map cleanly to OASIS SARIF 2.1.0 via `findingsToSarif`.
4. Include positive and negative unit test cases in `test/`.

## Pull Request Conventions

We follow **Conventional Commits** (`feat:`, `fix:`, `security:`, `perf:`, `docs:`, `test:`, `chore:`). Breaking public SDK or CLI flag changes must declare `!` or a `BREAKING CHANGE:` footer—our own `maintguard release` analyzer cross-checks exported TypeScript symbol diffs against commit headers!
