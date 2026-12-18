import fs from "node:fs";
import path from "node:path";
import { auditGitHubWorkflowContent } from "./security-scanner.js";
import type {
  GovernanceCheckItem,
  GovernanceHealthReport,
  SecurityFinding,
} from "./types.js";

export const MAX_WORKFLOW_FILE_BYTES = 1024 * 1024; // 1 MiB per workflow file
export const MAX_WORKFLOW_FILES = 200;

function isPathInsideRoot(realRoot: string, realTarget: string): boolean {
  const normalizedRoot =
    process.platform === "win32" ? realRoot.toLowerCase() : realRoot;
  const normalizedTarget =
    process.platform === "win32" ? realTarget.toLowerCase() : realTarget;
  const rel = path.relative(normalizedRoot, normalizedTarget);
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
}

export function resolveSafeRepoRoot(repoPath: string): {
  resolvedPath: string;
  realRoot: string;
} {
  if (typeof repoPath !== "string" || repoPath.trim().length === 0) {
    throw new Error("Invalid repository path: path must be a non-empty string.");
  }
  if (repoPath.includes("\0")) {
    throw new Error("Invalid repository path: null bytes are not allowed.");
  }

  const resolvedPath = path.resolve(repoPath);
  if (!fs.existsSync(resolvedPath)) {
    throw new Error(`Repository path does not exist: ${resolvedPath}`);
  }
  const rootStat = fs.statSync(resolvedPath);
  if (!rootStat.isDirectory()) {
    throw new Error(`Repository path is not a directory: ${resolvedPath}`);
  }

  const realRoot = fs.realpathSync(resolvedPath);
  return { resolvedPath, realRoot };
}

export function readSafeWorkflowFiles(
  repoPath: string
): Array<{ relPath: string; content: string }> {
  const { realRoot } = resolveSafeRepoRoot(repoPath);
  const workflowsDir = path.join(realRoot, ".github", "workflows");

  if (!fs.existsSync(workflowsDir)) {
    return [];
  }

  const realWorkflowsDir = fs.realpathSync(workflowsDir);
  if (!isPathInsideRoot(realRoot, realWorkflowsDir)) {
    throw new Error(
      "Security error: .github/workflows resolves outside the repository root."
    );
  }
  if (!fs.statSync(realWorkflowsDir).isDirectory()) {
    return [];
  }

  const workflowEntries = fs
    .readdirSync(realWorkflowsDir)
    .filter((f) => f.endsWith(".yml") || f.endsWith(".yaml"))
    .sort();

  if (workflowEntries.length > MAX_WORKFLOW_FILES) {
    throw new Error(
      `Too many workflow files in .github/workflows (found ${workflowEntries.length}, max ${MAX_WORKFLOW_FILES}).`
    );
  }

  const results: Array<{ relPath: string; content: string }> = [];
  for (const wf of workflowEntries) {
    const fullPath = path.join(realWorkflowsDir, wf);
    const realFile = fs.realpathSync(fullPath);
    if (!isPathInsideRoot(realRoot, realFile)) {
      throw new Error(
        `Security error: workflow file '${wf}' resolves outside the repository root.`
      );
    }
    const stat = fs.statSync(realFile);
    if (!stat.isFile()) {
      continue;
    }
    if (stat.size > MAX_WORKFLOW_FILE_BYTES) {
      throw new Error(
        `Workflow file '${wf}' exceeds maximum allowed size of ${MAX_WORKFLOW_FILE_BYTES} bytes.`
      );
    }

    const content = fs.readFileSync(realFile, "utf8");
    results.push({ relPath: `.github/workflows/${wf}`, content });
  }

  return results;
}

function existsAny(realRoot: string, candidates: string[]): string | null {
  for (const rel of candidates) {
    const full = path.join(realRoot, rel);
    if (!fs.existsSync(full)) continue;
    try {
      const realTarget = fs.realpathSync(full);
      if (isPathInsideRoot(realRoot, realTarget)) {
        return rel;
      }
    } catch {
      continue;
    }
  }
  return null;
}

export function auditRepositoryGovernance(repoPath: string): GovernanceHealthReport {
  const { resolvedPath, realRoot } = resolveSafeRepoRoot(repoPath);
  const resolved = realRoot;
  const checks: GovernanceCheckItem[] = [];
  const workflowFindings: SecurityFinding[] = [];

  // 1. LICENSE
  const licenseFile = existsAny(resolved, [
    "LICENSE",
    "LICENSE.md",
    "LICENSE.txt",
    "COPYING",
  ]);
  checks.push({
    id: "GOV-001",
    title: "Open-Source License File",
    category: "legal",
    passed: Boolean(licenseFile),
    weight: 15,
    details: licenseFile
      ? `Found license file at \`${licenseFile}\`.`
      : "Missing SPDX-compliant LICENSE file.",
    remediation: licenseFile
      ? undefined
      : "Add an OSI-approved `LICENSE` file (e.g., MIT, Apache-2.0).",
  });

  // 2. SECURITY.md
  const securityPolicy = existsAny(resolved, [
    "SECURITY.md",
    ".github/SECURITY.md",
    "docs/SECURITY.md",
  ]);
  checks.push({
    id: "GOV-002",
    title: "Vulnerability Disclosure Policy (SECURITY.md)",
    category: "security",
    passed: Boolean(securityPolicy),
    weight: 15,
    details: securityPolicy
      ? `Found security disclosure policy at \`${securityPolicy}\`.`
      : "No `SECURITY.md` vulnerability disclosure policy found.",
    remediation: securityPolicy
      ? undefined
      : "Create `SECURITY.md` specifying supported versions and private vulnerability reporting steps.",
  });

  // 3. CONTRIBUTING.md
  const contributing = existsAny(resolved, [
    "CONTRIBUTING.md",
    ".github/CONTRIBUTING.md",
    "docs/CONTRIBUTING.md",
  ]);
  checks.push({
    id: "GOV-003",
    title: "Contributor Guidelines (CONTRIBUTING.md)",
    category: "community",
    passed: Boolean(contributing),
    weight: 10,
    details: contributing
      ? `Found contributor guide at \`${contributing}\`.`
      : "Missing `CONTRIBUTING.md` setup and PR guidelines.",
    remediation: contributing
      ? undefined
      : "Add `CONTRIBUTING.md` documenting local development, test commands, and PR conventions.",
  });

  // 4. CODE_OF_CONDUCT.md
  const coc = existsAny(resolved, [
    "CODE_OF_CONDUCT.md",
    ".github/CODE_OF_CONDUCT.md",
  ]);
  checks.push({
    id: "GOV-004",
    title: "Community Code of Conduct",
    category: "community",
    passed: Boolean(coc),
    weight: 5,
    details: coc
      ? `Found Code of Conduct at \`${coc}\`.`
      : "No `CODE_OF_CONDUCT.md` found.",
    remediation: coc
      ? undefined
      : "Adopt Contributor Covenant in `CODE_OF_CONDUCT.md`.",
  });

  // 5. Issue & PR Templates
  const issueTemplate = existsAny(resolved, [
    ".github/ISSUE_TEMPLATE",
    ".github/ISSUE_TEMPLATE.md",
  ]);
  const prTemplate = existsAny(resolved, [
    ".github/PULL_REQUEST_TEMPLATE.md",
    ".github/pull_request_template.md",
    ".github/PULL_REQUEST_TEMPLATE",
  ]);
  checks.push({
    id: "GOV-005",
    title: "Structured Issue & Pull Request Templates",
    category: "community",
    passed: Boolean(issueTemplate && prTemplate),
    weight: 10,
    details:
      issueTemplate && prTemplate
        ? "Both Issue and Pull Request templates are configured."
        : `Issue template: ${issueTemplate ? "present" : "missing"}; PR template: ${prTemplate ? "present" : "missing"}.`,
    remediation:
      issueTemplate && prTemplate
        ? undefined
        : "Add `.github/ISSUE_TEMPLATE/` and `.github/PULL_REQUEST_TEMPLATE.md` to enforce reproduction quality.",
  });

  // 6. Automated Dependency Updates (Dependabot / Renovate)
  const depAutomation = existsAny(resolved, [
    ".github/dependabot.yml",
    ".github/dependabot.yaml",
    "renovate.json",
    ".github/renovate.json",
  ]);
  checks.push({
    id: "GOV-006",
    title: "Automated Dependency Security Updates",
    category: "supply-chain",
    passed: Boolean(depAutomation),
    weight: 10,
    details: depAutomation
      ? `Configured via \`${depAutomation}\`.`
      : "Neither Dependabot nor Renovate configuration detected.",
    remediation: depAutomation
      ? undefined
      : "Add `.github/dependabot.yml` covering package ecosystems and `github-actions`.",
  });

  // 7. CODEOWNERS
  const codeowners = existsAny(resolved, [
    ".github/CODEOWNERS",
    "CODEOWNERS",
    "docs/CODEOWNERS",
  ]);
  checks.push({
    id: "GOV-007",
    title: "CODEOWNERS Review Routing",
    category: "security",
    passed: Boolean(codeowners),
    weight: 10,
    details: codeowners
      ? `Found review ownership routing at \`${codeowners}\`.`
      : "Missing `.github/CODEOWNERS` for sensitive path protection.",
    remediation: codeowners
      ? undefined
      : "Add `.github/CODEOWNERS` guarding `.github/workflows/`, `package.json`, and security-critical modules.",
  });

  // 8. Lockfile Integrity
  const hasManifest = Boolean(
    existsAny(resolved, ["package.json", "pyproject.toml", "Cargo.toml", "go.mod"])
  );
  const lockfile = existsAny(resolved, [
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "bun.lock",
    "bun.lockb",
    "poetry.lock",
    "uv.lock",
    "Cargo.lock",
    "go.sum",
  ]);
  const lockfilePassed = !hasManifest || Boolean(lockfile);
  checks.push({
    id: "GOV-008",
    title: "Deterministic Dependency Lockfile",
    category: "supply-chain",
    passed: lockfilePassed,
    weight: 10,
    details: lockfile
      ? `Found lockfile \`${lockfile}\`.`
      : hasManifest
        ? "Package manifest present without a committed lockfile."
        : "No package manifest requiring a lockfile.",
    remediation: lockfilePassed
      ? undefined
      : "Commit a deterministic lockfile (`package-lock.json`, `pnpm-lock.yaml`, `uv.lock`, etc.).",
  });

  // 9. CI Workflow Presence & Security Hygiene
  const safeWorkflows = readSafeWorkflowFiles(resolved);
  const workflowFiles = safeWorkflows.map((wf) => wf.relPath);
  for (const wf of safeWorkflows) {
    workflowFindings.push(...auditGitHubWorkflowContent(wf.content, wf.relPath));
  }

  const hasCleanCI =
    workflowFiles.length > 0 &&
    !workflowFindings.some((f) => f.severity === "critical" || f.severity === "high");

  checks.push({
    id: "GOV-009",
    title: "Hardened GitHub Actions CI Workflows",
    category: "automation",
    passed: hasCleanCI,
    weight: 15,
    details:
      workflowFiles.length === 0
        ? "No `.github/workflows/*.yml` CI workflows found."
        : workflowFindings.length === 0
          ? `Audited ${workflowFiles.length} workflow(s) with 0 security findings.`
          : `Audited ${workflowFiles.length} workflow(s); found ${workflowFindings.length} security warning(s).`,
    remediation: hasCleanCI
      ? undefined
      : "Configure least-privilege GitHub Actions CI workflows free of untrusted shell expression injections.",
  });

  const totalWeight = checks.reduce((acc, c) => acc + c.weight, 0);
  const earnedWeight = checks
    .filter((c) => c.passed)
    .reduce((acc, c) => acc + c.weight, 0);
  const score = Math.round((earnedWeight / Math.max(1, totalWeight)) * 100);

  const grade: GovernanceHealthReport["grade"] =
    score >= 95 ? "A+" : score >= 85 ? "A" : score >= 70 ? "B" : score >= 55 ? "C" : "D";

  return {
    repoPath: resolvedPath,
    score,
    grade,
    checks,
    workflowFindings,
  };
}
