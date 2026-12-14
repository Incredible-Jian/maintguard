import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import {
  analyzePullRequestDiff,
  auditRepositoryGovernance,
  formatPRReviewMarkdown,
  generateReleasePlan,
  matchCodeOwners,
  triageIssue,
} from "../dist/index.js";

test("matchCodeOwners respects GitHub last-matching-rule precedence", () => {
  const codeowners = [
    "# Default owners",
    "* @core-team",
    "/src/security/ @sec-lead @audit-bot",
    ".github/workflows/ @devops-admin",
  ].join("\n");

  const result = matchCodeOwners(codeowners, [
    "src/utils.ts",
    "src/security/scanner.ts",
    ".github/workflows/ci.yml",
  ]);

  assert.ok(result.reviewers.includes("@core-team"));
  assert.ok(result.reviewers.includes("@sec-lead"));
  assert.ok(result.reviewers.includes("@devops-admin"));
});

test("analyzePullRequestDiff computes HIGH/CRITICAL blast radius and formats Markdown report", () => {
  const diff = `diff --git a/.github/workflows/release.yml b/.github/workflows/release.yml
index 1111111..2222222 100644
--- a/.github/workflows/release.yml
+++ b/.github/workflows/release.yml
@@ -10,3 +10,4 @@ jobs:
     steps:
       - uses: actions/checkout@v4
+      - run: echo "Deploying \${{ github.event.pull_request.head.ref }}"
`;

  const report = analyzePullRequestDiff(diff, {
    prTitle: "ci: update release workflow",
    prBody: "Adds branch logging to release workflow.",
    codeownersContent: ".github/workflows/ @Incredible-Jian",
  });

  assert.equal(report.riskLevel, "CRITICAL");
  assert.ok(report.riskScore >= 60);
  assert.ok(report.suggestedLabels.includes("security-review"));
  assert.ok(report.suggestedLabels.includes("area/ci-cd"));
  assert.deepEqual(report.suggestedReviewers, ["@Incredible-Jian"]);

  const md = formatPRReviewMarkdown(report);
  assert.ok(md.includes("MG-CI-002"));
  assert.ok(md.includes("@Incredible-Jian"));
});

test("triageIssue redirects security vulnerabilities to private advisory and scores bug reproductions", () => {
  const secReport = triageIssue({
    title: "Remote Code Execution via unsanitized webhook payload",
    body: "Found a command injection vulnerability in webhook handler v0.1.2.",
  });
  assert.equal(secReport.classification, "security-vulnerability");
  assert.equal(secReport.priority, "P0");
  assert.equal(secReport.requiresPrivateSecurityAdvisory, true);
  assert.ok(secReport.draftMaintainerReply.includes("SECURITY.md"));

  const completeBug = triageIssue({
    title: "Bug: Crash when diff has renamed empty file on Windows",
    body: [
      "## Steps to reproduce",
      "1. Run `maintguard review --diff-file rename.patch`",
      "2. Observe crash",
      "",
      "```text",
      "TypeError: Cannot read properties of undefined",
      "    at parseUnifiedDiff (src/diff-parser.ts:42:9)",
      "```",
      "Expected behavior: exits 0.",
      "Environment: Node v22.16.0 on Windows 11, maintguard v0.2.0",
    ].join("\n"),
  });
  assert.equal(completeBug.classification, "bug-report");
  assert.equal(completeBug.reproductionStatus, "complete");
  assert.ok(completeBug.reproductionScore >= 85);
  assert.ok(completeBug.suggestedLabels.includes("ready-for-maintainer"));
});

test("generateReleasePlan catches silent breaking symbol changes undeclared in commit messages", () => {
  const undeclaredBreakingDiff = `diff --git a/src/index.ts b/src/index.ts
index 1111111..2222222 100644
--- a/src/index.ts
+++ b/src/index.ts
@@ -1,3 +1,2 @@
-export function parseConfig(raw: string): object { return JSON.parse(raw); }
 export function version(): string { return "1.2.0"; }
`;

  const plan = generateReleasePlan({
    currentVersion: "1.2.0",
    commits: [
      { sha: "a1b2c3d4", subject: "chore: clean up unused config helpers" },
      { sha: "e5f6g7h8", subject: "fix(cli): trim trailing whitespace (#14)" },
    ],
    rangeDiffText: undeclaredBreakingDiff,
    releaseDate: "2026-12-14",
  });

  assert.equal(plan.bumpType, "major");
  assert.equal(plan.nextVersion, "2.0.0");
  assert.equal(plan.silentBreakingWarnings.length, 1);
  assert.ok(plan.silentBreakingWarnings[0].includes("parseConfig"));
  assert.ok(plan.changelogMarkdown.includes("Silent Breaking Changes Detected"));
});

test("auditRepositoryGovernance evaluates repository health accurately", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "maintguard-gov-"));
  try {
    fs.writeFileSync(path.join(tmpDir, "LICENSE"), "MIT License");
    fs.writeFileSync(path.join(tmpDir, "SECURITY.md"), "# Security Policy");
    fs.writeFileSync(path.join(tmpDir, "CONTRIBUTING.md"), "# Contributing");
    fs.writeFileSync(path.join(tmpDir, "CODE_OF_CONDUCT.md"), "# Code of Conduct");
    fs.writeFileSync(path.join(tmpDir, "package.json"), '{"name":"demo"}');
    fs.writeFileSync(path.join(tmpDir, "package-lock.json"), '{"lockfileVersion":3}');
    fs.mkdirSync(path.join(tmpDir, ".github", "ISSUE_TEMPLATE"), { recursive: true });
    fs.mkdirSync(path.join(tmpDir, ".github", "workflows"), { recursive: true });
    fs.writeFileSync(path.join(tmpDir, ".github", "ISSUE_TEMPLATE", "bug.md"), "Bug");
    fs.writeFileSync(path.join(tmpDir, ".github", "PULL_REQUEST_TEMPLATE.md"), "PR");
    fs.writeFileSync(path.join(tmpDir, ".github", "dependabot.yml"), "version: 2");
    fs.writeFileSync(path.join(tmpDir, ".github", "CODEOWNERS"), "* @Incredible-Jian");
    fs.writeFileSync(
      path.join(tmpDir, ".github", "workflows", "ci.yml"),
      "name: CI\non: [push]\npermissions:\n  contents: read\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: npm test\n"
    );

    const report = auditRepositoryGovernance(tmpDir);
    assert.equal(report.score, 100);
    assert.equal(report.grade, "A+");
    assert.equal(report.workflowFindings.length, 0);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
