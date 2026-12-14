import { performance } from "node:perf_hooks";
import {
  analyzePullRequestDiff,
  findingsToSarif,
  generateReleasePlan,
  triageIssue,
} from "../dist/index.js";

const SYNTHETIC_FILE_DIFF = (idx) => `diff --git a/src/module-${idx}.ts b/src/module-${idx}.ts
index 1111111..2222222 100644
--- a/src/module-${idx}.ts
+++ b/src/module-${idx}.ts
@@ -1,6 +1,8 @@
-export function computeMetric${idx}(input: string): number {
+export function computeMetric${idx}(input: string, strictMode: boolean): number {
   const trimmed = input.trim();
+  if (strictMode && !trimmed) {
+    return 0;
+  }
   return trimmed.length;
 }
`;

const largeDiff = Array.from({ length: 100 }, (_, i) => SYNTHETIC_FILE_DIFF(i)).join("\n");

const iterations = 25;
const t0 = performance.now();
let lastReport;
for (let i = 0; i < iterations; i++) {
  lastReport = analyzePullRequestDiff(largeDiff, {
    prTitle: "feat(core): harden metric pipeline across 100 modules",
    prBody: "Refactors metric signatures across core modules.",
  });
  findingsToSarif(lastReport.securityFindings);
}
const elapsedMs = performance.now() - t0;
const avgMs = elapsedMs / iterations;

const t1 = performance.now();
for (let i = 0; i < 200; i++) {
  triageIssue({
    title: "Bug: TypeError crash on Windows when parsing renamed binary diff",
    body: "## Steps to reproduce\n1. Run `maintguard review`\n2. Pass binary patch\n\n```txt\nError: unexpected hunk\n    at parseUnifiedDiff (src/diff-parser.ts:88:11)\n```\nExpected behavior: clean exit on Node v22.16.0 Windows.",
  });
}
const issueAvgMs = (performance.now() - t1) / 200;

const t2 = performance.now();
generateReleasePlan({
  currentVersion: "0.1.0",
  commits: Array.from({ length: 50 }, (_, i) => ({
    sha: `abc12${String(i).padStart(2, "0")}`,
    subject: i % 5 === 0 ? `feat(scanner): add rule ${i}` : `fix(parser): handle edge case ${i}`,
  })),
  rangeDiffText: largeDiff,
});
const releaseMs = performance.now() - t2;

console.log(
  JSON.stringify(
    {
      benchmark: "MaintGuard Deterministic Engine",
      nodeVersion: process.version,
      prReview100FilesAvgMs: Number(avgMs.toFixed(2)),
      issueTriageAvgMs: Number(issueAvgMs.toFixed(3)),
      releasePlan50Commits100FilesMs: Number(releaseMs.toFixed(2)),
      breakingSymbolsDetected: lastReport.summary.breakingSymbolCount,
    },
    null,
    2
  )
);
