import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const actionPath = process.env.MG_ACTION_PATH || process.cwd();
const distEntry = pathToFileURL(path.join(actionPath, "dist", "index.js")).href;
const mg = await import(distEntry);

const STICKY_MARKER = "<!-- maintguard-sticky-report -->";

function appendOutput(key, value) {
  const outPath = process.env.GITHUB_OUTPUT;
  if (outPath) {
    fs.appendFileSync(outPath, `${key}=${String(value)}\n`, "utf8");
  }
}

function appendSummary(markdown) {
  const sumPath = process.env.GITHUB_STEP_SUMMARY;
  if (sumPath) {
    fs.appendFileSync(sumPath, `${markdown}\n`, "utf8");
  }
}

async function upsertGitHubComment({ repo, issueNumber, token, body }) {
  if (!repo || !issueNumber || !token) return;
  const headers = {
    Authorization: `Bearer ${token}`,
    Accept: "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28",
    "User-Agent": "MaintGuard-Action/0.2.1",
  };
  const listRes = await fetch(
    `https://api.github.com/repos/${repo}/issues/${issueNumber}/comments?per_page=50`,
    { headers }
  );
  if (!listRes.ok) return;
  const comments = await listRes.json();
  const existing = Array.isArray(comments)
    ? comments.find((c) => typeof c.body === "string" && c.body.includes(STICKY_MARKER))
    : undefined;

  const payload = JSON.stringify({ body: `${STICKY_MARKER}\n${body}` });
  if (existing?.id) {
    await fetch(`https://api.github.com/repos/${repo}/issues/comments/${existing.id}`, {
      method: "PATCH",
      headers: { ...headers, "Content-Type": "application/json" },
      body: payload,
    });
  } else {
    await fetch(`https://api.github.com/repos/${repo}/issues/${issueNumber}/comments`, {
      method: "POST",
      headers: { ...headers, "Content-Type": "application/json" },
      body: payload,
    });
  }
}

const mode = (process.env.INPUT_MODE || "pr-review").toLowerCase();
const failOn = (process.env.INPUT_FAIL_ON || "high").toLowerCase();
const sarifOut = process.env.INPUT_SARIF_OUTPUT || "maintguard-results.sarif";
const enableOpenAI = process.env.INPUT_ENABLE_OPENAI === "true";
const postComment = process.env.INPUT_POST_COMMENT !== "false";

const eventPath = process.env.GITHUB_EVENT_PATH;
const event =
  eventPath && fs.existsSync(eventPath)
    ? JSON.parse(fs.readFileSync(eventPath, "utf8"))
    : {};
const repo = process.env.GITHUB_REPOSITORY || "";
const workspace = process.env.GITHUB_WORKSPACE || process.cwd();

if (mode === "issue-triage" && event.issue) {
  const report = mg.triageIssue({
    title: event.issue.title || "",
    body: event.issue.body || "",
  });
  const md = [
    `## MaintGuard Issue Triage`,
    `- **Classification:** \`${report.classification}\` (\`${report.priority}\`)`,
    `- **Reproduction Score:** ${report.reproductionScore}/100 (\`${report.reproductionStatus}\`)`,
    `- **Suggested Labels:** ${report.suggestedLabels.map((l) => `\`${l}\``).join(", ")}`,
    ``,
    report.draftMaintainerReply,
  ].join("\n");
  appendSummary(md);
  if (postComment) {
    await upsertGitHubComment({
      repo,
      issueNumber: event.issue.number,
      token: process.env.GITHUB_TOKEN,
      body: md,
    });
  }
  process.exit(0);
}

if (mode === "governance") {
  const gov = mg.auditRepositoryGovernance(workspace);
  appendOutput("risk_score", 100 - gov.score);
  appendOutput("findings_count", gov.workflowFindings.length);
  appendSummary(
    `## MaintGuard Repository Governance: ${gov.score}/100 (${gov.grade})\n` +
      gov.checks.map((c) => `- [${c.passed ? "x" : " "}] **${c.id} ${c.title}**: ${c.details}`).join("\n")
  );
  process.exit(0);
}

// Default: pr-review
const baseSha = event.pull_request?.base?.sha;
const headSha = event.pull_request?.head?.sha || "HEAD";
let diffText = "";
try {
  diffText = baseSha
    ? execFileSync("git", ["diff", `${baseSha}...${headSha}`], {
        cwd: workspace,
        encoding: "utf8",
        maxBuffer: 32 * 1024 * 1024,
      })
    : execFileSync("git", ["diff", "HEAD~1...HEAD"], {
        cwd: workspace,
        encoding: "utf8",
        maxBuffer: 32 * 1024 * 1024,
      });
} catch {
  diffText = "";
}

let codeownersContent;
for (const candidate of [".github/CODEOWNERS", "CODEOWNERS"]) {
  const p = path.join(workspace, candidate);
  if (fs.existsSync(p)) {
    codeownersContent = fs.readFileSync(p, "utf8");
    break;
  }
}

const report = mg.analyzePullRequestDiff(diffText, {
  prTitle: event.pull_request?.title,
  prBody: event.pull_request?.body,
  codeownersContent,
});

if (enableOpenAI && process.env.OPENAI_API_KEY) {
  report.aiSynthesis = await mg.synthesizeWithOpenAI(report);
}

for (const f of report.securityFindings) {
  const level = f.severity === "critical" || f.severity === "high" ? "error" : "warning";
  process.stdout.write(
    `::${level} file=${f.file},line=${f.line},title=${f.ruleId} ${f.title}::${f.description}\n`
  );
}

const resolvedSarif = path.resolve(workspace, sarifOut);
fs.writeFileSync(
  resolvedSarif,
  JSON.stringify(mg.findingsToSarif(report.securityFindings), null, 2),
  "utf8"
);

appendOutput("risk_level", report.riskLevel);
appendOutput("risk_score", report.riskScore);
appendOutput("findings_count", report.securityFindings.length);
appendOutput("sarif_file", resolvedSarif);

const markdown = mg.formatPRReviewMarkdown(report);
appendSummary(markdown);

if (postComment && event.pull_request?.number) {
  await upsertGitHubComment({
    repo,
    issueNumber: event.pull_request.number,
    token: process.env.GITHUB_TOKEN,
    body: markdown,
  });
}

const rank = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
if (failOn !== "none" && rank[failOn] !== undefined) {
  const shouldFail = report.securityFindings.some((f) => rank[f.severity] >= rank[failOn]);
  if (shouldFail) {
    process.stderr.write(
      `MaintGuard gate failed: detected security finding(s) >= '${failOn}'.\n`
    );
    process.exit(1);
  }
}
